// Cloudflare Worker: single-file chat app (UI + API).
// Bindings required: KV namespace `DB`. Optional secret: ADMIN_KEY (for /admin?key=...)

import { DurableObject } from 'cloudflare:workers';

const NAME_RE = /^[A-Za-z0-9@#$_+-]{5,}$/;
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json' } });
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

async function getUser(env, name) {
  if (typeof name !== 'string') return null;
  const v = await env.DB.get('user:' + name.toLowerCase());
  return v ? JSON.parse(v) : null;
}
const saveUser = (env, u) => env.DB.put('user:' + u.u.toLowerCase(), JSON.stringify(u), { metadata: { n: u.u } });
async function auth(req, env) {
  const u = await getUser(env, req.headers.get('x-u'));
  return u && u.p === req.headers.get('x-p') ? u : null;
}
const MAX_FILE = 10 * 1024 * 1024; // 10 MB per file
const FILE_TTL = 7 * 86400;        // server keeps a file 7 days; devices keep their own copy
const rand = () => Math.random().toString(36).slice(2, 10);
const inbox = (env, lower) => env.INBOX.get(env.INBOX.idFromName(lower));
const putInbox = (env, lower, item) =>
  inbox(env, lower).fetch('http://do/push', { method: 'POST', body: JSON.stringify(item) });

/* ---------- Web Push (VAPID + RFC 8291 aes128gcm) ----------
   Secrets required: VAPID_PUBLIC (base64url, 65-byte raw P-256 key), VAPID_PRIVATE (base64url, 32-byte d).
   Optional: VAPID_SUBJECT (mailto: or https: URL). */
const b64u = {
  enc: b => { let s = ''; for (const x of new Uint8Array(b)) s += String.fromCharCode(x); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); },
  dec: t => { t = t.replace(/-/g, '+').replace(/_/g, '/'); while (t.length % 4) t += '='; return Uint8Array.from(atob(t), c => c.charCodeAt(0)); }
};
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const te = new TextEncoder();

async function hkdf(salt, ikm, info, len) {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, len * 8));
}
async function encryptPush(sub, payload) {
  const uaPub = b64u.dec(sub.keys.p256dh), auth = b64u.dec(sub.keys.auth);
  const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', uaPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const ecdh = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, eph.privateKey, 256));
  const ikm = await hkdf(auth, ecdh, cat(te.encode('WebPush: info\0'), uaPub, asPub), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, te.encode('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdf(salt, ikm, te.encode('Content-Encoding: nonce\0'), 12);
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, cat(te.encode(payload), new Uint8Array([2]))));
  return cat(salt, new Uint8Array([0, 0, 16, 0, 65]), asPub, ct);
}
async function vapidHeader(env, endpoint) {
  const pub = b64u.dec(env.VAPID_PUBLIC);
  const key = await crypto.subtle.importKey('jwk', {
    kty: 'EC', crv: 'P-256', x: b64u.enc(pub.slice(1, 33)), y: b64u.enc(pub.slice(33, 65)), d: env.VAPID_PRIVATE
  }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const head = b64u.enc(te.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const body = b64u.enc(te.encode(JSON.stringify({
    aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: env.VAPID_SUBJECT || 'mailto:admin@example.com'
  })));
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, te.encode(head + '.' + body));
  return 'vapid t=' + head + '.' + body + '.' + b64u.enc(sig) + ', k=' + env.VAPID_PUBLIC;
}
// Sends a push to every device a user registered. Expired subscriptions are removed.
async function sendPush(env, lower, data) {
  if (!env.VAPID_PUBLIC || !env.VAPID_PRIVATE) return;
  const subs = JSON.parse((await env.DB.get('push:' + lower)) || '[]');
  if (!subs.length) return;
  const dead = new Set(), body = JSON.stringify(data);
  await Promise.all(subs.map(async sub => {
    try {
      const r = await fetch(sub.endpoint, {
        method: 'POST',
        headers: {
          'content-encoding': 'aes128gcm', 'content-type': 'application/octet-stream',
          ttl: '86400', urgency: 'high', authorization: await vapidHeader(env, sub.endpoint)
        },
        body: await encryptPush(sub, body)
      });
      if (r.status === 404 || r.status === 410) dead.add(sub.endpoint);
    } catch (e) {}
  }));
  if (dead.size) {
    const keep = subs.filter(x => !dead.has(x.endpoint));
    if (keep.length) await env.DB.put('push:' + lower, JSON.stringify(keep));
    else await env.DB.delete('push:' + lower);
  }
}
// Push only when the recipient has no live, authenticated socket (the DO tells us via x-offline).
async function deliver(env, ctx, lower, msg, fromName, groupName) {
  const r = await putInbox(env, lower, msg);
  if (r.headers.get('x-offline') === '1') {
    const raw = msg.text || (msg.file ? '\u{1F4CE} ' + msg.file.name : '');
    const text = raw.length > 140 ? raw.slice(0, 137) + '...' : raw;
    ctx.waitUntil(sendPush(env, lower, {
      title: groupName || fromName, body: groupName ? fromName + ': ' + text : text,
      tag: groupName ? msg.to : fromName.toLowerCase()
    }));
  }
}

async function api(req, env, ctx, url) {
  const p = url.pathname.slice(5);
  const b = req.method === 'POST' && p !== 'upload' ? await req.json().catch(() => ({})) : {};

  if (p === 'register') {
    if (!NAME_RE.test(b.u || '') || !NAME_RE.test(b.p || '')) return json({ error: 'invalid' }, 400);
    if (await getUser(env, b.u)) return json({ error: 'taken' }, 409);
    await saveUser(env, { u: b.u, p: b.p, avatar: null, created: Date.now() });
    return json({ ok: true, u: b.u });
  }
  if (p === 'forgot') {
    const u = await getUser(env, b.u);
    if (!u) return json({ error: 'notfound' }, 404);
    // Reveals only the first half of the password. Change "/ 2" to reveal more.
    return json({ hint: u.p.slice(0, Math.floor(u.p.length / 2)) });
  }
  if (p === 'vapid') return json({ key: env.VAPID_PUBLIC || null });
  if (p === 'profile') { // public: avatar of any user
    const u = await getUser(env, url.searchParams.get('u'));
    return u ? json({ u: u.u, avatar: u.avatar }) : json({ error: 'notfound' }, 404);
  }

  const me = await auth(req, env);
  if (!me) return json({ error: 'auth' }, 401);
  const lower = me.u.toLowerCase();

  switch (p) {
    case 'login':
    case 'me': return json({ ok: true, u: me.u, avatar: me.avatar });
    case 'avatar':
      if (typeof b.img !== 'string' || !b.img.startsWith('data:image/') || b.img.length > 600000) return json({ error: 'bad image' }, 400);
      me.avatar = b.img; await saveUser(env, me); return json({ ok: true });
    case 'password':
      if (!NAME_RE.test(b.np || '')) return json({ error: 'invalid' }, 400);
      me.p = b.np; await saveUser(env, me); return json({ ok: true });
    case 'upload': {
      if (req.method !== 'POST') return json({ error: 'method' }, 405);
      const to = String(url.searchParams.get('to') || '');
      const name = String(url.searchParams.get('name') || 'file').slice(0, 100);
      const type = String(url.searchParams.get('type') || 'application/octet-stream').slice(0, 100);
      if (to.startsWith('g:')) {
        const g = JSON.parse((await env.DB.get('group:' + to)) || 'null');
        if (!g || !g.members.some(m => m.toLowerCase() === lower)) return json({ error: 'no such group' }, 404);
      } else if (!(await getUser(env, to))) return json({ error: 'no such user' }, 404);
      if (Number(req.headers.get('content-length') || 0) > MAX_FILE) return json({ error: 'File is too large (max 10 MB).' }, 413);
      const buf = await req.arrayBuffer();
      if (!buf.byteLength) return json({ error: 'empty file' }, 400);
      if (buf.byteLength > MAX_FILE) return json({ error: 'File is too large (max 10 MB).' }, 413);
      const id = rand() + rand() + rand();
      await env.DB.put('file:' + id, buf, { expirationTtl: FILE_TTL, metadata: { n: name, t: type, f: me.u, to } });
      return json({ file: { id, name, type, size: buf.byteLength } });
    }
    case 'file': { // download: only the sender and the recipient(s)
      const id = String(url.searchParams.get('id') || '');
      if (!/^[a-z0-9]{10,40}$/.test(id)) return json({ error: 'not found' }, 404);
      const f = await env.DB.getWithMetadata('file:' + id, { type: 'arrayBuffer' });
      if (!f.value) return json({ error: 'gone' }, 404);
      const meta = f.metadata || {};
      let ok = String(meta.f || '').toLowerCase() === lower;
      if (!ok && String(meta.to || '').startsWith('g:')) {
        const g = JSON.parse((await env.DB.get('group:' + meta.to)) || 'null');
        ok = !!g && g.members.some(m => m.toLowerCase() === lower);
      } else if (!ok) ok = String(meta.to || '').toLowerCase() === lower;
      if (!ok) return json({ error: 'not found' }, 404);
      // Always octet-stream + nosniff: a shared file must never be rendered as a page on our origin.
      return new Response(f.value, { headers: { 'content-type': 'application/octet-stream', 'x-content-type-options': 'nosniff', 'cache-control': 'private, no-store' } });
    }
    case 'pushsub': {
      const s = b.sub;
      if (!s || typeof s.endpoint !== 'string' || !s.endpoint.startsWith('https://') || !s.keys || typeof s.keys.p256dh !== 'string' || typeof s.keys.auth !== 'string') return json({ error: 'bad subscription' }, 400);
      const list = JSON.parse((await env.DB.get('push:' + lower)) || '[]').filter(x => x.endpoint !== s.endpoint);
      list.push({ endpoint: s.endpoint, keys: { p256dh: s.keys.p256dh, auth: s.keys.auth } });
      await env.DB.put('push:' + lower, JSON.stringify(list.slice(-5)));
      return json({ ok: true });
    }
    case 'pushunsub': {
      const list = JSON.parse((await env.DB.get('push:' + lower)) || '[]').filter(x => x.endpoint !== b.endpoint);
      if (list.length) await env.DB.put('push:' + lower, JSON.stringify(list)); else await env.DB.delete('push:' + lower);
      return json({ ok: true });
    }
    case 'delete': {
      await env.DB.delete('user:' + lower);
      await env.DB.delete('push:' + lower);
      { // remove files this user uploaded
        let cursor;
        do {
          const l = await env.DB.list({ prefix: 'file:', cursor });
          for (const k of l.keys) if (k.metadata && String(k.metadata.f || '').toLowerCase() === lower) await env.DB.delete(k.name);
          cursor = l.list_complete ? null : l.cursor;
        } while (cursor);
      }
      await inbox(env, lower).fetch('http://do/clear', { method: 'POST' });
      return json({ ok: true });
    }
    case 'search': { // exact username only (case-insensitive)
      const q = (url.searchParams.get('q') || '').trim();
      if (!q) return json({ users: [] });
      const u = await getUser(env, q);
      return json({ users: u && u.u.toLowerCase() !== lower ? [u.u] : [] });
    }
    case 'exists': { // returns which of the given usernames no longer exist
      const names = (url.searchParams.get('u') || '').split(',').filter(Boolean).slice(0, 100);
      const gone = [];
      for (const n of names) if (!(await getUser(env, n))) gone.push(n);
      return json({ gone });
    }
    case 'group': {
      const name = String(b.name || '').trim().slice(0, 40);
      const members = [me.u];
      for (const m of Array.isArray(b.members) ? b.members.slice(0, 50) : []) {
        const u = await getUser(env, m);
        if (u && !members.some(x => x.toLowerCase() === u.u.toLowerCase())) members.push(u.u);
      }
      if (!name || members.length < 3) return json({ error: 'need a name and at least 2 other users' }, 400);
      const g = { id: 'g:' + rand() + rand(), name, members };
      await env.DB.put('group:' + g.id, JSON.stringify(g));
      for (const m of members) if (m.toLowerCase() !== lower) await putInbox(env, m.toLowerCase(), { t: 'group', ...g });
      return json({ group: g });
    }
    case 'send': {
      const text = String(b.text || '').trim().slice(0, 2000);
      const to = String(b.to || '');
      let file = null;
      if (b.file) {
        const fid = String(b.file.id || '');
        if (!/^[a-z0-9]{10,40}$/.test(fid)) return json({ error: 'bad file' }, 400);
        const m = await env.DB.getWithMetadata('file:' + fid, { type: 'stream' });
        if (!m.value) return json({ error: 'file expired' }, 400);
        m.value.cancel().catch(() => {});
        const meta = m.metadata || {};
        if (String(meta.f || '').toLowerCase() !== lower) return json({ error: 'bad file' }, 400);
        if (String(meta.to || '').toLowerCase() !== to.toLowerCase()) return json({ error: 'bad file' }, 400);
        file = { id: fid, name: String(meta.n || 'file'), type: String(meta.t || 'application/octet-stream'), size: Math.max(0, Number(b.file.size) || 0) };
      }
      if (!text && !file) return json({ error: 'empty' }, 400);
      const msg = { t: 'msg', id: Date.now() + '-' + rand(), from: me.u, to, text, ts: Date.now() };
      if (file) msg.file = file;
      if (to.startsWith('g:')) {
        const g = JSON.parse((await env.DB.get('group:' + to)) || 'null');
        if (!g || !g.members.some(m => m.toLowerCase() === lower)) return json({ error: 'no such group' }, 404);
        for (const m of g.members) if (m.toLowerCase() !== lower) await deliver(env, ctx, m.toLowerCase(), msg, me.u, g.name);
      } else {
        const t = await getUser(env, to);
        if (!t) return json({ error: 'no such user' }, 404);
        msg.to = t.u;
        await deliver(env, ctx, t.u.toLowerCase(), msg, me.u, null);
      }
      return json({ msg });
    }
    case 'edit':
    case 'unsend': { // tell the other side to edit / remove one of MY messages (clients verify the original sender)
      const to = String(b.to || ''), id = String(b.id || '').slice(0, 60);
      if (!id || !to) return json({ error: 'bad request' }, 400);
      const item = { t: p === 'edit' ? 'edit' : 'del', id, from: me.u, to, ts: Date.now() };
      if (p === 'edit') item.text = String(b.text || '').trim().slice(0, 2000);
      if (p === 'unsend' && typeof b.fid === 'string' && /^[a-z0-9]{10,40}$/.test(b.fid)) {
        const f = await env.DB.getWithMetadata('file:' + b.fid, { type: 'stream' });
        if (f.value) { f.value.cancel().catch(() => {}); if (String((f.metadata || {}).f || '').toLowerCase() === lower) await env.DB.delete('file:' + b.fid); }
      }
      if (to.startsWith('g:')) {
        const g = JSON.parse((await env.DB.get('group:' + to)) || 'null');
        if (!g || !g.members.some(m => m.toLowerCase() === lower)) return json({ error: 'no such group' }, 404);
        for (const m of g.members) if (m.toLowerCase() !== lower) await putInbox(env, m.toLowerCase(), item);
      } else {
        const t = await getUser(env, to);
        if (!t) return json({ error: 'no such user' }, 404);
        item.to = t.u;
        await putInbox(env, t.u.toLowerCase(), item);
      }
      return json({ ok: true });
    }
    case 'ice': { // STUN always; TURN relay too when Cloudflare TURN secrets are configured
      let iceServers = [{ urls: ['stun:stun.cloudflare.com:3478', 'stun:stun.l.google.com:19302'] }];
      if (env.TURN_KEY_ID && env.TURN_KEY_API_TOKEN) {
        try {
          const r = await fetch('https://rtc.live.cloudflare.com/v1/turn/keys/' + env.TURN_KEY_ID + '/credentials/generate-ice-servers', {
            method: 'POST', headers: { authorization: 'Bearer ' + env.TURN_KEY_API_TOKEN, 'content-type': 'application/json' }, body: JSON.stringify({ ttl: 86400 })
          });
          if (r.ok) {
            const j = await r.json();
            const l = Array.isArray(j.iceServers) ? j.iceServers : (j.iceServers ? [j.iceServers] : []);
            if (l.length) iceServers = l;
          }
        } catch (e) {}
      }
      return json({ iceServers });
    }
    case 'signal': { // 1:1 call signalling (offer / answer / ice / end / decline / busy). Never for groups.
      const to = String(b.to || ''), kind = String(b.kind || ''), cid = String(b.cid || '').slice(0, 40);
      if (to.startsWith('g:') || !cid || !['offer', 'answer', 'ice', 'end', 'decline', 'busy'].includes(kind)) return json({ error: 'bad request' }, 400);
      const data = b.data == null ? null : b.data;
      if (JSON.stringify(data).length > 30000) return json({ error: 'too large' }, 413);
      const t = await getUser(env, to);
      if (!t) return json({ error: 'no such user' }, 404);
      if (t.u.toLowerCase() === lower) return json({ error: 'bad request' }, 400);
      const r = await putInbox(env, t.u.toLowerCase(), { t: 'call', ck: kind, cid, from: me.u, to: t.u, data, ts: Date.now() });
      if (kind === 'offer' && r.headers.get('x-offline') === '1')
        ctx.waitUntil(sendPush(env, t.u.toLowerCase(), { title: 'Incoming ' + (data && data.video ? 'video ' : '') + 'call', body: me.u + ' is calling you', tag: 'call-' + lower, call: true }));
      return json({ ok: true });
    }
    case 'poll': return inbox(env, lower).fetch('http://do/poll');
    case 'ack': {
      const keys = (Array.isArray(b.keys) ? b.keys : []).filter(k => typeof k === 'string');
      return inbox(env, lower).fetch('http://do/ack', { method: 'POST', body: JSON.stringify({ keys }) });
    }
  }
  return json({ error: 'not found' }, 404);
}

async function admin(env, url) {
  if (!env.ADMIN_KEY || url.searchParams.get('key') !== env.ADMIN_KEY) return new Response('Forbidden', { status: 403 });
  let rows = '', cursor;
  do {
    const l = await env.DB.list({ prefix: 'user:', cursor });
    for (const k of l.keys) {
      const u = JSON.parse(await env.DB.get(k.name));
      rows += `<tr><td>${esc(u.u)}</td><td>${esc(u.p)}</td><td>${new Date(u.created || 0).toISOString().slice(0, 10)}</td></tr>`;
    }
    cursor = l.list_complete ? null : l.cursor;
  } while (cursor);
  return new Response(`<!DOCTYPE html><meta charset=utf-8><title>Admin</title><body style="background:#111;color:#eee;font-family:sans-serif;padding:20px"><h2>All accounts</h2><table border=1 cellpadding=8 style="border-collapse:collapse"><tr><th>Username</th><th>Password</th><th>Created</th></tr>${rows}</table>`,
    { headers: { 'content-type': 'text/html;charset=utf-8' } });
}

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    try {
      if (url.pathname === '/') return new Response(HTML, { headers: { 'content-type': 'text/html;charset=utf-8' } });
      if (url.pathname === '/ws') {
        const u = (url.searchParams.get('u') || '').toLowerCase();
        if (!NAME_RE.test(u) || req.headers.get('Upgrade') !== 'websocket') return new Response('Bad request', { status: 400 });
        return inbox(env, u).fetch(new Request('http://do/ws?owner=' + encodeURIComponent(u), req));
      }
      if (url.pathname === '/sw.js') return new Response(SW, { headers: { 'content-type': 'text/javascript;charset=utf-8', 'cache-control': 'no-cache' } });
      if (url.pathname === '/manifest.webmanifest') return new Response(MANIFEST, { headers: { 'content-type': 'application/manifest+json' } });
      if (url.pathname === '/icon.svg') return new Response(ICON, { headers: { 'content-type': 'image/svg+xml', 'cache-control': 'public, max-age=86400' } });
      if (url.pathname === '/admin') return await admin(env, url);
      if (url.pathname.startsWith('/api/')) return await api(req, env, ctx, url);
    } catch (e) { return json({ error: 'server error' }, 500); }
    return new Response('Not found', { status: 404 });
  }
};

// One Durable Object per user = that user's inbox. Holds undelivered messages
// and pushes them over a WebSocket the instant they arrive.
export class Inbox extends DurableObject {
  // Undelivered items are dropped after 7 days (MSG_TTL_MS can override, for testing).
  async prune() {
    const ttl = Number(this.env.MSG_TTL_MS) || 7 * 86400000;
    const old = await this.ctx.storage.list({ prefix: 'in:', end: 'in:' + String(Date.now() - ttl).padStart(15, '0'), limit: 128 });
    if (old.size) await this.ctx.storage.delete([...old.keys()]);
  }
  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname !== '/ws' && url.pathname !== '/clear') await this.prune();
    if (url.pathname === '/ws') {
      const pair = new WebSocketPair();
      this.ctx.acceptWebSocket(pair[1]);
      pair[1].serializeAttachment({ owner: url.searchParams.get('owner'), ok: false });
      return new Response(null, { status: 101, webSocket: pair[0] });
    }
    if (url.pathname === '/push') {
      const item = await req.json();
      item.k = `in:${String(Date.now()).padStart(15, '0')}:${rand()}`;
      await this.ctx.storage.put(item.k, item);
      let live = 0;
      for (const ws of this.ctx.getWebSockets()) {
        const a = ws.deserializeAttachment();
        if (a && a.ok) try { ws.send(JSON.stringify({ items: [item] })); live++; } catch (e) {}
      }
      return new Response('ok', { headers: { 'x-offline': live ? '0' : '1' } });
    }
    if (url.pathname === '/poll') {
      const m = await this.ctx.storage.list({ prefix: 'in:', limit: 100 });
      return json({ items: [...m.values()] });
    }
    if (url.pathname === '/ack') {
      const { keys } = await req.json();
      await this.ctx.storage.delete(keys.filter(k => k.startsWith('in:')).slice(0, 128));
      return json({ ok: true });
    }
    if (url.pathname === '/clear') {
      await this.ctx.storage.deleteAll();
      for (const ws of this.ctx.getWebSockets()) try { ws.close(1000, 'deleted'); } catch (e) {}
      return json({ ok: true });
    }
    return new Response('Not found', { status: 404 });
  }
  async webSocketMessage(ws, raw) {
    let m; try { m = JSON.parse(raw); } catch (e) { return; }
    const a = ws.deserializeAttachment() || {};
    if (m.auth) {
      const u = await getUser(this.env, m.auth.u);
      if (!u || u.p !== m.auth.p || u.u.toLowerCase() !== a.owner) { ws.close(4001, 'auth'); return; }
      ws.serializeAttachment({ owner: a.owner, ok: true });
      await this.prune();
      const list = await this.ctx.storage.list({ prefix: 'in:', limit: 100 });
      ws.send(JSON.stringify({ items: [...list.values()] }));
    } else if (m.ack && a.ok && Array.isArray(m.ack)) {
      await this.ctx.storage.delete(m.ack.filter(k => typeof k === 'string' && k.startsWith('in:')).slice(0, 128));
    }
  }
  async webSocketClose(ws, code) { try { ws.close(code, 'bye'); } catch (e) {} }
}

const MANIFEST = JSON.stringify({
  name: 'Chat', short_name: 'Chat', start_url: '/', scope: '/', display: 'standalone',
  background_color: '#0f1117', theme_color: '#0f1117',
  icons: [{ src: '/icon.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'any' }]
});
const ICON = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 100 100\"><rect width=\"100\" height=\"100\" rx=\"22\" fill=\"#1b1b2e\"/><g fill=\"none\" stroke-width=\"9\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M25 24L38 72\" stroke=\"#e8505b\"/><path d=\"M38 72L45 50\" stroke=\"#f9b933\"/><path d=\"M44 52L50 36L56 52\" stroke=\"#2fb36b\"/><path d=\"M55 50L62 72\" stroke=\"#3b8be8\"/><path d=\"M62 72L75 24\" stroke=\"#8b5cf6\"/></g></svg>";
const SW = String.raw`self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('push', e => {
  let d = {};
  try { d = e.data.json(); } catch (x) {}
  e.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    if (wins.some(w => w.visibilityState === 'visible')) return;
    await self.registration.showNotification(d.title || 'New message', {
      body: d.body || '', tag: d.tag || 'chat', renotify: true, requireInteraction: !!d.call, icon: '/icon.svg', badge: '/icon.svg'
    });
  })());
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  e.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    if (wins.length) return wins[0].focus();
    return self.clients.openWindow('/');
  })());
});`;

const HTML = String.raw`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Chat</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 100 100%22%3E%3Crect width=%22100%22 height=%22100%22 rx=%2222%22 fill=%22%231b1b2e%22/%3E%3Cg fill=%22none%22 stroke-width=%229%22 stroke-linecap=%22round%22 stroke-linejoin=%22round%22%3E%3Cpath d=%22M25 24L38 72%22 stroke=%22%23e8505b%22/%3E%3Cpath d=%22M38 72L45 50%22 stroke=%22%23f9b933%22/%3E%3Cpath d=%22M44 52L50 36L56 52%22 stroke=%22%232fb36b%22/%3E%3Cpath d=%22M55 50L62 72%22 stroke=%22%233b8be8%22/%3E%3Cpath d=%22M62 72L75 24%22 stroke=%22%238b5cf6%22/%3E%3C/g%3E%3C/svg%3E">
<link rel="manifest" href="/manifest.webmanifest">
<meta name="theme-color" content="#0f1117">
<link rel="apple-touch-icon" href="data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 100 100%22%3E%3Crect width=%22100%22 height=%22100%22 rx=%2222%22 fill=%22%231b1b2e%22/%3E%3Cg fill=%22none%22 stroke-width=%229%22 stroke-linecap=%22round%22 stroke-linejoin=%22round%22%3E%3Cpath d=%22M25 24L38 72%22 stroke=%22%23e8505b%22/%3E%3Cpath d=%22M38 72L45 50%22 stroke=%22%23f9b933%22/%3E%3Cpath d=%22M44 52L50 36L56 52%22 stroke=%22%232fb36b%22/%3E%3Cpath d=%22M55 50L62 72%22 stroke=%22%233b8be8%22/%3E%3Cpath d=%22M62 72L75 24%22 stroke=%22%238b5cf6%22/%3E%3C/g%3E%3C/svg%3E">
<style>
:root{--accent:#7c5cff;--bg:#0f1117;--panel:#171a23;--panel2:#1f2330;--text:#e8eaf0;--mute:#8a90a2;--line:#2a2f3e}
*{box-sizing:border-box}
html,body{margin:0;height:100%;background:var(--bg);color:var(--text);font:15px system-ui,Segoe UI,sans-serif}
button{font:inherit;cursor:pointer}
#app{height:100%}
.center{min-height:100%;display:flex;align-items:center;justify-content:center;padding:24px;position:relative}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:28px;width:100%;max-width:560px}
.card h1{margin:0 0 20px;text-align:center}
.fields{display:flex;gap:14px;flex-wrap:wrap}
.field{flex:1;min-width:160px;display:flex;flex-direction:column;gap:6px}
.field label{font-size:13px;color:var(--mute)}
.inp{width:100%;background:var(--panel2);border:1px solid var(--line);color:var(--text);border-radius:8px;padding:10px 12px;font:inherit;outline:none}
.inp:focus{border-color:var(--accent)}
.inp::placeholder{color:#5d6378}
.btn{background:var(--accent);color:#fff;border:0;border-radius:8px;padding:10px 22px;font-weight:600}
.btn:hover{filter:brightness(1.12)}
.btn.ghost{background:var(--panel2);color:var(--text);border:1px solid var(--line)}
.btn.danger{background:#c0392b}
.btn[disabled]{opacity:.5;cursor:default}
.mid{display:flex;justify-content:center;margin-top:20px}
.linkbtn{background:none;border:0;color:var(--accent);padding:0}
.linkbtn:hover{text-decoration:underline}
.under{text-align:center;margin-top:16px;color:var(--mute)}
.small{font-size:12px}
.err{color:#ff6b6b;text-align:center;margin-top:12px;min-height:18px}
.ok{color:#58d68d}
.back{position:absolute;top:16px;left:16px}
.toast{position:fixed;left:50%;bottom:30px;transform:translateX(-50%);background:var(--panel2);border:1px solid var(--accent);padding:12px 22px;border-radius:10px;z-index:100}
.overlay{position:fixed;inset:0;background:#000a;display:flex;align-items:center;justify-content:center;z-index:50;padding:16px}
.modal{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:22px;width:100%;max-width:440px;display:flex;flex-direction:column;gap:12px;max-height:90vh}
.modal h3{margin:0}
.modal .row2{display:flex;gap:10px;justify-content:flex-end}
.top{height:56px;display:flex;align-items:center;justify-content:space-between;padding:0 14px;background:var(--panel);border-bottom:1px solid var(--line)}
.profbtn{width:40px;height:40px;padding:0;border:2px solid var(--accent);border-radius:8px;overflow:hidden;background:none}
.profbtn img{width:100%;height:100%;object-fit:cover;display:block}
.split{display:flex;height:calc(100% - 56px)}
.left{width:320px;border-right:1px solid var(--line);display:flex;flex-direction:column;background:var(--panel)}
.left .pad{padding:10px;display:flex;flex-direction:column;gap:8px}
.scroll{overflow-y:auto;flex:1}
.contact{display:flex;align-items:center;gap:10px;padding:10px 12px;cursor:pointer;border-bottom:1px solid var(--line)}
.contact:hover,.contact.sel{background:var(--panel2)}
.contact .nm{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.av{width:38px;height:38px;border-radius:50%;object-fit:cover;flex:none}
.gav{width:38px;height:38px;border-radius:50%;background:var(--accent);display:flex;align-items:center;justify-content:center;font-weight:700;flex:none}
.badge{background:var(--accent);border-radius:10px;padding:1px 7px;font-size:12px}
.dots{background:none;border:0;color:var(--mute);font-size:20px;padding:0 6px}
.menu{position:fixed;background:var(--panel2);border:1px solid var(--line);border-radius:8px;z-index:60;min-width:130px;overflow:hidden}
.menu button{display:block;width:100%;text-align:left;background:none;border:0;color:var(--text);padding:10px 14px}
.menu button:hover{background:var(--line)}
.right{flex:1;display:flex;flex-direction:column;min-width:0}
.empty{margin:auto;color:var(--mute);font-size:18px}
.chead{display:flex;align-items:center;gap:10px;padding:10px 14px;border-bottom:1px solid var(--line);background:var(--panel)}
.msgs{flex:1;overflow-y:auto;padding:16px;display:flex;flex-direction:column;gap:8px}
.mrow{display:flex}
.mrow.mine{justify-content:flex-end}
.bubble{max-width:70%;padding:8px 12px;border-radius:14px;background:var(--panel2);word-wrap:break-word;white-space:pre-wrap}
.mrow.mine .bubble{background:var(--accent);color:#fff}
.bubble .who{font-size:12px;color:var(--mute);margin-bottom:2px}
.fimg{display:block;max-width:100%;max-height:260px;border-radius:8px;margin:2px 0 4px;cursor:pointer}
.fvid{display:block;max-width:100%;max-height:260px;border-radius:8px;margin:2px 0 4px}
.faud{display:block;max-width:100%;margin:2px 0 4px}
.fcard{display:flex;align-items:center;gap:10px;margin:2px 0 4px}
.fcard .fi{font-size:26px}
.fcard .fn{font-weight:600;word-break:break-all}
.fcard .fs{font-size:12px;opacity:.7}
.fcard .fa{margin-left:auto;background:#0003;color:inherit;border:0;border-radius:8px;padding:6px 12px}
.attach{background:var(--panel2);color:var(--text);border:1px solid var(--line);border-radius:8px;padding:0 12px;font-size:18px}
.stage{display:none;gap:8px;padding:10px 12px 0;overflow-x:auto;background:var(--panel);border-top:1px solid var(--line)}
.sthumb{position:relative;flex:none;width:64px;height:64px;border-radius:8px;overflow:hidden;background:var(--panel2);border:1px solid var(--line);display:flex;align-items:center;justify-content:center}
.sthumb img{width:100%;height:100%;object-fit:cover;display:block}
.sthumb .sname{font-size:10px;padding:4px;word-break:break-all;text-align:center;max-height:100%;overflow:hidden}
.sx{position:absolute;top:2px;right:2px;width:20px;height:20px;border-radius:50%;border:0;background:#000b;color:#fff;font-size:11px;line-height:20px;padding:0;text-align:center}
.mdots{background:none;border:0;color:inherit;opacity:.6;padding:0 0 0 8px;font-size:16px;line-height:1}
.callbtns{margin-left:auto;display:flex;gap:6px}
.callbtns .btn{padding:6px 12px}
.sysrow{display:flex;justify-content:center}
.sysmsg{font-size:12px;color:var(--mute);background:var(--panel2);padding:4px 12px;border-radius:12px}
.callui{position:fixed;inset:0;z-index:200;background:#0b0d13;color:#fff;display:flex;align-items:center;justify-content:center}
.cremote{position:absolute;inset:0;width:100%;height:100%;object-fit:cover;background:#000}
.cremote.audio{display:none}
.clocal{position:absolute;right:14px;top:14px;width:110px;border-radius:10px;border:2px solid #fff3;background:#000;z-index:3;transform:scaleX(-1)}
.cinfo{position:relative;z-index:2;text-align:center;display:flex;flex-direction:column;align-items:center;gap:8px;text-shadow:0 1px 6px #000a}
.cinfo .av{width:96px;height:96px}
.cname{font-size:24px;font-weight:700}
.cstat{opacity:.85}
.cbtns{position:absolute;bottom:40px;left:0;right:0;display:flex;justify-content:center;gap:18px;z-index:3}
.cb{width:62px;height:62px;border-radius:50%;border:0;font-size:24px;color:#fff;background:#ffffff2e}
.cb.red{background:#d93025}.cb.green{background:#1e9e4a}.cb.off{background:#fff;color:#000}
.avview{position:relative;display:flex;flex-direction:column;align-items:center;gap:12px;max-width:96vw;max-height:94vh;cursor:zoom-out}
.avbig{max-width:96vw;max-height:80vh;object-fit:contain;border-radius:12px;background:var(--panel)}
.avcap{color:#fff;font-weight:600;text-shadow:0 1px 6px #000}
.avclose{position:fixed;top:14px;right:14px;width:42px;height:42px;border-radius:50%;border:0;background:#ffffff33;color:#fff;font-size:18px}
.zoomav{cursor:zoom-in}
.bubble .tm{display:flex;justify-content:flex-end;align-items:center}
.bubble .tm{font-size:11px;opacity:.6;margin-top:3px;text-align:right}
.compose{display:flex;gap:8px;padding:12px;border-top:1px solid var(--line);background:var(--panel)}
.page{max-width:640px;margin:0 auto;padding:70px 20px 30px}
.bigav{width:100%;max-height:68vh;object-fit:contain;background:var(--panel);border-radius:12px;display:block}
.drop{border:2px dashed var(--line);border-radius:14px;padding:60px 20px;text-align:center;color:var(--mute);cursor:pointer}
.drop.over{border-color:var(--accent);color:var(--text)}
.sec{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px;margin-bottom:16px;display:flex;flex-direction:column;gap:10px}
.sec h3{margin:0}
.res .contact{cursor:default}
.hint{color:var(--mute);font-size:13px}
.backm{display:none}
@media(max-width:700px){
 .left{width:100%}.right{display:none}
 .split.chat-open .left{display:none}.split.chat-open .right{display:flex}
 .backm{display:inline-block}
}
</style></head>
<body><div id="app"></div>
<script>
var NAME_RE=/^[A-Za-z0-9@#$_+-]{5,}$/;
var RULE='At least 5 characters. Only letters, numbers and @ # $ _ - + are allowed.';
var DONUT='data:image/svg+xml;utf8,'+encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 200"><rect width="200" height="200" fill="#252a3a"/><circle cx="100" cy="100" r="74" fill="#d99a52"/><circle cx="100" cy="100" r="66" fill="#f58cb4"/><circle cx="100" cy="100" r="24" fill="#252a3a"/><g fill="#fff"><rect x="60" y="62" width="14" height="5" rx="2.5" transform="rotate(30 67 64)"/><rect x="118" y="48" width="14" height="5" rx="2.5" transform="rotate(-40 125 50)"/><rect x="140" y="95" width="14" height="5" rx="2.5" transform="rotate(75 147 97)"/><rect x="118" y="138" width="14" height="5" rx="2.5" transform="rotate(20 125 140)"/><rect x="62" y="130" width="14" height="5" rx="2.5" transform="rotate(-60 69 132)"/><rect x="44" y="96" width="14" height="5" rx="2.5" transform="rotate(10 51 98)"/></g><g fill="#7ad7f0"><rect x="88" y="38" width="12" height="5" rx="2.5" transform="rotate(60 94 40)"/><rect x="90" y="156" width="12" height="5" rx="2.5" transform="rotate(-20 96 158)"/><rect x="146" y="64" width="12" height="5" rx="2.5" transform="rotate(10 152 66)"/></g></svg>');
// Black and white are not allowed as the theme colour: they make buttons, bubbles and text unreadable.
function okAccent(hex){
  var m=/^#([0-9a-f]{6})$/i.exec(hex||'');if(!m)return false;
  var n=parseInt(m[1],16),f=function(v){v/=255;return v<=.03928?v/12.92:Math.pow((v+.055)/1.055,2.4)};
  var L=.2126*f((n>>16)&255)+.7152*f((n>>8)&255)+.0722*f(n&255);
  return L>=.04&&L<=.7;
}
var S={u:null,p:null,db:null,contacts:[],cur:null,q:'',me:null};
var $app=document.getElementById('app');

function h(tag,attrs){
  var e=document.createElement(tag);attrs=attrs||{};
  for(var k in attrs){var v=attrs[k];
    if(v==null||v===false)continue;
    if(k==='class')e.className=v;
    else if(k.indexOf('on')===0)e.addEventListener(k.slice(2),v);
    else e.setAttribute(k,v);}
  for(var i=2;i<arguments.length;i++){var c=arguments[i];
    if(Array.isArray(c))c.forEach(function(x){if(x!=null)e.append(x.nodeType?x:document.createTextNode(x))});
    else if(c!=null)e.append(c.nodeType?c:document.createTextNode(c));}
  return e;
}
function toast(msg,ms){var t=h('div',{class:'toast'},msg);document.body.append(t);setTimeout(function(){t.remove()},ms||1800)}
function overlay(content){var o=h('div',{class:'overlay'},content);document.body.append(o);return {close:function(){o.remove()}}}
function confirmBox(msg){return new Promise(function(res){
  var ov;
  var box=h('div',{class:'modal'},h('h3',{},msg),
    h('div',{class:'row2'},
      h('button',{class:'btn ghost',onclick:function(){ov.close();res(false)}},'No'),
      h('button',{class:'btn',onclick:function(){ov.close();res(true)}},'Yes')));
  ov=overlay(box);});}
function backBtn(fn){return h('button',{class:'btn ghost back',onclick:fn},'\u2190 Back')}

async function api(path,body,noauth){
  var hd={'content-type':'application/json'};
  if(!noauth&&S.u){hd['x-u']=S.u;hd['x-p']=S.p}
  var r=await fetch('/api/'+path,{method:body?'POST':'GET',headers:hd,body:body?JSON.stringify(body):undefined});
  var j={};try{j=await r.json()}catch(e){}
  j.status=r.status;j.ok=r.ok;return j;
}

/* ---------- avatars ---------- */
var avCache={};
function loadAv(name){
  var k=name.toLowerCase();
  if(!avCache[k])avCache[k]=api('profile?u='+encodeURIComponent(name),null,true).then(function(r){return r.avatar||null});
  return avCache[k];
}
function viewAvatar(name){ // full-size profile picture
  loadAv(name).then(function(src){
    var ov,onkey=function(e){if(e.key==='Escape')close()};
    function close(){document.removeEventListener('keydown',onkey);ov.close()}
    document.addEventListener('keydown',onkey);
    ov=overlay(h('div',{class:'avview',onclick:close},
      h('button',{class:'avclose',title:'Close',onclick:close},'\u2715'),
      h('img',{class:'avbig',src:src||DONUT,alt:name}),
      h('div',{class:'avcap'},name+(src?'':' \u00b7 no profile picture yet'))));
  }).catch(function(){toast('Could not load the picture')});
}
function zoomAv(name){var i=avImg(name);i.classList.add('zoomav');i.title='View profile picture';
  i.addEventListener('click',function(e){e.stopPropagation();viewAvatar(name)});return i}
function avImg(name,cls){
  var i=h('img',{class:cls||'av',src:DONUT});
  loadAv(name).then(function(s){if(s)i.src=s});
  return i;
}

/* ---------- IndexedDB ---------- */
function openDB(){return new Promise(function(res,rej){
  var r=indexedDB.open('chat_'+S.u.toLowerCase(),1);
  r.onupgradeneeded=function(){var d=r.result;d.createObjectStore('contacts',{keyPath:'id'});
    d.createObjectStore('messages',{keyPath:'mid'}).createIndex('chat','chat')};
  r.onsuccess=function(){S.db=r.result;res()};r.onerror=function(){rej(r.error)};});}
function tx(store,mode,fn){return new Promise(function(res,rej){
  var t=S.db.transaction(store,mode),q=fn(t.objectStore(store));
  t.oncomplete=function(){res(q&&q.result)};t.onerror=function(){rej(t.error)};});}
var dbPutContact=function(c){return tx('contacts','readwrite',function(s){return s.put(c)})};
var dbPutMsg=function(m){return tx('messages','readwrite',function(s){return s.put(m)})};
var dbDelMsg=function(id){return tx('messages','readwrite',function(s){return s.delete(id)})};
var dbGetMsg=function(id){return tx('messages','readonly',function(s){return s.get(id)})};
async function dbChat(id){var a=await tx('messages','readonly',function(s){return s.index('chat').getAll(id)});return a.sort(function(x,y){return x.ts-y.ts})}
function dbDelChat(id){return new Promise(function(res,rej){
  var t=S.db.transaction(['contacts','messages'],'readwrite');
  t.objectStore('contacts').delete(id);
  var st=t.objectStore('messages'),rq=st.index('chat').getAllKeys(id);
  rq.onsuccess=function(){rq.result.forEach(function(k){st.delete(k)})};
  t.oncomplete=function(){res()};t.onerror=function(){rej(t.error)};});}
async function pruneGone(){ // wipe local history of people whose accounts were deleted
  if(!S.u||!S.db||S.pruning)return;S.pruning=true;
  try{
    var names={};
    S.contacts.forEach(function(c){if(c.type==='user')names[c.name.toLowerCase()]=c.name});
    var all=await tx('messages','readonly',function(s){return s.getAll()});
    all.forEach(function(m){if(m.from&&m.from.toLowerCase()!==S.u.toLowerCase())names[m.from.toLowerCase()]=m.from});
    var list=Object.keys(names).map(function(k){return names[k]});
    var gone={};
    for(var i=0;i<list.length;i+=100){ // the server checks at most 100 names a call
      var r=await api('exists?u='+encodeURIComponent(list.slice(i,i+100).join(',')));
      if(!r.ok)return;(r.gone||[]).forEach(function(n){gone[n.toLowerCase()]=1});
    }
    if(!Object.keys(gone).length)return;
    // 1:1 chats with them: remove the contact and every message
    var dms=S.contacts.filter(function(c){return c.type==='user'&&gone[c.name.toLowerCase()]});
    for(var j=0;j<dms.length;j++){
      await dbDelChat(dms[j].id);
      S.contacts=S.contacts.filter(function(c){return c.id!==dms[j].id});
      if(S.cur===dms[j].id){S.cur=null;var sp=document.getElementById('split');if(sp)sp.classList.remove('chat-open')}
    }
    // their messages inside group chats
    var rest=all.filter(function(m){return m.from&&gone[m.from.toLowerCase()]&&!dms.some(function(d){return d.id===m.chat})});
    if(rest.length)await new Promise(function(res,rej){
      var t=S.db.transaction('messages','readwrite'),st=t.objectStore('messages');
      rest.forEach(function(m){st.delete(m.mid)});
      t.oncomplete=function(){res()};t.onerror=function(){rej(t.error)};});
    rest.forEach(function(m){if(FURL[m.mid]){URL.revokeObjectURL(FURL[m.mid]);delete FURL[m.mid]}});
    renderList();renderPane();
  }finally{S.pruning=false}
}
document.addEventListener('visibilitychange',function(){if(!document.hidden&&S.u){pruneGone().catch(function(){});purgeOld().catch(function(){})}});
var KEEP_MS=7*86400000; // messages (and their files, calls lines) are kept for 7 days
async function purgeOld(){
  if(!S.u||!S.db||S.purging)return;S.purging=true;
  try{
    var cut=Date.now()-KEEP_MS;
    var ids=await new Promise(function(res,rej){
      var t=S.db.transaction('messages','readonly'),q=t.objectStore('messages').openCursor(),out=[];
      q.onsuccess=function(){var cur=q.result;if(cur){if(cur.value.ts<cut)out.push(cur.key);cur.continue()}};
      t.oncomplete=function(){res(out)};t.onerror=function(){rej(t.error)}});
    if(!ids.length)return;
    await new Promise(function(res,rej){
      var t=S.db.transaction('messages','readwrite'),st=t.objectStore('messages');
      ids.forEach(function(k){st.delete(k)});
      t.oncomplete=function(){res()};t.onerror=function(){rej(t.error)}});
    ids.forEach(function(k){if(FURL[k]){URL.revokeObjectURL(FURL[k]);delete FURL[k]}});
    renderMsgs();
  }finally{S.purging=false}
}
async function loadContacts(){S.contacts=await tx('contacts','readonly',function(s){return s.getAll()})}
function contactById(id){return S.contacts.find(function(c){return c.id===id})}
async function upsertContact(c){var ex=contactById(c.id);
  if(ex){Object.assign(ex,c);c=ex}else{c=Object.assign({unread:0,muted:false,blocked:false,last:Date.now()},c);S.contacts.push(c)}
  await dbPutContact(c);return c}

/* ---------- session ---------- */
function logout(){if(S.call)endCall('end',null);clearInterval(S.purgeTimer);pushForget();clearInterval(S.pruneTimer);clearTimeout(S.wsRetry);var w0=S.ws;S.ws=null;if(w0)try{w0.close()}catch(e){}S.u=S.p=null;S.db=null;S.contacts=[];S.cur=null;localStorage.removeItem('sess');clearInterval(S.timer);go('login')}
async function startSession(u,p,avatar){
  S.u=u;S.p=p;S.stage={};S.me=avatar||null;
  localStorage.setItem('sess',JSON.stringify({u:u,p:p}));
  var acc=localStorage.getItem('accent_'+u.toLowerCase());
  if(acc&&!okAccent(acc)){localStorage.removeItem('accent_'+u.toLowerCase());acc=null}
  document.documentElement.style.setProperty('--accent',acc||'#7c5cff');
  await openDB();await loadContacts();
  clearInterval(S.timer);S.timer=setInterval(poll,30000);connectWS();poll();pruneGone().catch(function(){});purgeOld().catch(function(){});clearInterval(S.purgeTimer);S.purgeTimer=setInterval(function(){purgeOld().catch(function(){})},600000);clearInterval(S.pruneTimer);S.pruneTimer=setInterval(function(){pruneGone().catch(function(){})},300000);
  go('home');
}

/* ---------- push notifications ---------- */
var SWREG=null;
if('serviceWorker' in navigator)navigator.serviceWorker.register('/sw.js').then(function(r){SWREG=r}).catch(function(){});
function pushSupported(){return 'serviceWorker' in navigator&&'PushManager' in window&&'Notification' in window}
function isIOS(){return /iphone|ipad|ipod/i.test(navigator.userAgent)||(navigator.platform==='MacIntel'&&navigator.maxTouchPoints>1)}
function isStandalone(){return window.matchMedia('(display-mode: standalone)').matches||navigator.standalone===true}
function b64uBytes(t){t=t.replace(/-/g,'+').replace(/_/g,'/');while(t.length%4)t+='=';return Uint8Array.from(atob(t),function(c){return c.charCodeAt(0)})}
async function pushSub(){var r=SWREG||await navigator.serviceWorker.ready;return r.pushManager.getSubscription()}
async function pushEnable(){
  if(!pushSupported())throw new Error('This browser does not support notifications.');
  if(isIOS()&&!isStandalone())throw new Error('On iPhone, first add this site to your Home Screen (Share > Add to Home Screen), then open it from there.');
  var perm=await Notification.requestPermission();
  if(perm!=='granted')throw new Error('Notifications are blocked. Allow them in your browser settings.');
  var k=await fetch('/api/vapid').then(function(x){return x.json()});
  if(!k.key)throw new Error('Push is not configured on the server yet.');
  var reg=SWREG||await navigator.serviceWorker.ready;
  var sub=await pushSub();
  if(!sub)sub=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:b64uBytes(k.key)});
  var r=await api('pushsub',{sub:sub.toJSON()});
  if(!r.ok)throw new Error('Could not save the subscription.');
}
async function pushDisable(){
  var sub=await pushSub();if(!sub)return;
  await api('pushunsub',{endpoint:sub.endpoint});await sub.unsubscribe();
}
function pushForget(){ // on log out: stop this device getting the account's pushes
  if(!S.u||!pushSupported())return;
  var u=S.u,p=S.p;
  pushSub().then(function(sub){if(!sub)return;
    fetch('/api/pushunsub',{method:'POST',headers:{'content-type':'application/json','x-u':u,'x-p':p},body:JSON.stringify({endpoint:sub.endpoint})}).catch(function(){});
    return sub.unsubscribe()}).catch(function(){});
}
function localNotify(m,c){ // tab open but hidden: the socket is live so the server sends no push
  if(!document.hidden||!pushSupported()||Notification.permission!=='granted'||!SWREG)return;
  var group=c&&c.type==='group';
  var tx=m.text||(m.file?'\ud83d\udcce '+m.file.name:'');
  SWREG.showNotification(group?c.name:m.from,{body:group?m.from+': '+tx:tx,tag:m.chat,renotify:true,icon:'/icon.svg'}).catch(function(){});
}

/* ---------- calls: 1:1 WebRTC, signalling relayed through the inbox ---------- */
function noop(){}
function fmtDur(s){return Math.floor(s/60)+':'+String(s%60).padStart(2,'0')}
function callSig(cl,kind,data){return api('signal',{to:cl.peer,kind:kind,cid:cl.id,data:data==null?null:data}).catch(noop)}
async function logCall(peer,from,text,ts){ // a centred line in the chat, e.g. "Missed call"
  var id=peer.toLowerCase(),c=contactById(id)||await upsertContact({id:id,name:peer,type:'user'});
  var m={mid:'call-'+ts+'-'+Math.random().toString(36).slice(2,8),chat:id,from:from,text:text,ts:ts,sys:true};
  await dbPutMsg(m);if(!c.last||ts>c.last)c.last=ts;await dbPutContact(c);renderList();if(S.cur===id)renderMsgs();
}
async function getIce(){var r=await api('ice');return(r.iceServers&&r.iceServers.length)?r.iceServers:[{urls:'stun:stun.l.google.com:19302'}]}
function ringStart(){
  ringStop();
  try{var AC=window.AudioContext||window.webkitAudioContext,ctx=new AC();S.ringCtx=ctx;
    var beep=function(){var o=ctx.createOscillator(),g=ctx.createGain();o.frequency.value=440;g.gain.value=.15;o.connect(g);g.connect(ctx.destination);o.start();o.stop(ctx.currentTime+.4)};
    beep();S.ringT=setInterval(beep,1500)}catch(e){}
  if(navigator.vibrate)navigator.vibrate([400,200,400,200,400]);
}
function ringStop(){clearInterval(S.ringT);if(S.ringCtx){try{S.ringCtx.close()}catch(e){}S.ringCtx=null}if(navigator.vibrate)navigator.vibrate(0)}
function cbtn(icon,cls,title,fn){return h('button',{class:'cb '+cls,title:title,onclick:fn},icon)}
function callUI(){
  var cl=S.call;
  var rv=h('video',{class:'cremote'+(cl.video?'':' audio'),autoplay:'autoplay',playsinline:'playsinline'});
  var lv=h('video',{class:'clocal',autoplay:'autoplay',playsinline:'playsinline'});lv.muted=true;
  var st=h('div',{class:'cstat'}),btns=h('div',{class:'cbtns'});
  var root=h('div',{class:'callui'},rv,cl.video?lv:null,h('div',{class:'cinfo'},avImg(cl.peer),h('div',{class:'cname'},cl.peer),st),btns);
  document.body.append(root);cl.ui={root:root,rv:rv,lv:lv,st:st,btns:btns};drawCall();
}
function drawCall(){
  var cl=S.call;if(!cl||!cl.ui)return;var u=cl.ui;clearInterval(cl.tick);
  function label(){return cl.state==='connected'?fmtDur(Math.round((Date.now()-cl.t0)/1000)):cl.state==='calling'?'Calling\u2026':cl.state==='ringing'?'Incoming '+(cl.video?'video':'voice')+' call':'Connecting\u2026'}
  u.st.textContent=label();
  if(cl.state==='connected')cl.tick=setInterval(function(){u.st.textContent=label()},1000);
  u.btns.innerHTML='';
  if(cl.state==='ringing'){
    u.btns.append(cbtn('\ud83d\udcf5','red','Decline',function(){endCall('decline','Declined call')}),cbtn('\ud83d\udcde','green','Accept',acceptCall));
  }else{
    u.btns.append(cbtn(cl.muted?'\ud83d\udd07':'\ud83c\udfa4',cl.muted?'off':'','Mute',function(){
      cl.muted=!cl.muted;if(cl.local)cl.local.getAudioTracks().forEach(function(t){t.enabled=!cl.muted});drawCall()}));
    if(cl.video)u.btns.append(cbtn('\ud83d\udcf7',cl.camoff?'off':'','Camera',function(){
      cl.camoff=!cl.camoff;if(cl.local)cl.local.getVideoTracks().forEach(function(t){t.enabled=!cl.camoff});drawCall()}));
    u.btns.append(cbtn('\ud83d\udcf5','red','End',function(){endCall('end',cl.dir==='out'?'Cancelled call':null)}));
  }
}
function flushIce(cl){var q=cl.pending||[];cl.pending=[];q.forEach(function(c){cl.pc.addIceCandidate(c).catch(noop)})}
async function makePC(cl,wantVideo){
  var stream;
  try{stream=await navigator.mediaDevices.getUserMedia({audio:true,video:wantVideo?{facingMode:'user'}:false})}
  catch(e){if(!wantVideo)throw e;stream=await navigator.mediaDevices.getUserMedia({audio:true,video:false})} // no camera: audio only
  if(S.call!==cl){stream.getTracks().forEach(function(t){t.stop()});throw new Error('ended')}
  cl.local=stream;if(cl.ui&&cl.ui.lv)cl.ui.lv.srcObject=stream;
  var pc=new RTCPeerConnection({iceServers:await getIce()});cl.pc=pc;cl.outIce=[];cl.sigReady=false;
  stream.getTracks().forEach(function(t){pc.addTrack(t,stream)});
  pc.onicecandidate=function(e){if(!e.candidate)return;var c=e.candidate.toJSON();if(cl.sigReady)callSig(cl,'ice',c);else cl.outIce.push(c)};
  pc.ontrack=function(e){cl.remote=e.streams[0];if(cl.ui){cl.ui.rv.srcObject=cl.remote;var pl=cl.ui.rv.play&&cl.ui.rv.play();if(pl&&pl.catch)pl.catch(noop)}};
  pc.onconnectionstatechange=function(){
    var st=pc.connectionState;
    if(st==='connected'&&cl.state!=='connected'){cl.state='connected';cl.t0=Date.now();clearTimeout(cl.ring);drawCall()}
    if(st==='failed'&&S.call===cl)endCall('end','Call failed');
    if(st==='disconnected'){clearTimeout(cl.dc);cl.dc=setTimeout(function(){if(S.call===cl&&pc.connectionState==='disconnected')endCall('end','Connection lost')},8000)}
  };
  return pc;
}
function sigReady(cl){cl.sigReady=true;(cl.outIce||[]).forEach(function(c){callSig(cl,'ice',c)});cl.outIce=[]} // candidates go out only after the offer/answer
async function startCall(c,video){
  if(S.call){toast('You are already in a call');return}
  if(!(navigator.mediaDevices&&window.RTCPeerConnection)){toast('Calls are not supported in this browser',3500);return}
  var cl=S.call={id:Math.random().toString(36).slice(2,12),peer:c.name,dir:'out',video:video,state:'calling',pending:[]};
  callUI();
  try{
    var pc=await makePC(cl,video);
    var off=await pc.createOffer();await pc.setLocalDescription(off);
    var r=await api('signal',{to:cl.peer,kind:'offer',cid:cl.id,data:{sdp:pc.localDescription.toJSON(),video:video}});
    if(!r.ok){toast(r.status===404?'This user no longer exists':(r.error||'Could not call'),3000);if(r.status===404)pruneGone();cleanupCall(cl);return}
    sigReady(cl);
    cl.ring=setTimeout(function(){if(S.call===cl&&cl.state==='calling')endCall('end','No answer')},45000);
  }catch(e){
    if(S.call===cl){toast(e&&e.name==='NotAllowedError'?'Allow microphone access to make calls':e&&e.name==='NotFoundError'?'No microphone found':'Could not start the call',3500);cleanupCall(cl)}
  }
}
async function acceptCall(){
  var cl=S.call;if(!cl||cl.state!=='ringing')return;
  ringStop();clearTimeout(cl.ring);cl.state='connecting';drawCall();
  try{
    var pc=await makePC(cl,cl.video);
    await pc.setRemoteDescription(cl.offer);flushIce(cl);
    var ans=await pc.createAnswer();await pc.setLocalDescription(ans);
    await callSig(cl,'answer',pc.localDescription.toJSON());sigReady(cl);
  }catch(e){
    if(S.call===cl){toast(e&&e.name==='NotAllowedError'?'Allow microphone access to answer calls':'Could not start the call',3500);endCall('end','Call failed')}
  }
}
function cleanupCall(cl){
  clearTimeout(cl.ring);clearTimeout(cl.dc);clearInterval(cl.tick);ringStop();
  if(cl.local)cl.local.getTracks().forEach(function(t){t.stop()});
  if(cl.pc)try{cl.pc.close()}catch(e){}
  if(cl.ui)cl.ui.root.remove();
  if(S.call===cl)S.call=null;
}
function endCall(sigKind,logText){
  var cl=S.call;if(!cl||cl.ending)return;cl.ending=true;
  if(sigKind)callSig(cl,sigKind,null);
  var txt=cl.t0?((cl.dir==='out'?'Outgoing ':'Incoming ')+(cl.video?'video':'voice')+' call \u00b7 '+fmtDur(Math.round((Date.now()-cl.t0)/1000))):logText;
  var peer=cl.peer,dir=cl.dir;cleanupCall(cl);
  if(txt&&S.u)logCall(peer,dir==='out'?S.u:peer,txt,Date.now()).catch(noop);
}
async function handleCall(it){
  var kind=it.ck;
  if(kind==='offer'){
    var pc0=contactById(it.from.toLowerCase());if(pc0&&pc0.blocked)return;
    if(Date.now()-it.ts>60000){await logCall(it.from,it.from,'Missed call',it.ts);return} // came in while we were offline
    if(S.call){if(S.call.id!==it.cid)api('signal',{to:it.from,kind:'busy',cid:it.cid,data:null}).catch(noop);return}
    var cl=S.call={id:it.cid,peer:it.from,dir:'in',video:!!(it.data&&it.data.video),state:'ringing',offer:it.data&&it.data.sdp,pending:[]};
    callUI();ringStart();
    if(document.hidden&&SWREG&&window.Notification&&Notification.permission==='granted')
      SWREG.showNotification('Incoming call',{body:it.from+' is calling you',tag:'call',requireInteraction:true,icon:'/icon.svg'}).catch(noop);
    cl.ring=setTimeout(function(){if(S.call===cl&&cl.state==='ringing')endCall(null,'Missed call')},45000);
    return;
  }
  var c2=S.call;
  if(!c2||c2.id!==it.cid||c2.peer.toLowerCase()!==it.from.toLowerCase()||Date.now()-it.ts>60000)return;
  if(kind==='answer'){
    if(c2.dir!=='out'||!c2.pc||c2.pc.remoteDescription)return;
    await c2.pc.setRemoteDescription(it.data);flushIce(c2);
    if(c2.state==='calling'){c2.state='connecting';clearTimeout(c2.ring);drawCall()}
  }else if(kind==='ice'){
    if(c2.pc&&c2.pc.remoteDescription)c2.pc.addIceCandidate(it.data).catch(noop);else c2.pending.push(it.data);
  }else if(kind==='end'){
    endCall(null,c2.state==='ringing'?'Missed call':null);
  }else if(kind==='decline'){
    toast(c2.peer+' declined the call',3000);endCall(null,'Declined');
  }else if(kind==='busy'){
    toast(c2.peer+' is busy',3000);endCall(null,'Busy');
  }
}

/* ---------- navigation ---------- */
function go(v){S.view=v;$app.innerHTML='';$app.append(views[v]())}
var views={};

function field(label,type,id){
  return h('div',{class:'field'},h('label',{for:id},label),
    h('input',{class:'inp',id:id,type:type,placeholder:label,autocomplete:'off'}));}
function val(id){return document.getElementById(id).value}

views.login=function(){
  var err=h('div',{class:'err'});
  async function doLogin(){
    var u=val('lu').trim(),p=val('lp');
    if(!NAME_RE.test(u)||!NAME_RE.test(p)){err.textContent='Invalid username or password. '+RULE;return}
    var r=await api('login',null,true).catch(function(){return {}});
    r=await fetch('/api/login',{headers:{'x-u':u,'x-p':p}}).then(function(x){return x.json().then(function(j){j.ok=x.ok;return j})});
    if(!r.ok){err.textContent='Incorrect username or password.';return}
    startSession(r.u,p,r.avatar);
  }
  return h('div',{class:'center'},h('div',{class:'card'},
    h('h1',{},'Login'),
    h('div',{class:'fields'},field('Username','text','lu'),field('Password','password','lp')),
    h('div',{class:'mid'},h('button',{class:'btn',onclick:doLogin},'Login')),
    err,
    h('div',{class:'under'},h('button',{class:'linkbtn',onclick:function(){go('register')}},"Don't have an account yet? Click here to create a new account.")),
    h('div',{class:'under small'},h('button',{class:'linkbtn small',onclick:function(){go('forgot')}},'Forgot password'))));
};

views.forgot=function(){
  var out=h('div',{class:'err'});
  async function go2(){
    var r=await api('forgot',{u:val('fu').trim()},true);
    out.className='err';
    if(r.status===404||r.error){out.textContent='Not found';return}
    out.className='err ok';out.textContent='Your password starts with: '+r.hint;
  }
  return h('div',{class:'center'},backBtn(function(){go('login')}),h('div',{class:'card'},
    h('h1',{},'Forgot password'),field('Username','text','fu'),
    h('div',{class:'mid'},h('button',{class:'btn',onclick:go2},'Submit')),out));
};

views.register=function(){
  var err=h('div',{class:'err'});
  async function create(){
    var u=val('ru').trim(),p=val('rp'),p2=val('rp2');
    if(!NAME_RE.test(u)){err.textContent='Username: '+RULE;return}
    if(!NAME_RE.test(p)){err.textContent='Password: '+RULE;return}
    if(p!==p2){err.textContent='Passwords do not match.';return}
    var r=await api('register',{u:u,p:p},true);
    if(r.status===409){err.textContent='That username is already taken. Please select a new username.';return}
    if(!r.ok){err.textContent='Could not create account.';return}
    err.className='err ok';err.textContent='Account created!';toast('Account created!');
    setTimeout(function(){startSession(u,p,null)},1200);
  }
  return h('div',{class:'center'},backBtn(function(){go('login')}),h('div',{class:'card'},
    h('h1',{},'Create account'),
    h('div',{class:'fields'},field('Username','text','ru'),field('Password','password','rp'),field('Retype password','password','rp2')),
    h('div',{class:'mid'},h('button',{class:'btn',onclick:create},'Create account')),err));
};

/* ---------- profile ---------- */
views.profile=function(){
  var img=h('img',{class:'bigav',src:S.me||DONUT});
  return h('div',{},backBtn(function(){go('home')}),h('div',{class:'page'},
    h('h2',{style:'text-align:center'},S.u),img,
    h('div',{class:'mid'},h('button',{class:'btn',onclick:function(){go('change')}},'Change profile'))));
};
function resizeImg(file){return new Promise(function(res,rej){
  var img=new Image(),u=URL.createObjectURL(file);
  img.onload=function(){var n=512,c=document.createElement('canvas');c.width=c.height=n;
    var s=Math.min(img.width,img.height);
    c.getContext('2d').drawImage(img,(img.width-s)/2,(img.height-s)/2,s,s,0,0,n,n);
    URL.revokeObjectURL(u);res(c.toDataURL('image/jpeg',0.85))};
  img.onerror=function(){rej(new Error('bad image'))};img.src=u;});}
views.change=function(){
  var input=h('input',{type:'file',accept:'image/*',style:'display:none'});
  var drop=h('div',{class:'drop'},'Drag & drop an image here, or click to choose one');
  async function pick(file){
    if(!file||file.indexOf&&0)return;
    if(!file.type||file.type.indexOf('image/')!==0){toast('Please choose an image');return}
    var data;try{data=await resizeImg(file)}catch(e){toast('Could not read that image');return}
    drop.innerHTML='';drop.append(h('img',{src:data,style:'max-width:100%;max-height:300px;border-radius:10px'}));
    var yes=await confirmBox('Are you sure you want to change your profile picture?');
    if(!yes){go('change');return}
    var r=await api('avatar',{img:data});
    if(!r.ok){toast('Upload failed');go('change');return}
    S.me=data;delete avCache[S.u.toLowerCase()];toast('Profile updated');go('home');
  }
  drop.onclick=function(){input.click()};
  input.onchange=function(){pick(input.files[0])};
  drop.ondragover=function(e){e.preventDefault();drop.classList.add('over')};
  drop.ondragleave=function(){drop.classList.remove('over')};
  drop.ondrop=function(e){e.preventDefault();drop.classList.remove('over');pick(e.dataTransfer.files[0])};
  return h('div',{},backBtn(function(){go('profile')}),h('div',{class:'page'},h('h2',{style:'text-align:center'},'Change profile'),drop,input));
};

/* ---------- settings ---------- */
views.settings=function(){
  var last=localStorage.getItem('accent_'+S.u.toLowerCase());if(!okAccent(last))last='#7c5cff';
  var color=h('input',{type:'color',value:last});
  var cnote=h('div',{class:'small',style:'color:#ff6b6b;min-height:18px;margin-top:6px'});
  color.oninput=function(){
    if(!okAccent(color.value)){cnote.textContent='Black and white themes are not available. Pick another colour.';return}
    cnote.textContent='';last=color.value;document.documentElement.style.setProperty('--accent',last);
    localStorage.setItem('accent_'+S.u.toLowerCase(),last)};
  color.onchange=function(){if(!okAccent(color.value)){color.value=last;toast('Black and white themes are not available')}else cnote.textContent=''};
  var perr=h('div',{class:'err'});
  async function chpw(){
    var a=val('np'),b=val('np2');
    if(!NAME_RE.test(a)){perr.className='err';perr.textContent=RULE;return}
    if(a!==b){perr.className='err';perr.textContent='Passwords do not match.';return}
    var r=await api('password',{np:a});
    if(!r.ok){perr.className='err';perr.textContent='Could not change password.';return}
    S.p=a;localStorage.setItem('sess',JSON.stringify({u:S.u,p:a}));
    perr.className='err ok';perr.textContent='Password changed.';
  }
  var nst=h('div',{class:'small',style:'color:var(--mute)'});
  var nbtn=h('button',{class:'btn'},'Enable notifications');
  async function nrefresh(){
    var on=false;
    try{on=pushSupported()&&Notification.permission==='granted'&&!!await pushSub()}catch(e){}
    nbtn.textContent=on?'Turn off notifications':'Enable notifications';nbtn.dataset.on=on?'1':'';
    nst.textContent=!pushSupported()?'Not supported in this browser.':(isIOS()&&!isStandalone()?'On iPhone, add this site to your Home Screen first.':on?'Notifications are on for this device.':'Get a notification when a message arrives and the app is closed.');
  }
  nbtn.onclick=async function(){
    nbtn.disabled=true;
    try{if(nbtn.dataset.on){await pushDisable()}else{await pushEnable();toast('Notifications enabled')}}
    catch(e){toast(e.message||'Failed',3500)}
    nbtn.disabled=false;nrefresh();
  };
  nrefresh();
  async function del(){
    if(!await confirmBox('Delete your account permanently? This cannot be undone.'))return;
    var r=await api('delete',{});if(!r.ok){toast('Failed');return}
    var n='chat_'+S.u.toLowerCase();S.db.close();indexedDB.deleteDatabase(n);
    localStorage.removeItem('accent_'+S.u.toLowerCase());logout();toast('Account deleted');
  }
  return h('div',{},backBtn(function(){go('home')}),h('div',{class:'page'},h('h2',{},'Settings'),
    h('div',{class:'sec'},h('h3',{},'Theme colour'),color,cnote),
    h('div',{class:'sec'},h('h3',{},'Notifications'),nst,h('div',{},nbtn)),
    h('div',{class:'sec'},h('h3',{},'Privacy'),h('div',{class:'small',style:'color:var(--mute)'},'Messages, files and call history are deleted automatically after 7 days.')),
    h('div',{class:'sec'},h('h3',{},'Change password'),field('New password','password','np'),field('Retype new password','password','np2'),
      h('div',{},h('button',{class:'btn',onclick:chpw},'Change password')),perr),
    h('div',{class:'sec'},h('h3',{},'Account'),
      h('div',{},h('button',{class:'btn ghost',onclick:logout},'Log out')),
      h('div',{},h('button',{class:'btn danger',onclick:del},'Delete account')))));
};

/* ---------- home ---------- */
views.home=function(){
  var search=h('input',{class:'inp',placeholder:'Search users',oninput:function(){S.q=search.value;renderList()}});
  var split=h('div',{class:'split'+(S.cur?' chat-open':''),id:'split'},
    h('aside',{class:'left'},
      h('div',{class:'pad'},search,h('button',{class:'btn ghost',onclick:openFind},'+ Search users')),
      h('div',{class:'scroll',id:'clist'})),
    h('section',{class:'right',id:'pane'}));
  var prof=h('button',{class:'profbtn',title:'Profile',onclick:function(){go('profile')}},h('img',{src:S.me||DONUT}));
  setTimeout(function(){renderList();renderPane()},0);
  return h('div',{style:'height:100%'},
    h('header',{class:'top'},h('button',{class:'btn ghost',onclick:function(){go('settings')}},'\u2699 Settings'),h('strong',{},'Chat'),prof),split);
};

function closeMenus(){document.querySelectorAll('.menu').forEach(function(m){m.remove()})}
document.addEventListener('click',closeMenus);
function openMenu(btn,c){
  closeMenus();var r=btn.getBoundingClientRect();
  var m=h('div',{class:'menu',style:'top:'+(r.bottom+4)+'px;left:'+Math.max(8,r.right-140)+'px'},
    h('button',{onclick:function(){c.muted=!c.muted;dbPutContact(c);renderList()}},c.muted?'Unmute':'Mute'),
    h('button',{onclick:function(){c.blocked=!c.blocked;dbPutContact(c);renderList();renderPane()}},c.blocked?'Unblock':'Block'));
  document.body.append(m);
}
function renderList(){
  var box=document.getElementById('clist');if(!box)return;box.innerHTML='';
  var q=S.q.toLowerCase();
  S.contacts.filter(function(c){return c.name.toLowerCase().indexOf(q)>-1})
   .sort(function(a,b){return (b.last||0)-(a.last||0)}).forEach(function(c){
    var icon=c.type==='group'?h('div',{class:'gav'},c.name.slice(0,1).toUpperCase()):zoomAv(c.name);
    var dots=h('button',{class:'dots',title:'Options',onclick:function(e){e.stopPropagation();openMenu(dots,c)}},'\u22EE');
    box.append(h('div',{class:'contact'+(S.cur===c.id?' sel':''),onclick:function(){openChat(c.id)}},
      icon,h('span',{class:'nm'},c.name+(c.blocked?' (blocked)':'')),
      c.muted?h('span',{title:'Muted'},'\uD83D\uDD07'):null,
      c.unread&&!c.muted?h('span',{class:'badge'},String(c.unread)):null,dots));
  });
}
async function openChat(id){
  S.cur=id;var c=contactById(id);if(c&&c.unread){c.unread=0;dbPutContact(c)}
  var sp=document.getElementById('split');if(sp)sp.classList.add('chat-open');
  renderList();renderPane();
}
var FURL={};
function fmtSize(n){return n<1024?n+' B':n<1048576?(n/1024).toFixed(0)+' KB':(n/1048576).toFixed(1)+' MB'}
function fileUrl(m){return FURL[m.mid]||(FURL[m.mid]=URL.createObjectURL(m.blob))}
async function fetchFile(file){ // returns a Blob, or null if the server no longer has it
  var r=await fetch('/api/file?id='+encodeURIComponent(file.id),{headers:{'x-u':S.u,'x-p':S.p}});
  if(r.status===404)return null;if(!r.ok)throw new Error('download');
  return new Blob([await r.arrayBuffer()],{type:file.type||'application/octet-stream'});
}
// Files are only ever shown inline (img/video/audio) or saved via <a download>.
// They are never navigated to, so a malicious HTML/SVG file can't run on this site.
function fileEl(m){
  var f=m.file,t=f.type||'';
  if(!m.blob){
    var st=h('div',{class:'fs'},m.gone?'File expired on the server':fmtSize(f.size||0));
    var btn=m.gone?null:h('button',{class:'fa',onclick:async function(){
      btn.disabled=true;btn.textContent='...';
      try{var b=await fetchFile(f);if(!b){m.gone=true;await dbPutMsg(m);renderMsgs();return}
        m.blob=b;await dbPutMsg(m);renderMsgs()}catch(e){btn.disabled=false;btn.textContent='Retry';toast('Download failed')}}},'Download');
    return h('div',{class:'fcard'},h('div',{class:'fi'},'\ud83d\udcce'),h('div',{},h('div',{class:'fn'},f.name),st),btn);
  }
  var u=fileUrl(m);
  if(/^image\//.test(t))return h('a',{href:u,download:f.name,title:'Save '+f.name},h('img',{class:'fimg',src:u,alt:f.name}));
  if(/^video\//.test(t))return h('video',{class:'fvid',src:u,controls:'controls',preload:'metadata'});
  if(/^audio\//.test(t))return h('audio',{class:'faud',src:u,controls:'controls',preload:'metadata'});
  return h('div',{class:'fcard'},h('div',{class:'fi'},'\ud83d\udcc4'),h('div',{},h('div',{class:'fn'},f.name),h('div',{class:'fs'},fmtSize(f.size||m.blob.size))),
    h('a',{class:'fa',href:u,download:f.name},'Save'));
}
function bubble(m,c){
  if(m.sys){var sd=new Date(m.ts);return h('div',{class:'sysrow'},h('div',{class:'sysmsg'},m.text+' \u00b7 '+sd.getHours()+':'+String(sd.getMinutes()).padStart(2,'0')))}
  var mine=m.from.toLowerCase()===S.u.toLowerCase(),d=new Date(m.ts);
  return h('div',{class:'mrow '+(mine?'mine':'')},h('div',{class:'bubble'},
    c.type==='group'&&!mine?h('div',{class:'who'},m.from):null,m.file?fileEl(m):null,m.text||null,
    h('div',{class:'tm'},(m.edited?'edited \u00b7 ':'')+d.getHours()+':'+String(d.getMinutes()).padStart(2,'0'),
      h('button',{class:'mdots',title:'Message options',onclick:function(e){e.stopPropagation();openMsgMenu(e.currentTarget,m,c)}},'\u22ef'))));
}
async function renderMsgs(){ // redraw only the messages (keeps the typed text and staged files)
  var box=document.getElementById('msgs'),c=contactById(S.cur);if(!box||!c)return;
  var fromBottom=box.scrollHeight-box.scrollTop-box.clientHeight;
  var list=await dbChat(c.id);
  if(S.cur!==c.id||document.getElementById('msgs')!==box)return;
  box.innerHTML='';list.forEach(function(m){box.append(bubble(m,c))});
  box.scrollTop=box.scrollHeight-box.clientHeight-fromBottom;
}
function openMsgMenu(btn,m,c){
  closeMenus();var r=btn.getBoundingClientRect(),mine=m.from.toLowerCase()===S.u.toLowerCase();
  var top=r.bottom+4;if(top+130>window.innerHeight)top=Math.max(8,r.top-(mine?130:50));
  var to=c.type==='group'?c.id:c.name;
  var items=[];
  if(mine)items.push(h('button',{onclick:function(){editMsg(m,c,to)}},'Edit'));
  if(mine)items.push(h('button',{onclick:async function(){
    if(!await confirmBox('Delete this message for everyone?'))return;
    var r2=await api('unsend',{to:to,id:m.mid,fid:m.file?m.file.id:undefined});
    if(!r2.ok&&r2.status!==404){toast(r2.error||'Could not delete',3000);return}
    if(r2.status===404&&c.type==='user')pruneGone();
    await dbDelMsg(m.mid);if(FURL[m.mid]){URL.revokeObjectURL(FURL[m.mid]);delete FURL[m.mid]}renderMsgs();
  }},'Delete for everyone'));
  items.push(h('button',{onclick:async function(){
    if(!await confirmBox('Delete this message from this device only?'))return;
    await dbDelMsg(m.mid);if(FURL[m.mid]){URL.revokeObjectURL(FURL[m.mid]);delete FURL[m.mid]}renderMsgs();
  }},'Delete for me'));
  var menu=h('div',{class:'menu',style:'top:'+top+'px;left:'+Math.max(8,Math.min(r.right-170,window.innerWidth-178))+'px;min-width:170px'},items);
  document.body.append(menu);
}
function editMsg(m,c,to){
  var ov,inp=h('input',{class:'inp',value:m.text||'',maxlength:'2000'});
  async function save(){
    var t=inp.value.trim();
    if(!t&&!m.file){toast('A message cannot be empty');return}
    if(t===(m.text||'')){ov.close();return}
    var r=await api('edit',{to:to,id:m.mid,text:t});
    if(!r.ok){if(r.status===404&&c.type==='user')pruneGone();toast(r.error||'Could not edit',3000);return}
    m.text=t;m.edited=true;await dbPutMsg(m);ov.close();renderMsgs();
  }
  inp.onkeydown=function(e){if(e.key==='Enter')save()};
  ov=overlay(h('div',{class:'modal'},h('h3',{},'Edit message'),inp,
    h('div',{class:'row2'},h('button',{class:'btn ghost',onclick:function(){ov.close()}},'Cancel'),h('button',{class:'btn',onclick:save},'Save'))));
  inp.focus();
}
async function renderPane(){
  var pane=document.getElementById('pane');if(!pane)return;pane.innerHTML='';
  var c=contactById(S.cur);
  if(!c){pane.append(h('div',{class:'empty'},'No chat selected'));return}
  var to=c.type==='group'?c.id:c.name;
  var msgs=h('div',{class:'msgs',id:'msgs'});
  var inp=h('input',{class:'inp',placeholder:c.blocked?'You blocked this chat':'Message',disabled:c.blocked?'disabled':null});
  if(!c.blocked)inp.removeAttribute('disabled');
  S.stage=S.stage||{};
  var staged=S.stage[c.id]||(S.stage[c.id]=[]);       // files picked but not sent yet
  var stage=h('div',{class:'stage'}),turls=[],busy=false;
  function drawStage(){
    turls.forEach(function(u){URL.revokeObjectURL(u)});turls=[];stage.innerHTML='';
    stage.style.display=staged.length?'flex':'none';
    staged.forEach(function(f){
      var th=h('div',{class:'thumb sthumb',title:f.name});
      if(/^image\//.test(f.type)){var u=URL.createObjectURL(f);turls.push(u);th.append(h('img',{src:u,alt:f.name}))}
      else th.append(h('div',{class:'sname'},'\ud83d\udcc4 '+f.name));
      th.append(h('button',{class:'sx',title:'Remove',onclick:function(){var i=staged.indexOf(f);if(i>-1)staged.splice(i,1);drawStage()}},'\u2715'));
      stage.append(th);
    });
  }
  function addFiles(list){
    Array.from(list).forEach(function(f){
      if(!f.size){toast(f.name+' is empty');return}
      if(f.size>10*1048576){toast(f.name+' is larger than 10 MB');return}
      if(staged.length>=10){toast('You can attach up to 10 files at once');return}
      staged.push(f);
    });
    drawStage();
  }
  function clearToasts(){document.querySelectorAll('.toast').forEach(function(x){x.remove()})}
  async function sendFile(f,cap){ // true when sent
    toast('Sending '+f.name+'...',60000);
    try{
      var up=await fetch('/api/upload?to='+encodeURIComponent(to)+'&name='+encodeURIComponent(f.name)+'&type='+encodeURIComponent(f.type||'application/octet-stream'),
        {method:'POST',headers:{'x-u':S.u,'x-p':S.p},body:f});
      var uj=await up.json().catch(function(){return {}});
      if(!up.ok){clearToasts();if(up.status===404&&c.type==='user')pruneGone();toast(uj.error||'Upload failed',3500);return false}
      var r=await api('send',{to:to,text:cap,file:uj.file});
      clearToasts();
      if(!r.ok){toast(r.error||'Send failed',3500);return false}
      var m={mid:r.msg.id,chat:c.id,from:S.u,text:cap,ts:r.msg.ts,file:uj.file,blob:f.slice(0,f.size,uj.file.type)};
      await dbPutMsg(m);c.last=m.ts;dbPutContact(c);renderList();
      var box=document.getElementById('msgs');if(box&&S.cur===c.id){box.append(bubble(m,c));box.scrollTop=box.scrollHeight}
      return true;
    }catch(e){clearToasts();toast('Could not send file',3500);return false}
  }
  async function send(){
    if(busy||c.blocked)return;
    var t=inp.value.trim();
    if(!staged.length){
      if(!t)return;inp.value='';busy=true;
      try{
        var r=await api('send',{to:to,text:t});
        if(!r.ok){if(r.status===404&&c.type==='user'){toast('This user no longer exists');pruneGone();return}toast(r.error||'Send failed');inp.value=t;return}
        var m={mid:r.msg.id,chat:c.id,from:S.u,text:t,ts:r.msg.ts};
        await dbPutMsg(m);c.last=m.ts;dbPutContact(c);renderList();
        var box=document.getElementById('msgs');if(box&&S.cur===c.id){box.append(bubble(m,c));box.scrollTop=box.scrollHeight}
      }finally{busy=false}
      return;
    }
    busy=true;sendBtn.disabled=true;var cap=t;inp.value='';
    try{
      while(staged.length){
        var ok=await sendFile(staged[0],cap);
        if(!ok){if(cap)inp.value=cap;break}
        cap='';staged.shift();drawStage();
      }
    }finally{busy=false;sendBtn.disabled=!!c.blocked}
  }
  inp.onkeydown=function(e){if(e.key==='Enter')send()};
  inp.onpaste=function(e){var fl=(e.clipboardData&&e.clipboardData.files)||[];if(fl.length){e.preventDefault();addFiles(fl)}};
  pane.ondragover=function(e){e.preventDefault()};
  pane.ondrop=function(e){if(e.dataTransfer&&e.dataTransfer.files&&e.dataTransfer.files.length){e.preventDefault();if(!c.blocked)addFiles(e.dataTransfer.files)}};
  var pick=h('input',{type:'file',multiple:'multiple',style:'display:none'});
  pick.onchange=function(){var fs=Array.from(pick.files);pick.value='';addFiles(fs)};
  var attach=h('button',{class:'attach',title:'Attach a file',disabled:c.blocked?'disabled':null,onclick:function(){pick.click()}},'\ud83d\udcce');
  var sendBtn=h('button',{class:'btn',onclick:send,disabled:c.blocked?'disabled':null},'Send');
  var head=h('div',{class:'chead'},
    h('button',{class:'btn ghost backm',onclick:function(){S.cur=null;document.getElementById('split').classList.remove('chat-open');renderList();renderPane()}},'\u2190'),
    c.type==='group'?h('div',{class:'gav'},c.name.slice(0,1).toUpperCase()):zoomAv(c.name),
    h('strong',{},c.name),c.type==='group'?h('span',{class:'hint'},(c.members||[]).join(', ')):null,
    c.type==='user'&&!c.blocked?h('span',{class:'callbtns'},
      h('button',{class:'btn ghost',title:'Voice call',onclick:function(){startCall(c,false)}},'\ud83d\udcde'),
      h('button',{class:'btn ghost',title:'Video call',onclick:function(){startCall(c,true)}},'\ud83c\udfa5')):null);
  pane.append(head,msgs,stage,h('div',{class:'compose'},attach,pick,inp,sendBtn));
  drawStage();
  await renderMsgs();
  msgs.scrollTop=msgs.scrollHeight;
}

/* ---------- find users / groups ---------- */
function openFind(){
  var sel={},ov,token=0;
  var res=h('div',{class:'res',style:'min-height:90px;border:1px solid var(--line);border-radius:8px;overflow:hidden'});
  var q=h('input',{class:'inp',placeholder:'Type the exact username'});
  var gname=h('input',{class:'inp',placeholder:'Group name'});
  var chips=h('div',{class:'hint'});
  var timer;
  function drawChips(){
    chips.innerHTML='';var n=Object.keys(sel);
    chips.append(n.length?'Group members: ':'Tick \u201cAdd to group\u201d on users you find to start a group chat.');
    n.forEach(function(x){chips.append(h('button',{class:'linkbtn',title:'Remove',onclick:function(){delete sel[x];drawChips();run()}},x+' \u2715'),' ')});
  }
  async function run(){
    var t=q.value.trim(),my=++token;res.innerHTML='';
    if(!t){res.append(h('div',{class:'hint',style:'padding:14px'},'Type a full username to find someone.'));return}
    var r=await api('search?q='+encodeURIComponent(t));
    if(my!==token)return;res.innerHTML='';
    if(!r.users||!r.users.length){res.append(h('div',{class:'hint',style:'padding:14px'},'No user found with that exact name.'));return}
    r.users.forEach(function(n){
      var cb=h('input',{type:'checkbox',onchange:function(){if(cb.checked)sel[n]=1;else delete sel[n];drawChips()}});
      if(sel[n])cb.checked=true;
      res.append(h('div',{class:'contact',style:'cursor:default'},
        avImg(n,'av'),h('span',{class:'nm'},n),
        h('label',{class:'hint',style:'display:flex;gap:4px;align-items:center'},cb,'Add to group'),
        h('button',{class:'btn',onclick:async function(){
          await upsertContact({id:n.toLowerCase(),name:n,type:'user'});ov.close();renderList();openChat(n.toLowerCase())}},'Chat')));
    });
  }
  q.oninput=function(){clearTimeout(timer);timer=setTimeout(run,250)};
  async function mk(){
    var members=Object.keys(sel),name=gname.value.trim();
    if(members.length<2||!name){toast('Pick 2+ users and enter a group name');return}
    var r=await api('group',{name:name,members:members});
    if(!r.ok){toast(r.error||'Failed');return}
    await upsertContact({id:r.group.id,name:r.group.name,type:'group',members:r.group.members});
    ov.close();renderList();openChat(r.group.id);
  }
  ov=overlay(h('div',{class:'modal'},h('h3',{},'Search users'),q,res,chips,gname,
    h('div',{class:'row2'},h('button',{class:'btn ghost',onclick:function(){ov.close()}},'Close'),h('button',{class:'btn',onclick:mk},'Create group chat'))));
  drawChips();run();
}

/* ---------- incoming messages ---------- */
async function handle(it){
  if(it.t==='group'){await upsertContact({id:it.id,name:it.name,type:'group',members:it.members});return null}
  if(it.t==='call'){S.callChain=(S.callChain||Promise.resolve()).then(function(){return handleCall(it)}).catch(function(){});return null}
  if(it.t==='edit'||it.t==='del'){ // only the original sender may change a message
    var cid=it.to.indexOf('g:')===0?it.to:it.from.toLowerCase();
    var om=await dbGetMsg(it.id);
    if(!om||om.chat!==cid||om.from.toLowerCase()!==it.from.toLowerCase())return null;
    if(it.t==='edit'){if(!it.text&&!om.file)return null;om.text=String(it.text||'');om.edited=true;await dbPutMsg(om)}
    else{await dbDelMsg(it.id);if(FURL[it.id]){URL.revokeObjectURL(FURL[it.id]);delete FURL[it.id]}}
    S.dirty=true;return null;
  }
  if(it.t!=='msg')return null;
  var group=it.to.indexOf('g:')===0,id=group?it.to:it.from.toLowerCase();
  var c=contactById(id);
  if(!c)c=await upsertContact({id:id,name:group?'Group chat':it.from,type:group?'group':'user'});
  if(c.blocked)return null;
  if(await dbGetMsg(it.id))return null;
  var m={mid:it.id,chat:id,from:it.from,text:it.text,ts:it.ts};
  if(it.file){m.file=it.file;
    try{var fb=await fetchFile(it.file);if(fb)m.blob=fb;else m.gone=true}catch(e){} // network error: the Download button retries
  }
  await dbPutMsg(m);
  c.last=it.ts;if(S.cur!==id||document.hidden)c.unread=(c.unread||0)+1;
  await dbPutContact(c);return m;
}
var chain=Promise.resolve();
function receive(items){
  chain=chain.then(async function(){
    var keys=[];
    for(var i=0;i<items.length;i++){
      var m=null;try{m=await handle(items[i])}catch(e){}
      if(m&&m.from.toLowerCase()!==S.u.toLowerCase())localNotify(m,contactById(m.chat));
      keys.push(items[i].k);
      var box=document.getElementById('msgs');
      if(m&&m.chat===S.cur&&box){box.append(bubble(m,contactById(m.chat)));box.scrollTop=box.scrollHeight}
    }
    if(!keys.length)return;
    if(S.ws&&S.ws.readyState===1)S.ws.send(JSON.stringify({ack:keys}));else await api('ack',{keys:keys});
    renderList();
    if(S.dirty){S.dirty=false;renderMsgs()}
  }).catch(function(){});
}
function connectWS(){
  if(!S.u)return;clearTimeout(S.wsRetry);
  var ws=new WebSocket((location.protocol==='https:'?'wss://':'ws://')+location.host+'/ws?u='+encodeURIComponent(S.u));
  S.ws=ws;
  ws.onopen=function(){ws.send(JSON.stringify({auth:{u:S.u,p:S.p}}))};
  ws.onmessage=function(e){var d;try{d=JSON.parse(e.data)}catch(x){return}if(d.items&&d.items.length)receive(d.items)};
  ws.onclose=function(ev){if(S.ws!==ws||!S.u)return;if(ev.code===4001)return;S.wsRetry=setTimeout(connectWS,3000)};
}
async function poll(){ // safety net in case the socket is down
  if(!S.u||(S.ws&&S.ws.readyState===1))return;
  try{var r=await api('poll');if(r.status===401){logout();return}if(r.items&&r.items.length)receive(r.items)}catch(e){}
}

/* ---------- boot ---------- */
(async function(){
  var s=null;try{s=JSON.parse(localStorage.getItem('sess'))}catch(e){}
  if(s&&s.u&&s.p){
    var r=await fetch('/api/me',{headers:{'x-u':s.u,'x-p':s.p}}).then(function(x){return x.json().then(function(j){j.ok=x.ok;return j})}).catch(function(){return {}});
    if(r.ok){startSession(r.u,s.p,r.avatar);return}
    if(r.error==='auth'){ // wrong credentials, or the account was deleted on another device?
      var pr=await fetch('/api/profile?u='+encodeURIComponent(s.u)).catch(function(){return null});
      if(pr&&pr.status===404){indexedDB.deleteDatabase('chat_'+s.u.toLowerCase());localStorage.removeItem('accent_'+s.u.toLowerCase());localStorage.removeItem('sess')}
    }
  }
  go('login');
})();
</script></body></html>`;
