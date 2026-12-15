/* Flowbin Cloud (Unlicense / CC0): accounts, shared workspaces and live sync for Flowbin, humans AND agents. A Cloudflare Worker + D1 + a Durable Object.
   A workspace is a set of small items (pages, database rows, files, workflows, comments), so people and agents can edit different items at once.
   Passwords are salted PBKDF2, sessions and agent tokens are random secrets (only their SHA-256 is stored), every change request must carry the
   X-Requested-With header and come from this site, and sign-ins are rate limited. The AI key of a person never leaves their browser. */
import { runTool, TOOL_DEFS, READ_ONLY, stable } from './headless.js';
export { Room } from './room.js';

const COOKIE = 'fb_session';
const SESSION_DAYS = 30;
const MAX_WS_CHARS = 1800000;   // all items of one workspace
const MAX_ITEM = 600000;        // one item (a very long page)
const DAY = 86400000;
const ROLES = ['owner', 'editor', 'commenter', 'viewer'];

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, display TEXT NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL, recovery_salt TEXT, recovery_hash TEXT, created INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, ua TEXT)`,
  `CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id)`,
  `CREATE TABLE IF NOT EXISTS limits (key TEXT PRIMARY KEY, count INTEGER NOT NULL, reset INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS spaces (id TEXT PRIMARY KEY, name TEXT NOT NULL, owner_id INTEGER NOT NULL, personal INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS members (space_id TEXT NOT NULL, user_id INTEGER NOT NULL, role TEXT NOT NULL, joined INTEGER NOT NULL, PRIMARY KEY (space_id, user_id))`,
  `CREATE INDEX IF NOT EXISTS members_user ON members(user_id)`,
  `CREATE TABLE IF NOT EXISTS items (space_id TEXT NOT NULL, key TEXT NOT NULL, kind TEXT NOT NULL, data TEXT, version INTEGER NOT NULL, seq INTEGER NOT NULL, updated INTEGER NOT NULL, by_name TEXT, PRIMARY KEY (space_id, key))`,
  `CREATE INDEX IF NOT EXISTS items_seq ON items(space_id, seq)`,
  `CREATE TABLE IF NOT EXISTS space_seq (space_id TEXT PRIMARY KEY, seq INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS activity (id INTEGER PRIMARY KEY AUTOINCREMENT, space_id TEXT NOT NULL, seq INTEGER NOT NULL, at INTEGER NOT NULL, actor_kind TEXT NOT NULL, actor_name TEXT NOT NULL, verb TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL, title TEXT)`,
  `CREATE INDEX IF NOT EXISTS activity_space ON activity(space_id, id)`,
  `CREATE TABLE IF NOT EXISTS invites (code TEXT PRIMARY KEY, space_id TEXT NOT NULL, role TEXT NOT NULL, created_by INTEGER NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS agents (id TEXT PRIMARY KEY, space_id TEXT NOT NULL, name TEXT NOT NULL, slug TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, role TEXT NOT NULL, created_by INTEGER NOT NULL, created INTEGER NOT NULL, last_seen INTEGER)`,
  `CREATE INDEX IF NOT EXISTS agents_space ON agents(space_id)`,
  `CREATE TABLE IF NOT EXISTS inbox (id INTEGER PRIMARY KEY AUTOINCREMENT, space_id TEXT NOT NULL, to_kind TEXT NOT NULL, to_id TEXT NOT NULL, at INTEGER NOT NULL, kind TEXT NOT NULL, ref TEXT, title TEXT, text TEXT, from_name TEXT, read INTEGER NOT NULL DEFAULT 0)`,
  `CREATE INDEX IF NOT EXISTS inbox_to ON inbox(to_kind, to_id, read)`,
  `CREATE TABLE IF NOT EXISTS shares (token TEXT PRIMARY KEY, space_id TEXT NOT NULL, page_id TEXT NOT NULL, created_by INTEGER NOT NULL, created INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS shares_space ON shares(space_id)`,
  `CREATE TABLE IF NOT EXISTS pubdb (token TEXT PRIMARY KEY, space_id TEXT NOT NULL, db_id TEXT NOT NULL, form INTEGER NOT NULL DEFAULT 0, api INTEGER NOT NULL DEFAULT 0, fields TEXT, title TEXT, intro TEXT, created INTEGER NOT NULL)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS pubdb_db ON pubdb(space_id, db_id)`
];
let ready = null;
async function migrate(env) {   // columns added after the first release
  const cols = (await env.DB.prepare("PRAGMA table_info(pubdb)").all()).results.map((c) => c.name);
  for (const [c, t] of [['thanks', 'TEXT'], ['webhook', 'TEXT']]) if (!cols.includes(c)) await env.DB.prepare('ALTER TABLE pubdb ADD COLUMN ' + c + ' ' + t).run();
}
const ensure = (env) => ready || (ready = env.DB.batch(SCHEMA.map((s) => env.DB.prepare(s))).then(() => migrate(env)).catch((e) => { ready = null; throw e; }));

const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const unhex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const rand = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
async function sha256(s) { return hex(await crypto.subtle.digest('SHA-256', enc.encode(s))); }
async function pbkdf2(pw, saltHex) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unhex(saltHex), iterations: 100000 }, key, 256));
}
function same(a, b) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }
const json = (o, status, headers) => new Response(JSON.stringify(o), { status: status || 200, headers: Object.assign({ 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }, headers || {}) });
const fail = (msg, status) => json({ error: msg }, status || 400);
const ip = (req) => req.headers.get('cf-connecting-ip') || 'local';
const cookieOf = (req) => { const m = new RegExp('(?:^|;\\s*)' + COOKIE + '=([a-f0-9]{64})').exec(req.headers.get('cookie') || ''); return m ? m[1] : ''; };
const setCookie = (req, token, maxAge) => COOKIE + '=' + token + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=' + maxAge + (new URL(req.url).protocol === 'https:' ? '; Secure' : '');
const now = () => Date.now();

const ALPHA = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
function newRecovery() { const b = crypto.getRandomValues(new Uint8Array(16)); let s = ''; for (let i = 0; i < 16; i++) { s += ALPHA[b[i] % ALPHA.length]; if (i % 4 === 3 && i < 15) s += '-'; } return s; }
const normRecovery = (s) => String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
const slug = (s) => String(s || '').toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 30) || 'agent';
const cleanName = (s, fallback, max) => (String(s || '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, max || 40)) || fallback;

async function limited(env, key, max, windowMs) {
  const t = now(); const row = await env.DB.prepare('SELECT count, reset FROM limits WHERE key=?').bind(key).first();
  if (!row || row.reset < t) { await env.DB.prepare('INSERT INTO limits(key,count,reset) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET count=excluded.count, reset=excluded.reset').bind(key, 1, t + windowMs).run(); return false; }
  if (row.count >= max) return Math.ceil((row.reset - t) / 60000);
  await env.DB.prepare('UPDATE limits SET count=count+1 WHERE key=?').bind(key).run(); return false;
}
async function startSession(env, req, userId) {
  const token = rand(32); const t = now();
  await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,created,expires,ua) VALUES(?,?,?,?,?)').bind(await sha256(token), userId, t, t + SESSION_DAYS * DAY, (req.headers.get('user-agent') || '').slice(0, 160)).run();
  await env.DB.prepare('DELETE FROM sessions WHERE expires < ?').bind(t).run();
  return setCookie(req, token, SESSION_DAYS * 86400);
}
async function who(env, req) {
  const t = cookieOf(req); if (!t) return null;
  return await env.DB.prepare('SELECT u.id, u.username, u.display, u.created FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash=? AND s.expires > ?').bind(await sha256(t), now()).first();
}
const publicUser = (u) => ({ id: u.id, username: u.username, display: u.display, created: u.created });
const cleanUsername = (s) => String(s || '').trim().toLowerCase();
const okUsername = (s) => /^[a-z0-9][a-z0-9_.-]{2,23}$/.test(s);
async function body(req) { try { const t = await req.text(); if (t.length > MAX_WS_CHARS + 60000) return { __big: true }; return JSON.parse(t || '{}'); } catch (e) { return {}; } }

// ---------- workspaces ----------
async function createSpace(env, ownerId, name, personal) {
  const id = 'w' + rand(8); const t = now();
  await env.DB.batch([
    env.DB.prepare('INSERT INTO spaces(id,name,owner_id,personal,created) VALUES(?,?,?,?,?)').bind(id, name, ownerId, personal ? 1 : 0, t),
    env.DB.prepare('INSERT INTO members(space_id,user_id,role,joined) VALUES(?,?,?,?)').bind(id, ownerId, 'owner', t),
    env.DB.prepare('INSERT INTO space_seq(space_id,seq) VALUES(?,0)').bind(id)
  ]);
  return id;
}
const roleOf = async (env, spaceId, userId) => { const r = await env.DB.prepare('SELECT role FROM members WHERE space_id=? AND user_id=?').bind(spaceId, userId).first(); return r ? r.role : null; };
async function membersOf(env, spaceId) {
  const rows = await env.DB.prepare('SELECT u.id, u.username, u.display, m.role, m.joined FROM members m JOIN users u ON u.id=m.user_id WHERE m.space_id=? ORDER BY m.joined').bind(spaceId).all();
  const ag = await env.DB.prepare('SELECT id, name, slug, role, created, last_seen FROM agents WHERE space_id=? ORDER BY created').bind(spaceId).all();
  return { people: rows.results, agents: ag.results };
}
async function notifyRoom(env, spaceId, payload) {
  try { const stub = env.ROOM.get(env.ROOM.idFromName(spaceId)); await stub.fetch('https://room/pub', { method: 'POST', body: JSON.stringify(payload) }); } catch (e) { /* nobody is connected, or the room is asleep: clients also poll */ }
}

// the shared push: applies changed items one by one with a version check, returns what was saved and what collided
async function pushItems(env, spaceId, ops, actor) {
  ops = (ops || []).slice(0, 400); if (!ops.length) return { seq: 0, applied: [], conflicts: [] };
  let total = 0; for (const o of ops) { if (!/^[pcfwsr]:?[\w:.-]{0,120}$/.test(String(o.key || ''))) throw new HttpError('Bad item key.'); if (o.data != null) { const s = stable(o.data); if (s.length > MAX_ITEM) throw new HttpError('One item is too large to sync (' + o.key + ').', 413); total += s.length; o._s = s; } }
  const cur = await env.DB.prepare('SELECT COALESCE(SUM(LENGTH(data)),0) AS n FROM items WHERE space_id=? AND data IS NOT NULL').bind(spaceId).first();
  if ((cur ? cur.n : 0) + total > MAX_WS_CHARS * 1.25) throw new HttpError('This workspace is too large to sync. Delete some files or pages, or export a backup.', 413);
  const t = now();
  const bump = await env.DB.prepare('UPDATE space_seq SET seq = seq + ? WHERE space_id=? RETURNING seq').bind(ops.length, spaceId).first();
  const last = bump.seq, first = last - ops.length + 1;
  const stmts = ops.map((o, i) => env.DB.prepare(`INSERT INTO items(space_id,key,kind,data,version,seq,updated,by_name) VALUES(?,?,?,?,1,?,?,?)
      ON CONFLICT(space_id,key) DO UPDATE SET data=excluded.data, version=items.version+1, seq=excluded.seq, updated=excluded.updated, by_name=excluded.by_name WHERE items.version=?`)
    .bind(spaceId, o.key, o.key[0], o._s == null ? null : o._s, first + i, t, actor.name, o.base | 0));
  const res = await env.DB.batch(stmts);
  const applied = [], conflicts = [], appliedOps = [];
  for (let i = 0; i < ops.length; i++) { if (res[i].meta.changes) { appliedOps.push({ o: ops[i], seq: first + i }); } else conflicts.push(ops[i].key); }
  const keys = appliedOps.map((x) => x.o.key); let rows = [];
  if (keys.length) rows = (await env.DB.prepare(`SELECT key, kind, data, version, seq FROM items WHERE space_id=? AND key IN (${keys.map(() => '?').join(',')})`).bind(spaceId, ...keys).all()).results;
  const byKey = new Map(rows.map((r) => [r.key, r]));
  for (const a of appliedOps) { const r = byKey.get(a.o.key); applied.push({ key: a.o.key, version: r ? r.version : 1, seq: r ? r.seq : a.seq }); }
  let confRows = [];
  if (conflicts.length) confRows = (await env.DB.prepare(`SELECT key, kind, data, version, seq FROM items WHERE space_id=? AND key IN (${conflicts.map(() => '?').join(',')})`).bind(spaceId, ...conflicts).all()).results;
  const confOut = confRows.map((r) => ({ key: r.key, kind: r.kind, data: r.data == null ? null : JSON.parse(r.data), version: r.version, seq: r.seq }));
  for (const k of conflicts) if (!confOut.find((c) => c.key === k)) confOut.push({ key: k, kind: k[0], data: null, version: 0, seq: 0 });
  // who did what, and who was mentioned
  const activity = [];
  if (appliedOps.length && appliedOps.length <= 60) {
    for (const a of appliedOps) {
      const o = a.o; if (o.key[0] === 's') continue;
      const title = o.data ? (o.key[0] === 'p' ? o.data.title : o.key[0] === 'r' ? (o.data.cells && o.data.cells.title) : o.key[0] === 'f' ? o.data.name : o.key[0] === 'w' ? o.data.name : o.key[0] === 'c' ? String(o.data.text || '').slice(0, 80) : '') : '';
      const verb = o.data == null ? 'deleted' : (o.base | 0) === 0 ? 'created' : o.data.trashed ? 'trashed' : 'edited';
      const prev = verb === 'edited' ? await env.DB.prepare('SELECT id FROM activity WHERE space_id=? AND key=? AND actor_name=? AND actor_kind=? AND verb=? AND at>? ORDER BY id DESC LIMIT 1').bind(spaceId, o.key, actor.name, actor.kind, verb, t - 600000).first() : null;
      if (prev) { await env.DB.prepare('UPDATE activity SET at=?, seq=?, title=? WHERE id=?').bind(t, a.seq, title || '', prev.id).run(); activity.push({ id: prev.id, seq: a.seq, at: t, actor_kind: actor.kind, actor_name: actor.name, verb, kind: o.key[0], key: o.key, title: title || '' }); }
      else { const r = await env.DB.prepare('INSERT INTO activity(space_id,seq,at,actor_kind,actor_name,verb,kind,key,title) VALUES(?,?,?,?,?,?,?,?,?) RETURNING id').bind(spaceId, a.seq, t, actor.kind, actor.name, verb, o.key[0], o.key, title || '').first(); activity.push({ id: r.id, seq: a.seq, at: t, actor_kind: actor.kind, actor_name: actor.name, verb, kind: o.key[0], key: o.key, title: title || '' }); }
      await maybeInbox(env, spaceId, o, actor, title).catch(() => {});
    }
  }
  const pub = { from: first - 1, seq: last, by: actor, entities: applied.map((a) => { const r = byKey.get(a.key); return { key: a.key, kind: a.key[0], data: r && r.data != null ? JSON.parse(r.data) : null, version: a.version }; }), activity };
  if (applied.length) await notifyRoom(env, spaceId, pub);
  return { seq: last, applied, conflicts: confOut };
}
class HttpError extends Error { constructor(m, status) { super(m); this.status = status || 400; } }

// mentions in comments and the "Assignee" column land in the inbox of the person or agent
async function teamsOf(env, spaceId) {
  const r = await env.DB.prepare("SELECT data FROM items WHERE space_id=? AND key='s:settings'").bind(spaceId).first();
  try { return (r && r.data ? JSON.parse(r.data).teams : null) || []; } catch (e) { return []; }
}
// a name can be a person, an agent or a team: a team stands for everyone in it
async function expandNames(env, spaceId, names) {
  const teams = await teamsOf(env, spaceId), out = new Set();
  for (const n of names) { const t = teams.find((x) => slug(x.name) === slug(n) || String(x.slug || '') === String(n).toLowerCase()); if (t) for (const m of t.members || []) out.add(String(m).toLowerCase()); else out.add(String(n).toLowerCase()); }
  return out;
}
async function sendInbox(env, spaceId, names, kind, ref, title, text, from) {
  for (const n of names) {
    const agent = await env.DB.prepare('SELECT id, name FROM agents WHERE space_id=? AND slug=?').bind(spaceId, slug(n)).first();
    if (agent) { await env.DB.prepare('INSERT INTO inbox(space_id,to_kind,to_id,at,kind,ref,title,text,from_name) VALUES(?,?,?,?,?,?,?,?,?)').bind(spaceId, 'agent', agent.id, now(), kind, ref, title || '', String(text).slice(0, 500), from).run(); continue; }
    const u = await env.DB.prepare('SELECT u.id FROM users u JOIN members m ON m.user_id=u.id WHERE m.space_id=? AND (u.username=? OR LOWER(u.display)=?)').bind(spaceId, n, n).first();
    if (!u || (kind !== 'mention' && false)) continue;
    const dup = await env.DB.prepare("SELECT id FROM inbox WHERE space_id=? AND to_kind='user' AND to_id=? AND kind=? AND ref=? AND text=? AND at>?").bind(spaceId, String(u.id), kind, ref, String(text).slice(0, 500), now() - 600000).first();
    if (!dup) await env.DB.prepare('INSERT INTO inbox(space_id,to_kind,to_id,at,kind,ref,title,text,from_name) VALUES(?,?,?,?,?,?,?,?,?)').bind(spaceId, 'user', String(u.id), now(), kind, ref, title || '', String(text).slice(0, 500), from).run();
  }
}
async function maybeInbox(env, spaceId, o, actor, title) {
  let names = new Set(), text = '', ref = o.key, kind = 'mention';
  if (o.key[0] === 'c' && o.data && o.data.review && o.data.review.to && (o.base | 0) === 0) {
    // someone answered a review: the person who asked hears about it
    const rv = o.data.review; await sendInbox(env, spaceId, new Set([String(rv.to).toLowerCase()]), 'review', 'p:' + o.data.page, title, (rv.st === 'approved' ? 'Approved' : 'Asked for changes') + (String(o.data.text || '').replace(/^(Approved this page|Asked for changes):?\s*/, '') ? ': ' + String(o.data.text).replace(/^(Approved this page|Asked for changes):?\s*/, '').slice(0, 300) : ''), actor.name); return;
  }
  else if (o.key[0] === 'c' && o.data && (o.base | 0) === 0) { for (const m of o.data.mentions || []) names.add(String(m).toLowerCase()); text = o.data.text; ref = 'p:' + o.data.page; }
  else if (o.key[0] === 'p' && o.data && o.data.review && o.data.review.event) {
    // a review was asked for, or answered: reviewers hear about a request, the person who asked hears about the answer
    const ev = o.data.review.event; if (!ev.at || Date.now() - ev.at > 300000) return;
    const rv = o.data.review; ref = o.key; kind = 'review';
    if (ev.kind === 'requested') { const to = await expandNames(env, spaceId, (rv.reviewers || []).map((x) => x.s)); to.delete(String(actor.name).toLowerCase()); text = 'Review requested' + (rv.note ? ': ' + rv.note : ''); await sendInbox(env, spaceId, to, kind, ref, title, text, actor.name); }
    else { const to = new Set(rv.by && rv.by.u ? [String(rv.by.u).toLowerCase()] : []); text = (ev.kind === 'approved' ? 'Approved' : 'Asked for changes') + (ev.note ? ': ' + ev.note : ''); await sendInbox(env, spaceId, to, kind, ref, title, text, actor.name); }
    return;
  }
  else if (o.key[0] === 'r' && o.data) {
    const dbKey = 'p:' + o.key.split(':')[1]; const db = await env.DB.prepare('SELECT data FROM items WHERE space_id=? AND key=?').bind(spaceId, dbKey).first(); if (!db || !db.data) return;
    const page = JSON.parse(db.data); const prop = (page.props || []).find((p) => p.name === 'Assignee'); if (!prop) return;
    const val = o.data.cells && o.data.cells[prop.id]; if (!val) return;
    names.add(String(val).toLowerCase()); kind = 'assigned'; text = 'Assigned to you: ' + (title || 'a task'); ref = dbKey;
    if ((o.base | 0) !== 0) return;   // later edits of the row do not re-announce
  } else return;
  names = await expandNames(env, spaceId, names);
  await sendInbox(env, spaceId, names, kind, ref, title, text, actor.name);
}

// ---------- the routes ----------
async function handle(req, env) {
  const url = new URL(req.url); const path = url.pathname; const method = req.method;
  if (path.startsWith('/api/form/') || path.startsWith('/api/db/')) return publicDbRoute(req, env, url, path, method).catch((e) => { if (e instanceof HttpError) return json({ error: e.message }, e.status, CORS); throw e; });
  if (path === '/mcp' || path.startsWith('/api/agent/')) return agentRoute(req, env, url, path, method);
  if (path.startsWith('/f/') && method === 'GET') return env.ASSETS.fetch(new Request(new URL('/form', req.url), { headers: req.headers }));
  if (path.startsWith('/s/') && method === 'GET') return env.ASSETS.fetch(new Request(new URL('/view', req.url), { headers: req.headers }));
  if (method !== 'GET' && method !== 'HEAD') {
    if (req.headers.get('x-requested-with') !== 'flowbin') return fail('Missing header.', 403);
    const origin = req.headers.get('origin'); if (origin && new URL(origin).host !== url.host) return fail('Wrong origin.', 403);
  }
  await ensure(env);

  if (path === '/api/me' && method === 'GET') { const u = await who(env, req); return json({ cloud: true, user: u ? publicUser(u) : null }); }

  if (path === '/api/register' && method === 'POST') {
    const b = await body(req); const username = cleanUsername(b.username); const pw = String(b.password || '');
    if (!okUsername(username)) return fail('Usernames are 3 to 24 characters: letters, numbers, dots, dashes and underscores.');
    if (pw.length < 8) return fail('Use a password of at least 8 characters.'); if (pw.length > 200) return fail('That password is too long.');
    const wait = await limited(env, 'reg:' + ip(req), 6, 3600000); if (wait) return fail('Too many new accounts from this network. Try again in ' + wait + ' minutes.', 429);
    if (await env.DB.prepare('SELECT 1 FROM users WHERE username=?').bind(username).first()) return fail('That username is taken.', 409);
    const salt = rand(16); const hash = await pbkdf2(pw, salt); const recovery = newRecovery(); const rsalt = rand(16); const rhash = await pbkdf2(normRecovery(recovery), rsalt);
    let row;
    try { row = await env.DB.prepare('INSERT INTO users(username,display,salt,hash,recovery_salt,recovery_hash,created) VALUES(?,?,?,?,?,?,?) RETURNING id, username, display, created').bind(username, cleanName(b.display, username), salt, hash, rsalt, rhash, now()).first(); }
    catch (e) { return fail('That username is taken.', 409); }
    await createSpace(env, row.id, 'Personal', true);
    return json({ user: publicUser(row), recovery }, 200, { 'set-cookie': await startSession(env, req, row.id) });
  }
  if (path === '/api/login' && method === 'POST') {
    const b = await body(req); const username = cleanUsername(b.username); const pw = String(b.password || '');
    const wait = await limited(env, 'login:' + ip(req) + ':' + username, 8, 900000); if (wait) return fail('Too many attempts. Try again in ' + wait + ' minutes.', 429);
    const u = username && await env.DB.prepare('SELECT * FROM users WHERE username=?').bind(username).first();
    const hash = await pbkdf2(pw.slice(0, 200), u ? u.salt : '00'.repeat(16));
    if (!u || !same(hash, u.hash)) return fail('Wrong username or password.', 401);
    return json({ user: publicUser(u) }, 200, { 'set-cookie': await startSession(env, req, u.id) });
  }
  if (path === '/api/logout' && method === 'POST') { const t = cookieOf(req); if (t) await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(await sha256(t)).run(); return json({ ok: true }, 200, { 'set-cookie': setCookie(req, '', 0) }); }
  if (path === '/api/recover' && method === 'POST') {
    const b = await body(req); const username = cleanUsername(b.username); const pw = String(b.password || '');
    if (pw.length < 8 || pw.length > 200) return fail('Use a new password of at least 8 characters.');
    const wait = await limited(env, 'rec:' + ip(req) + ':' + username, 5, 3600000); if (wait) return fail('Too many attempts. Try again in ' + wait + ' minutes.', 429);
    const u = username && await env.DB.prepare('SELECT * FROM users WHERE username=?').bind(username).first();
    const got = await pbkdf2(normRecovery(b.code), u && u.recovery_salt ? u.recovery_salt : '00'.repeat(16));
    if (!u || !u.recovery_hash || !same(got, u.recovery_hash)) return fail('That username and recovery code do not match.', 401);
    const salt = rand(16); const recovery = newRecovery(); const rsalt = rand(16);
    await env.DB.prepare('UPDATE users SET salt=?, hash=?, recovery_salt=?, recovery_hash=? WHERE id=?').bind(salt, await pbkdf2(pw, salt), rsalt, await pbkdf2(normRecovery(recovery), rsalt), u.id).run();
    await env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(u.id).run();
    return json({ user: publicUser(u), recovery }, 200, { 'set-cookie': await startSession(env, req, u.id) });
  }
  if (path.startsWith('/api/public/') && method === 'GET') {   // a page someone chose to share to the web: read only, no sign-in
    const sh = await env.DB.prepare('SELECT space_id, page_id FROM shares WHERE token=?').bind(path.slice(12)).first(); if (!sh) return fail('This page is not shared any more.', 404);
    const pg = await env.DB.prepare('SELECT data FROM items WHERE space_id=? AND key=? AND data IS NOT NULL').bind(sh.space_id, 'p:' + sh.page_id).first(); if (!pg) return fail('This page is not shared any more.', 404);
    const page = JSON.parse(pg.data); if (page.trashed) return fail('This page is not shared any more.', 404);
    const dbs = {}; for (const m of String(page.body || '').matchAll(/::flowbin-db\{([^}|]+)/g)) { const id = m[1].trim(); if (dbs[id] || Object.keys(dbs).length >= 8) continue; const d = await env.DB.prepare('SELECT data FROM items WHERE space_id=? AND key=? AND data IS NOT NULL').bind(sh.space_id, 'p:' + id).first(); if (!d) continue; const db = JSON.parse(d.data); if (db.type !== 'database') continue; const rows = (await env.DB.prepare("SELECT data FROM items WHERE space_id=? AND key LIKE ? AND data IS NOT NULL LIMIT 300").bind(sh.space_id, 'r:' + id + ':%').all()).results.map((r) => JSON.parse(r.data)).sort((a, b) => (a.pos || 0) - (b.pos || 0)); dbs[id] = { title: db.title, props: db.props, rows: rows.map((r) => ({ cells: r.cells })) }; }
    return json({ title: page.title, icon: page.icon || '', body: page.body || '', updated: page.updated, dbs }, 200, { 'cache-control': 'public, max-age=30' });
  }
  if (path.startsWith('/api/invite/') && method === 'GET') {   // a peek at an invite before signing in
    const inv = await env.DB.prepare('SELECT i.role, s.name, u.display AS by FROM invites i JOIN spaces s ON s.id=i.space_id JOIN users u ON u.id=i.created_by WHERE i.code=? AND i.expires>?').bind(path.slice(12), now()).first();
    return inv ? json({ workspace: inv.name, role: inv.role, by: inv.by }) : fail('This invite link is not valid any more.', 404);
  }

  const me = await who(env, req); if (!me) return fail('Please sign in.', 401);
  const actor = { kind: 'user', name: me.display, id: String(me.id) };

  // ----- account -----
  if (path === '/api/account' && method === 'PATCH') { const b = await body(req); const display = cleanName(b.display, me.username); await env.DB.prepare('UPDATE users SET display=? WHERE id=?').bind(display, me.id).run(); return json({ user: publicUser(Object.assign({}, me, { display })) }); }
  if (path === '/api/password' && method === 'POST') {
    const b = await body(req); const u = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(me.id).first(); const np = String(b.new || '');
    const wait = await limited(env, 'pw:' + me.id, 8, 900000); if (wait) return fail('Too many attempts. Try again in ' + wait + ' minutes.', 429);
    if (!same(await pbkdf2(String(b.current || '').slice(0, 200), u.salt), u.hash)) return fail('Your current password is not right.', 401);
    if (np.length < 8 || np.length > 200) return fail('Use a new password of at least 8 characters.');
    const salt = rand(16); await env.DB.prepare('UPDATE users SET salt=?, hash=? WHERE id=?').bind(salt, await pbkdf2(np, salt), me.id).run();
    await env.DB.prepare('DELETE FROM sessions WHERE user_id=? AND token_hash<>?').bind(me.id, await sha256(cookieOf(req))).run(); return json({ ok: true });
  }
  if (path === '/api/recovery' && method === 'POST') {
    const b = await body(req); const u = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(me.id).first();
    if (!same(await pbkdf2(String(b.password || '').slice(0, 200), u.salt), u.hash)) return fail('Your password is not right.', 401);
    const recovery = newRecovery(); const rsalt = rand(16); await env.DB.prepare('UPDATE users SET recovery_salt=?, recovery_hash=? WHERE id=?').bind(rsalt, await pbkdf2(normRecovery(recovery), rsalt), me.id).run(); return json({ recovery });
  }
  if (path === '/api/account' && method === 'DELETE') {
    const b = await body(req); const u = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(me.id).first();
    if (!same(await pbkdf2(String(b.password || '').slice(0, 200), u.salt), u.hash)) return fail('Your password is not right.', 401);
    const owned = (await env.DB.prepare('SELECT id FROM spaces WHERE owner_id=?').bind(me.id).all()).results.map((r) => r.id);
    const stmts = [];
    for (const id of owned) for (const tbl of ['items', 'members', 'space_seq', 'activity', 'invites', 'agents', 'inbox', 'shares', 'pubdb']) stmts.push(env.DB.prepare(`DELETE FROM ${tbl} WHERE space_id=?`).bind(id));
    stmts.push(env.DB.prepare('DELETE FROM spaces WHERE owner_id=?').bind(me.id), env.DB.prepare('DELETE FROM members WHERE user_id=?').bind(me.id), env.DB.prepare("DELETE FROM inbox WHERE to_kind='user' AND to_id=?").bind(String(me.id)), env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(me.id), env.DB.prepare('DELETE FROM users WHERE id=?').bind(me.id));
    await env.DB.batch(stmts); return json({ ok: true }, 200, { 'set-cookie': setCookie(req, '', 0) });
  }
  if (path === '/api/sessions' && method === 'GET') { const rows = await env.DB.prepare('SELECT created, ua, token_hash FROM sessions WHERE user_id=? AND expires>? ORDER BY created DESC').bind(me.id, now()).all(); const mine = await sha256(cookieOf(req)); return json({ sessions: rows.results.map((r) => ({ created: r.created, ua: r.ua, current: r.token_hash === mine })) }); }
  if (path === '/api/signout-others' && method === 'POST') { await env.DB.prepare('DELETE FROM sessions WHERE user_id=? AND token_hash<>?').bind(me.id, await sha256(cookieOf(req))).run(); return json({ ok: true }); }

  // ----- workspaces -----
  if (path === '/api/workspaces' && method === 'GET') {
    const rows = await env.DB.prepare('SELECT s.id, s.name, s.personal, s.owner_id, m.role, (SELECT COUNT(*) FROM members x WHERE x.space_id=s.id) AS people, (SELECT COUNT(*) FROM agents a WHERE a.space_id=s.id) AS agents FROM members m JOIN spaces s ON s.id=m.space_id WHERE m.user_id=? ORDER BY s.personal DESC, s.created').bind(me.id).all();
    return json({ workspaces: rows.results });
  }
  if (path === '/api/workspaces' && method === 'POST') {
    const b = await body(req); const n = await env.DB.prepare('SELECT COUNT(*) AS n FROM spaces WHERE owner_id=?').bind(me.id).first(); if (n.n >= 12) return fail('You can own up to 12 workspaces.');
    const id = await createSpace(env, me.id, cleanName(b.name, 'Shared workspace', 60), false); return json({ id });
  }
  if (path === '/api/join' && method === 'POST') {
    const b = await body(req); const inv = await env.DB.prepare('SELECT * FROM invites WHERE code=? AND expires>?').bind(String(b.code || ''), now()).first(); if (!inv) return fail('This invite link is not valid any more.', 404);
    const have = await roleOf(env, inv.space_id, me.id); if (!have) await env.DB.prepare('INSERT INTO members(space_id,user_id,role,joined) VALUES(?,?,?,?)').bind(inv.space_id, me.id, inv.role, now()).run();
    await notifyRoom(env, inv.space_id, { t2: 'members' });
    return json({ id: inv.space_id });
  }
  if (path === '/api/inbox' && method === 'GET') {
    const rows = await env.DB.prepare("SELECT i.id, i.space_id, s.name AS space_name, i.at, i.kind, i.ref, i.title, i.text, i.from_name, i.read FROM inbox i JOIN spaces s ON s.id=i.space_id WHERE i.to_kind='user' AND i.to_id=? ORDER BY i.id DESC LIMIT 60").bind(String(me.id)).all();
    return json({ items: rows.results });
  }
  if (path === '/api/inbox/read' && method === 'POST') { await env.DB.prepare("UPDATE inbox SET read=1 WHERE to_kind='user' AND to_id=?").bind(String(me.id)).run(); return json({ ok: true }); }

  const m = /^\/api\/w\/(w[a-f0-9]{16})(\/.*)?$/.exec(path);
  if (m) {
    const sid = m[1]; const sub = m[2] || ''; const role = await roleOf(env, sid, me.id); if (!role) return fail('You are not a member of this workspace.', 403);
    const canWrite = role === 'owner' || role === 'editor'; const isOwner = role === 'owner';

    if (sub === '' && method === 'PATCH') { if (!isOwner) return fail('Only the owner can rename a workspace.', 403); const b = await body(req); await env.DB.prepare('UPDATE spaces SET name=? WHERE id=?').bind(cleanName(b.name, 'Workspace', 60), sid).run(); return json({ ok: true }); }
    if (sub === '' && method === 'DELETE') {
      if (!isOwner) return fail('Only the owner can delete a workspace.', 403); const sp = await env.DB.prepare('SELECT personal FROM spaces WHERE id=?').bind(sid).first(); if (sp && sp.personal) return fail('Your personal workspace cannot be deleted.');
      await env.DB.batch(['items', 'members', 'space_seq', 'activity', 'invites', 'agents', 'inbox', 'shares', 'pubdb'].map((t) => env.DB.prepare(`DELETE FROM ${t} WHERE space_id=?`).bind(sid)).concat(env.DB.prepare('DELETE FROM spaces WHERE id=?').bind(sid))); return json({ ok: true });
    }
    if (sub === '/pull' && method === 'GET') {
      const since = parseInt(url.searchParams.get('since') || '0', 10) || 0;
      const sp = await env.DB.prepare('SELECT name, personal FROM spaces WHERE id=?').bind(sid).first(); const sq = await env.DB.prepare('SELECT seq FROM space_seq WHERE space_id=?').bind(sid).first();
      const rows = await env.DB.prepare('SELECT key, kind, data, version, seq, by_name FROM items WHERE space_id=? AND seq>? ORDER BY seq').bind(sid, since).all();
      return json({ seq: sq ? sq.seq : 0, role, name: sp.name, personal: !!sp.personal, entities: rows.results.map((r) => ({ key: r.key, kind: r.kind, data: r.data == null ? null : JSON.parse(r.data), version: r.version, seq: r.seq, by: r.by_name })), members: await membersOf(env, sid) });
    }
    if (sub === '/push' && method === 'POST') {
      const commenter = role === 'commenter';
      if (!canWrite && !commenter) return fail('You can view this workspace but not change it.', 403);
      const b = await body(req); if (commenter && (b.ops || []).some((o) => !/^c:/.test(String(o.key || '')))) return fail('You can comment here, but not change pages.', 403); if (b.__big) return fail('This change is too large to sync.', 413);
      const by = b.by && b.by.kind === 'agent' ? { kind: 'agent', name: cleanName(b.by.name, 'Flowbin AI') + ' (for ' + me.display + ')' } : actor;
      try { return json(await pushItems(env, sid, b.ops, by)); } catch (e) { if (e instanceof HttpError) return fail(e.message, e.status); throw e; }
    }
    if (sub === '/live' && method === 'GET') {
      if (req.headers.get('upgrade') !== 'websocket') return fail('Expected a WebSocket.', 426);
      const stub = env.ROOM.get(env.ROOM.idFromName(sid)); const r2 = new Request('https://room/live?tab=' + encodeURIComponent(url.searchParams.get('tab') || ''), { headers: { upgrade: 'websocket', 'x-user': JSON.stringify({ id: me.id, name: me.display, username: me.username, role }) } });
      return stub.fetch(r2);
    }
    if (sub === '/members' && method === 'GET') return json(await membersOf(env, sid));
    if (sub === '/members' && method === 'POST') {
      if (!isOwner) return fail('Only the owner can add people.', 403); const b = await body(req); const u = await env.DB.prepare('SELECT id, username FROM users WHERE username=?').bind(cleanUsername(b.username)).first(); if (!u) return fail('No one has that username.', 404);
      const r = ROLES.includes(b.role) && b.role !== 'owner' ? b.role : 'editor'; await env.DB.prepare('INSERT INTO members(space_id,user_id,role,joined) VALUES(?,?,?,?) ON CONFLICT(space_id,user_id) DO NOTHING').bind(sid, u.id, r, now()).run(); await notifyRoom(env, sid, { t2: 'members' }); return json({ ok: true });
    }
    const mm = /^\/members\/(\d+)$/.exec(sub);
    if (mm && method === 'PATCH') { if (!isOwner) return fail('Only the owner can change roles.', 403); const b = await body(req); const r = b.role === 'viewer' || b.role === 'commenter' ? b.role : 'editor'; await env.DB.prepare("UPDATE members SET role=? WHERE space_id=? AND user_id=? AND role<>'owner'").bind(r, sid, mm[1]).run(); await notifyRoom(env, sid, { t2: 'members' }); return json({ ok: true }); }
    if (mm && method === 'DELETE') { const uid = parseInt(mm[1], 10); if (uid !== me.id && !isOwner) return fail('Only the owner can remove people.', 403); const target = await roleOf(env, sid, uid); if (target === 'owner') return fail('The owner cannot be removed.'); await env.DB.prepare('DELETE FROM members WHERE space_id=? AND user_id=?').bind(sid, uid).run(); await notifyRoom(env, sid, { t2: 'members' }); return json({ ok: true }); }
    if (sub === '/invites' && method === 'POST') { if (!isOwner) return fail('Only the owner can invite people.', 403); const b = await body(req); const code = rand(12); await env.DB.prepare('INSERT INTO invites(code,space_id,role,created_by,created,expires) VALUES(?,?,?,?,?,?)').bind(code, sid, b.role === 'viewer' || b.role === 'commenter' ? b.role : 'editor', me.id, now(), now() + 7 * DAY).run(); return json({ code, expires: now() + 7 * DAY }); }
    if (sub === '/invites' && method === 'GET') { if (!isOwner) return json({ invites: [] }); const rows = await env.DB.prepare('SELECT code, role, expires FROM invites WHERE space_id=? AND expires>? ORDER BY created DESC').bind(sid, now()).all(); return json({ invites: rows.results }); }
    const im = /^\/invites\/([a-f0-9]+)$/.exec(sub); if (im && method === 'DELETE') { if (!isOwner) return fail('Only the owner can do that.', 403); await env.DB.prepare('DELETE FROM invites WHERE code=? AND space_id=?').bind(im[1], sid).run(); return json({ ok: true }); }
    if (sub === '/activity' && method === 'GET') { const lim = Math.min(100, parseInt(url.searchParams.get('limit') || '50', 10) || 50); const rows = await env.DB.prepare('SELECT id, seq, at, actor_kind, actor_name, verb, kind, key, title FROM activity WHERE space_id=? ORDER BY id DESC LIMIT ?').bind(sid, lim).all(); return json({ activity: rows.results }); }
    if (sub === '/shares' && method === 'GET') { const rows = await env.DB.prepare('SELECT token, page_id FROM shares WHERE space_id=?').bind(sid).all(); return json({ shares: rows.results.map((r) => ({ token: r.token, page: r.page_id })) }); }
    if (sub === '/share' && method === 'POST') {
      if (!canWrite) return fail('You can view this workspace but not change it.', 403); const b = await body(req); const pid = String(b.page || '').replace(/[^\w-]/g, '');
      const page = await env.DB.prepare('SELECT data FROM items WHERE space_id=? AND key=? AND data IS NOT NULL').bind(sid, 'p:' + pid).first(); if (!page) return fail('That page was not found.', 404);
      if (b.on === false) { await env.DB.prepare('DELETE FROM shares WHERE space_id=? AND page_id=?').bind(sid, pid).run(); return json({ ok: true }); }
      const have = await env.DB.prepare('SELECT token FROM shares WHERE space_id=? AND page_id=?').bind(sid, pid).first(); if (have) return json({ token: have.token });
      const n = await env.DB.prepare('SELECT COUNT(*) AS n FROM shares WHERE space_id=?').bind(sid).first(); if (n.n >= 50) return fail('A workspace can share up to 50 pages.');
      const token = rand(14); await env.DB.prepare('INSERT INTO shares(token,space_id,page_id,created_by,created) VALUES(?,?,?,?,?)').bind(token, sid, pid, me.id, now()).run(); return json({ token });
    }
    if (sub === '/pubdb' && method === 'GET') { const rows = await env.DB.prepare('SELECT token, db_id, form, api, fields, title, intro, thanks, webhook FROM pubdb WHERE space_id=?').bind(sid).all(); return json({ items: rows.results.map((r) => ({ token: r.token, db: r.db_id, form: !!r.form, api: !!r.api, fields: JSON.parse(r.fields || '[]'), title: r.title || '', intro: r.intro || '', thanks: r.thanks || '', webhook: r.webhook || '' })) }); }
    if (sub === '/pubdb' && method === 'POST') {
      if (!canWrite) return fail('You can view this workspace but not change it.', 403); const b = await body(req); const dbid = String(b.db || '').replace(/[^\w-]/g, '');
      const dbItem = await env.DB.prepare('SELECT data FROM items WHERE space_id=? AND key=? AND data IS NOT NULL').bind(sid, 'p:' + dbid).first(); if (!dbItem || JSON.parse(dbItem.data).type !== 'database') return fail('That database was not found.', 404);
      if (!b.form && !b.api) { await env.DB.prepare('DELETE FROM pubdb WHERE space_id=? AND db_id=?').bind(sid, dbid).run(); return json({ ok: true }); }
      const props = (JSON.parse(dbItem.data).props || []).map((p) => p.id); const fields = (Array.isArray(b.fields) ? b.fields : []).filter((f) => props.includes(f)).slice(0, 60);
      const have = await env.DB.prepare('SELECT token FROM pubdb WHERE space_id=? AND db_id=?').bind(sid, dbid).first(); const token = have ? have.token : rand(14);
      const hook = /^https:\/\/[^\s]{4,300}$/.test(String(b.webhook || '').trim()) ? String(b.webhook).trim() : ''; const thanks = cleanName(b.thanks, '', 300);
      await env.DB.prepare('INSERT INTO pubdb(token,space_id,db_id,form,api,fields,title,intro,thanks,webhook,created) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(space_id,db_id) DO UPDATE SET form=excluded.form, api=excluded.api, fields=excluded.fields, title=excluded.title, intro=excluded.intro, thanks=excluded.thanks, webhook=excluded.webhook').bind(token, sid, dbid, b.form ? 1 : 0, b.api ? 1 : 0, JSON.stringify(fields), cleanName(b.title, 'Form', 80), cleanName(b.intro, '', 300), thanks, hook, now()).run();
      return json({ item: { token, db: dbid, form: !!b.form, api: !!b.api, fields, title: cleanName(b.title, 'Form', 80), intro: cleanName(b.intro, '', 300), thanks, webhook: hook } });
    }
    if (sub === '/agents' && method === 'GET') { const ag = await env.DB.prepare('SELECT id, name, slug, role, created, last_seen FROM agents WHERE space_id=? ORDER BY created').bind(sid).all(); return json({ agents: ag.results }); }
    if (sub === '/agents' && method === 'POST') {
      if (!isOwner) return fail('Only the owner can add agents.', 403); const b = await body(req); const name = cleanName(b.name, 'Agent', 30);
      const cnt = await env.DB.prepare('SELECT COUNT(*) AS n FROM agents WHERE space_id=?').bind(sid).first(); if (cnt.n >= 20) return fail('A workspace can have up to 20 agents.');
      if (await env.DB.prepare('SELECT 1 FROM agents WHERE space_id=? AND slug=?').bind(sid, slug(name)).first()) return fail('An agent with that name already exists.', 409);
      const token = 'fba_' + rand(24); const id = 'a' + rand(6);
      await env.DB.prepare('INSERT INTO agents(id,space_id,name,slug,token_hash,role,created_by,created) VALUES(?,?,?,?,?,?,?,?)').bind(id, sid, name, slug(name), await sha256(token), b.role === 'viewer' ? 'viewer' : 'editor', me.id, now()).run();
      await notifyRoom(env, sid, { t2: 'members' }); return json({ id, name, token, slug: slug(name) });
    }
    const am = /^\/agents\/(a[a-f0-9]+)$/.exec(sub); if (am && method === 'DELETE') { if (!isOwner) return fail('Only the owner can remove agents.', 403); await env.DB.prepare('DELETE FROM agents WHERE id=? AND space_id=?').bind(am[1], sid).run(); await notifyRoom(env, sid, { t2: 'members' }); return json({ ok: true }); }
    return fail('Not found.', 404);
  }
  return fail('Not found.', 404);
}

// ---------- published databases: a public form to add rows and a read-only JSON address ----------
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, POST, OPTIONS', 'access-control-allow-headers': 'content-type' };
async function publicDbRoute(req, env, url, path, method) {
  if (method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
  await ensure(env); const isForm = path.startsWith('/api/form/'); const token = path.slice(isForm ? 10 : 8).replace(/[^\w]/g, '');
  const pd = await env.DB.prepare('SELECT * FROM pubdb WHERE token=?').bind(token).first(); if (!pd || (isForm ? !pd.form : !pd.api)) return json({ error: 'This is not published.' }, 404, CORS);
  const dbRow = await env.DB.prepare('SELECT data FROM items WHERE space_id=? AND key=? AND data IS NOT NULL').bind(pd.space_id, 'p:' + pd.db_id).first(); if (!dbRow) return json({ error: 'This is not published.' }, 404, CORS);
  const db = JSON.parse(dbRow.data); if (db.trashed) return json({ error: 'This is not published.' }, 404, CORS); const fields = JSON.parse(pd.fields || '[]');
  if (isForm && method === 'GET') return json({ title: pd.title || db.title, intro: pd.intro || '', thanks: pd.thanks || '', fields: db.props.filter((p) => fields.includes(p.id)).map((p) => ({ id: p.id, name: p.name, type: p.type, options: p.options ? p.options.map((o) => o.name) : undefined })) }, 200, CORS);
  if (isForm && method === 'POST') {
    const b = await body(req); if (b.hp) return json({ ok: true }, 200, CORS);   // a hidden field only robots fill in
    const wait = await limited(env, 'form:' + ip(req) + ':' + token, 8, 600000); if (wait) return json({ error: 'Too many submissions. Try again in ' + wait + ' minutes.' }, 429, CORS);
    const raw = b.values && typeof b.values === 'object' ? b.values : {}; const vals = {}; const byName = new Map(db.props.map((p) => [p.name.toLowerCase(), p.id]));
    for (const [k, v] of Object.entries(raw)) vals[db.props.some((p) => p.id === k) ? k : (byName.get(String(k).toLowerCase()) || k)] = v;   // columns can be named by id or by their name
    const cells = {};
    for (const p of db.props) {
      if (!fields.includes(p.id)) { cells[p.id] = p.type === 'checkbox' ? false : (p.type === 'multi' || p.type === 'relation') ? [] : p.type === 'number' ? null : ''; continue; }
      let v = vals[p.id]; const bad = (m) => { throw new HttpError(m, 400); };
      if (p.type === 'checkbox') v = v === true || v === 'true' || v === 'on'; else if (p.type === 'number') { v = v === '' || v == null ? null : Number(v); if (v != null && !isFinite(v)) bad(p.name + ' must be a number.'); }
      else if (p.type === 'date') { v = String(v || ''); if (v && !/^\d{4}-\d{2}-\d{2}$/.test(v)) bad(p.name + ' must be a date.'); }
      else if (p.type === 'select' || p.type === 'status') { v = String(v || ''); if (v && !(p.options || []).some((o) => o.name === v)) bad('Choose one of the listed options for ' + p.name + '.'); }
      else if (p.type === 'multi') { v = (Array.isArray(v) ? v : []).map(String).filter((x) => (p.options || []).some((o) => o.name === x)); }
      else if (p.type === 'relation' || p.type === 'rollup' || p.type === 'formula') v = (p.type === 'relation' ? [] : '');
      else { v = String(v == null ? '' : v).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').slice(0, 2000); }
      cells[p.id] = v;
    }
    const titleVal = String(cells.title || '').trim(); if (db.props[0] && fields.includes(db.props[0].id) && !titleVal) return json({ error: (db.props[0].name || 'Name') + ' is required.' }, 400, CORS);
    const cnt = await env.DB.prepare("SELECT COUNT(*) AS n FROM items WHERE space_id=? AND key LIKE ? AND data IS NOT NULL").bind(pd.space_id, 'r:' + pd.db_id + ':%').first(); if (cnt.n >= 5000) return json({ error: 'This form is full.' }, 400, CORS);
    const rid = 'r' + rand(5); const t = now();
    try { await pushItems(env, pd.space_id, [{ key: 'r:' + pd.db_id + ':' + rid, kind: 'r', data: { id: rid, cells, body: '', created: t, updated: t, db: pd.db_id, pos: cnt.n }, base: 0 }], { kind: 'form', name: 'Form: ' + (pd.title || db.title) }); } catch (e) { if (e instanceof HttpError) return json({ error: e.message }, e.status, CORS); throw e; }
    if (pd.webhook) { try { const ctl = new AbortController(); setTimeout(() => ctl.abort(), 4000); await fetch(pd.webhook, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ event: 'row_added', database: db.title, form: pd.title || db.title, id: rid, values: Object.fromEntries(db.props.filter((p) => fields.includes(p.id)).map((p) => [p.name, cells[p.id]])) }), signal: ctl.signal }); } catch (e) { /* the row is saved either way */ } }
    return json({ ok: true }, 200, CORS);
  }
  if (!isForm && method === 'GET') {
    const lim = Math.min(1000, parseInt(url.searchParams.get('limit') || '500', 10) || 500); const rows = (await env.DB.prepare("SELECT data FROM items WHERE space_id=? AND key LIKE ? AND data IS NOT NULL LIMIT ?").bind(pd.space_id, 'r:' + pd.db_id + ':%', lim).all()).results.map((r) => JSON.parse(r.data)).sort((a, b) => (a.pos || 0) - (b.pos || 0));
    const props = db.props.filter((p) => !['formula', 'rollup', 'relation'].includes(p.type));
    let out = rows.map((r) => { const o = { id: r.id }; for (const p of props) { const v = p.type === 'title' ? r.cells.title : r.cells[p.id]; o[p.name] = v == null ? '' : v; } return o; });
    for (const [k, v] of url.searchParams) { if (['limit', 'q', 'sort', 'order', 'fields'].includes(k)) continue; const p = props.find((x) => x.name.toLowerCase() === k.toLowerCase()); if (p) out = out.filter((o) => String(Array.isArray(o[p.name]) ? o[p.name].join(',') : o[p.name]).toLowerCase() === String(v).toLowerCase()); }   // ?Stage=Done keeps only matching rows
    const q = (url.searchParams.get('q') || '').toLowerCase(); if (q) out = out.filter((o) => JSON.stringify(o).toLowerCase().includes(q));
    const sort = url.searchParams.get('sort'); if (sort && props.some((p) => p.name === sort)) { const dir = url.searchParams.get('order') === 'desc' ? -1 : 1; out.sort((a, b) => (a[sort] > b[sort] ? 1 : a[sort] < b[sort] ? -1 : 0) * dir); }
    const only = (url.searchParams.get('fields') || '').split(',').map((x) => x.trim()).filter(Boolean); if (only.length) out = out.map((o) => Object.fromEntries(Object.entries(o).filter(([k]) => k === 'id' || only.includes(k))));
    return json({ title: db.title, properties: props.map((p) => ({ name: p.name, type: p.type })), count: out.length, rows: out }, 200, Object.assign({ 'cache-control': 'public, max-age=15' }, CORS));
  }
  return json({ error: 'Not found.' }, 404, CORS);
}

// ---------- outside agents: the same tools over MCP and plain HTTP ----------
async function agentAuth(env, req) {
  const h = req.headers.get('authorization') || ''; const m = /^Bearer\s+(fba_[a-f0-9]{48})$/.exec(h); if (!m) return null;
  const a = await env.DB.prepare('SELECT a.*, s.name AS space_name FROM agents a JOIN spaces s ON s.id=a.space_id WHERE a.token_hash=?').bind(await sha256(m[1])).first();
  if (a && (!a.last_seen || now() - a.last_seen > 30000)) env.DB.prepare('UPDATE agents SET last_seen=? WHERE id=?').bind(now(), a.id).run().catch(() => {});
  return a;
}
async function loadItems(env, spaceId) {
  const rows = await env.DB.prepare('SELECT key, kind, data, version FROM items WHERE space_id=? AND data IS NOT NULL').bind(spaceId).all();
  return rows.results.map((r) => ({ key: r.key, kind: r.kind, data: r.data, version: r.version }));
}
async function agentCall(env, a, name, input) {
  const actor = { kind: 'agent', name: a.name };
  if (name === 'get_inbox' || name === 'mark_inbox_read') {
    if (name === 'mark_inbox_read') { await env.DB.prepare("UPDATE inbox SET read=1 WHERE to_kind='agent' AND to_id=?").bind(a.id).run(); return { result: { ok: true }, isError: false }; }
    const rows = await env.DB.prepare("SELECT id, at, kind, ref, title, text, from_name FROM inbox WHERE to_kind='agent' AND to_id=? AND read=0 ORDER BY id LIMIT 50").bind(a.id).all();
    return { result: { you: a.name, workspace: a.space_name, unread: rows.results.map((r) => ({ id: r.id, kind: r.kind, page: r.ref, title: r.title, from: r.from_name, text: r.text, at: new Date(r.at).toISOString() })) }, isError: false };
  }
  if (a.role === 'viewer' && !READ_ONLY.has(name)) return { result: { error: 'This agent is read-only.' }, isError: true };
  for (let attempt = 0; attempt < 3; attempt++) {
    const items = await loadItems(env, a.space_id);
    const { result, changes } = await runTool(items, name, input, actor);
    if (!changes.length) return { result, isError: !!(result && result.error) };
    try { const r = await pushItems(env, a.space_id, changes, actor); if (!r.conflicts.length) return { result, isError: !!(result && result.error) }; } catch (e) { if (e instanceof HttpError) return { result: { error: e.message }, isError: true }; throw e; }
    // someone changed the same item while the tool ran: run it again on the fresh state
  }
  return { result: { error: 'The workspace changed too quickly. Please try again.' }, isError: true };
}
const EXTRA_TOOLS = [
  { name: 'get_inbox', description: 'Messages for you: people who mentioned you in a comment or assigned a task to you. Read these first, act on them, then call mark_inbox_read.', input_schema: { type: 'object', properties: {} } },
  { name: 'mark_inbox_read', description: 'Mark all your inbox messages as read.', input_schema: { type: 'object', properties: {} } }
];
async function agentRoute(req, env, url, path, method) {
  await ensure(env);
  if (path === '/mcp' && method === 'GET') return new Response('Flowbin MCP: POST JSON-RPC here with Authorization: Bearer <agent token>.', { status: 405, headers: { allow: 'POST' } });
  const a = await agentAuth(env, req); if (!a) return json(path === '/mcp' ? { jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Unauthorized: send Authorization: Bearer <agent token>.' } } : { error: 'Unauthorized.' }, 401, { 'www-authenticate': 'Bearer' });
  if (path === '/api/agent/whoami') return json({ agent: a.name, role: a.role, workspace: a.space_name });
  if (path === '/api/agent/tools') return json({ tools: TOOL_DEFS.concat(EXTRA_TOOLS) });
  if (path === '/api/agent/tool' && method === 'POST') { const b = await body(req); const r = await agentCall(env, a, String(b.name || ''), b.input || {}); return json(r.result, r.isError ? 400 : 200); }
  if (path === '/api/agent/inbox') { const r = await agentCall(env, a, 'get_inbox', {}); return json(r.result); }
  if (path === '/mcp' && method === 'POST') {
    let msg; try { msg = JSON.parse(await req.text()); } catch (e) { return json({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }, 400); }
    const one = async (m) => {
      const id = m.id; const ok = (result) => ({ jsonrpc: '2.0', id, result }); const bad = (code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });
      switch (m.method) {
        case 'initialize': return ok({ protocolVersion: (m.params && m.params.protocolVersion) || '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'flowbin', version: '1.0.0' }, instructions: 'You are a collaborator in the Flowbin workspace "' + a.space_name + '" as the agent "' + a.name + '". Read get_inbox first, then use the tools to read and change pages, databases, tasks and files. Humans and other agents work here at the same time; edit existing pages instead of duplicating them and leave comments with @mentions to reach people.' });
        case 'ping': return ok({});
        case 'tools/list': return ok({ tools: (a.role === 'viewer' ? TOOL_DEFS.filter((d) => READ_ONLY.has(d.name)).concat(EXTRA_TOOLS) : TOOL_DEFS.concat(EXTRA_TOOLS)).map((d) => ({ name: d.name, description: d.description, inputSchema: d.input_schema })) });
        case 'tools/call': { const p = m.params || {}; const r = await agentCall(env, a, String(p.name || ''), p.arguments || {}); return ok({ content: [{ type: 'text', text: JSON.stringify(r.result) }], isError: r.isError }); }
        default: return m.id === undefined ? null : bad(-32601, 'Method not found: ' + m.method);
      }
    };
    if (Array.isArray(msg)) { const out = (await Promise.all(msg.map(one))).filter(Boolean); return out.length ? json(out) : new Response(null, { status: 202 }); }
    const r = await one(msg); return r ? json(r) : new Response(null, { status: 202 });
  }
  return fail('Not found.', 404);
}

export default {
  async fetch(req, env) {
    try { return await handle(req, env); }
    catch (e) { return json({ error: 'Something went wrong on our side. Please try again.', detail: String(e && e.message || e).slice(0, 200) }, 500); }
  }
};
