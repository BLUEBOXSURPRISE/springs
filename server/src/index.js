// Springs level server: accounts, uploaded levels, and admin ratings.
// One Durable Object holds everything in its SQLite database.
//
// Accounts
//   POST /register     { name, password }  -> { token, user }
//   POST /login        { name, password }  -> { token, user }
//   POST /logout       (auth)
//   GET  /me           (auth)              -> { user }
//   POST /admin/claim  (auth) { secret }   -> { user }   secret = the ADMIN_SECRET you set with `wrangler secret put`
// Levels
//   GET    /levels?tab=new|fabled|mine&rating=0..4&offset=N  -> { levels: [...], more }
//   GET    /levels/:id                    -> { level }  (includes data)
//   POST   /levels    (auth) { id?, name, data }  -> { id }  (id given = update your own upload; the admin can update any level)
//   DELETE /levels/:id (auth, owner or admin)
//   POST   /levels/:id/rate   (admin) { rating: 0..4 }  0 none, 1 white skull (ez), 2 blue (medium), 3 purple (hard), 4 red (absurd)
//   POST   /levels/:id/fabled (admin) { fabled: bool }

import { DurableObject } from 'cloudflare:workers';

const MAX_LEVELS_PER_USER = 100, PAGE = 30, MAX_DATA = 400000, SESSION_DAYS = 90;
const CORS = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization'
};
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'Content-Type': 'application/json', ...CORS } });
class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const fail = (status, msg) => { throw new HttpError(status, msg); };

const enc = new TextEncoder();
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const unhex = s => new Uint8Array(s.match(/../g).map(h => parseInt(h, 16)));
const randHex = n => hex(crypto.getRandomValues(new Uint8Array(n)));
async function sha256(s) { return hex(await crypto.subtle.digest('SHA-256', enc.encode(s))); }
async function hashPassword(pw, saltHex) {
    const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unhex(saltHex), iterations: 100000 }, key, 256);
    return hex(bits);
}
function sameString(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
    let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return d === 0;
}

function checkLevelData(d) {
    if (!d || typeof d !== 'object') fail(400, 'Level data is missing.');
    const { w, h, rows } = d;
    if (!Number.isInteger(w) || !Number.isInteger(h) || w < 20 || w > 500 || h < 12 || h > 200) fail(400, 'Level size is out of range.');
    if (!Array.isArray(rows) || rows.length !== h || rows.some(r => typeof r !== 'string' || r.length !== w)) fail(400, 'Level rows are broken.');
    const all = rows.join('');
    if (!all.includes('P')) fail(400, 'Your level needs a Start.');
    if (!all.includes('G')) fail(400, 'Your level needs a Goal.');
    const music = typeof d.music === 'string' ? d.music.slice(0, 24) : '';
    const s = JSON.stringify({ w, h, rows, signs: d.signs || {}, meta: d.meta || {}, music });
    if (s.length > MAX_DATA) fail(400, 'That level is too big to upload.');
    return s;
}

export class SpringsDO extends DurableObject {
    constructor(ctx, env) {
        super(ctx, env);
        this.env = env;
        this.sql = ctx.storage.sql;
        this.sql.exec(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
            salt TEXT, hash TEXT, admin INTEGER DEFAULT 0, created INTEGER)`);
        this.sql.exec('CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id INTEGER, created INTEGER)');
        this.sql.exec(`CREATE TABLE IF NOT EXISTS levels (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, name TEXT, data TEXT,
            rating INTEGER DEFAULT 0, fabled INTEGER DEFAULT 0, fabled_at INTEGER, created INTEGER, updated INTEGER)`);
        this.sql.exec('CREATE INDEX IF NOT EXISTS levels_created ON levels (created)');
        this.sql.exec('CREATE INDEX IF NOT EXISTS levels_user ON levels (user_id)');
        this.sql.exec('CREATE TABLE IF NOT EXISTS hits (k TEXT PRIMARY KEY, n INTEGER, reset INTEGER)');
    }
    rows(q, ...a) { return [...this.sql.exec(q, ...a)]; }
    one(q, ...a) { return this.rows(q, ...a)[0]; }

    // simple fixed-window rate limit
    limit(key, max, ms, msg) {
        const now = Date.now(), r = this.one('SELECT n, reset FROM hits WHERE k = ?', key);
        if (!r || r.reset < now) { this.sql.exec('INSERT OR REPLACE INTO hits (k, n, reset) VALUES (?, 1, ?)', key, now + ms); return; }
        if (r.n >= max) fail(429, msg || 'Slow down a bit and try again later.');
        this.sql.exec('UPDATE hits SET n = n + 1 WHERE k = ?', key);
    }

    async auth(req, required = true) {
        const m = (req.headers.get('Authorization') || '').match(/^Bearer ([0-9a-f]{64})$/);
        if (m) {
            const s = this.one('SELECT user_id, created FROM sessions WHERE token = ?', await sha256(m[1]));
            if (s && s.created > Date.now() - SESSION_DAYS * 864e5) {
                const u = this.one('SELECT id, name, admin FROM users WHERE id = ?', s.user_id);
                if (u) return u;
            }
        }
        if (required) fail(401, 'Please log in again.');
        return null;
    }
    pub(u) { return { name: u.name, admin: !!u.admin }; }
    async newSession(u) {
        const token = randHex(32);
        this.sql.exec('INSERT INTO sessions (token, user_id, created) VALUES (?, ?, ?)', await sha256(token), u.id, Date.now());
        return { token, user: this.pub(u) };
    }

    async fetch(req) {
        const url = new URL(req.url), path = url.pathname.replace(/\/+$/, '') || '/', M = req.method;
        const ip = req.headers.get('CF-Connecting-IP') || '?';
        try {
            if (M === 'GET' && path === '/') return json({ ok: true, service: 'springs-api' });
            const body = M === 'POST' ? await req.json().catch(() => ({})) : {};

            if (M === 'POST' && path === '/register') {
                this.limit('reg:' + ip, 5, 3600e3, 'Too many new accounts from here. Try again later.');
                const name = String(body.name || '').trim(), pw = String(body.password || '');
                if (!/^[A-Za-z0-9_]{3,16}$/.test(name)) fail(400, 'Username must be 3-16 letters, numbers or _.');
                if (pw.length < 6 || pw.length > 100) fail(400, 'Password must be at least 6 characters.');
                if (this.one('SELECT 1 AS x FROM users WHERE name = ?', name)) fail(409, 'That username is taken.');
                const salt = randHex(16), hash = await hashPassword(pw, salt);
                this.sql.exec('INSERT INTO users (name, salt, hash, created) VALUES (?, ?, ?, ?)', name, salt, hash, Date.now());
                return json(await this.newSession(this.one('SELECT id, name, admin FROM users WHERE name = ?', name)));
            }
            if (M === 'POST' && path === '/login') {
                this.limit('login:' + ip, 20, 600e3, 'Too many login attempts. Wait a few minutes.');
                const u = this.one('SELECT * FROM users WHERE name = ?', String(body.name || '').trim());
                if (!u || !sameString(await hashPassword(String(body.password || ''), u.salt), u.hash)) fail(401, 'Wrong username or password.');
                return json(await this.newSession(u));
            }
            if (M === 'POST' && path === '/logout') {
                const m = (req.headers.get('Authorization') || '').match(/^Bearer ([0-9a-f]{64})$/);
                if (m) this.sql.exec('DELETE FROM sessions WHERE token = ?', await sha256(m[1]));
                return json({ ok: true });
            }
            if (M === 'GET' && path === '/me') return json({ user: this.pub(await this.auth(req)) });
            if (M === 'POST' && path === '/admin/claim') {
                const u = await this.auth(req);
                this.limit('claim:' + ip, 5, 3600e3);
                if (!this.env.ADMIN_SECRET || !sameString(String(body.secret || ''), this.env.ADMIN_SECRET)) fail(403, 'Wrong admin code.');
                this.sql.exec('UPDATE users SET admin = 1 WHERE id = ?', u.id);
                return json({ user: { name: u.name, admin: true } });
            }

            if (M === 'GET' && path === '/levels') {
                const tab = url.searchParams.get('tab') || 'new', offset = Math.max(0, parseInt(url.searchParams.get('offset')) || 0);
                const rating = url.searchParams.get('rating');
                let where = '1=1', order = 'l.created DESC'; const args = [];
                if (tab === 'fabled') { where = 'l.fabled = 1'; order = 'l.fabled_at DESC'; }
                if (tab === 'mine') { const u = await this.auth(req); where = 'l.user_id = ?'; args.push(u.id); }
                if (rating !== null && rating !== '' && /^[0-4]$/.test(rating)) { where += ' AND l.rating = ?'; args.push(+rating); }
                const list = this.rows(`SELECT l.id, l.name, l.rating, l.fabled, l.created, l.updated, u.name AS author
                    FROM levels l JOIN users u ON u.id = l.user_id WHERE ${where} ORDER BY ${order} LIMIT ? OFFSET ?`, ...args, PAGE + 1, offset);
                return json({ levels: list.slice(0, PAGE).map(l => ({ ...l, fabled: !!l.fabled })), more: list.length > PAGE });
            }
            if (M === 'POST' && path === '/levels') {
                const u = await this.auth(req);
                this.limit('up:' + u.id, 40, 3600e3, 'Too many uploads this hour. Try again later.');
                const name = String(body.name || '').trim().slice(0, 32) || 'Untitled', data = checkLevelData(body.data), now = Date.now();
                if (body.id) {
                    const l = this.one('SELECT user_id FROM levels WHERE id = ?', +body.id);
                    if (l && (l.user_id === u.id || u.admin)) {   // admin edits keep the original author
                        this.sql.exec('UPDATE levels SET name = ?, data = ?, updated = ? WHERE id = ?', name, data, now, +body.id);
                        return json({ id: +body.id, updated: true });
                    }
                }
                const { n } = this.one('SELECT COUNT(*) AS n FROM levels WHERE user_id = ?', u.id);
                if (n >= MAX_LEVELS_PER_USER) fail(400, `You can upload up to ${MAX_LEVELS_PER_USER} levels. Delete one first.`);
                this.sql.exec('INSERT INTO levels (user_id, name, data, created, updated) VALUES (?, ?, ?, ?, ?)', u.id, name, data, now, now);
                return json({ id: this.one('SELECT last_insert_rowid() AS id').id });
            }
            let m = path.match(/^\/levels\/(\d+)(\/rate|\/fabled)?$/);
            if (m) {
                const id = +m[1], action = m[2];
                const l = this.one(`SELECT l.*, u.name AS author FROM levels l JOIN users u ON u.id = l.user_id WHERE l.id = ?`, id);
                if (!l) fail(404, 'That level no longer exists.');
                if (M === 'GET' && !action) {
                    return json({ level: { id: l.id, name: l.name, author: l.author, rating: l.rating, fabled: !!l.fabled, data: JSON.parse(l.data) } });
                }
                const u = await this.auth(req);
                if (M === 'DELETE' && !action) {
                    if (l.user_id !== u.id && !u.admin) fail(403, 'That is not your level.');
                    this.sql.exec('DELETE FROM levels WHERE id = ?', id);
                    return json({ ok: true });
                }
                if (!u.admin) fail(403, 'Only the admin can do that.');
                if (M === 'POST' && action === '/rate') {
                    const r = +body.rating;
                    if (!Number.isInteger(r) || r < 0 || r > 4) fail(400, 'Bad rating.');
                    this.sql.exec('UPDATE levels SET rating = ? WHERE id = ?', r, id);
                    return json({ ok: true, rating: r });
                }
                if (M === 'POST' && action === '/fabled') {
                    const f = body.fabled ? 1 : 0;
                    this.sql.exec('UPDATE levels SET fabled = ?, fabled_at = ? WHERE id = ?', f, f ? Date.now() : null, id);
                    return json({ ok: true, fabled: !!f });
                }
            }
            return json({ error: 'Not found.' }, 404);
        } catch (e) {
            if (e instanceof HttpError) return json({ error: e.message }, e.status);
            return json({ error: 'Server error. Try again in a bit.' }, 500);
        }
    }
}

export default {
    async fetch(req, env) {
        if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
        return env.DB.get(env.DB.idFromName('main')).fetch(req);
    }
};
