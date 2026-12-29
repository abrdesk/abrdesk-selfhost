// Sign-in with the organisation's own identity provider (AUTH_MODE=oidc; docs/PLAN-open-source.md
// 6.2). Off unless AUTH_MODE=oidc: USSO and local sign-in do not use this file.
//
// OpenID Connect, Authorization Code flow with PKCE (S256), state and nonce. Settings:
//   OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET   required (web/selfhost.js stops the start)
//   OIDC_ADMIN_EMAILS    the administrators' addresses, separated by commas
//   OIDC_REVOKE_TOKEN    optional: the key of POST /internal/oidc/revoke (32 characters or more)
//   APP_URL              this server's public address; the provider returns to {APP_URL}/login/callback
//
// Who a person is: the issuer and `sub`, never the e-mail (an address can be given to another
// person). The e-mail only decides the administrator role, and only when the provider says
// email_verified: true. The role is read again on every request.
//
// The session is a signed cookie {sub, at, exp, jti}. `at` is when the sign-in STARTED, so a
// revocation that comes while a sign-in is under way ends that sign-in too. Revocations and
// sign-outs are kept in the gateway's database: a restart does not bring a session back.
const crypto = require('crypto');
const { extractJwtParts, verifySignature } = require('./usso-jwt');
const { safeNext } = require('./local-auth');

const COOKIE = '__Host-abrdesk_session';
const FLOW_COOKIE = '__Host-abrdesk_signin';
const FLOW_MS = 10 * 60 * 1000;
const META_MS = 3600 * 1000;
const JWKS_MIN_MS = 10 * 1000;       // an unknown key id asks the provider again at most this often
const SKEW_S = 60;
// Public-key signatures only: never "none", never HS* (the client secret as a signing key)
const ALGS = new Set(['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA', 'Ed25519']);

const hmac = (key, text) => crypto.createHmac('sha256', key).update(text).digest();
const random = () => crypto.randomBytes(32).toString('base64url');
const sameText = (a, b) => crypto.timingSafeEqual(hmac('compare', String(a)), hmac('compare', String(b)));
const emailOf = (v) => (typeof v === 'string' ? v.trim().toLowerCase() : '');
const userIdOf = (issuer, sub) => 'oidc-' + crypto.createHash('sha256').update(JSON.stringify([issuer, sub])).digest('hex').slice(0, 32);
const revokeTokenOf = (env) => env.OIDC_REVOKE_TOKEN || hmac(String(env.SESSION_SECRET || ''), 'oidc-revoke').toString('hex');

class OidcError extends Error {
    constructor(cause, message = cause) { super(message); this.cause = cause; }
}

function readCookie(header, name) {
    for (const part of String(header || '').split(';')) {
        const i = part.indexOf('=');
        if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
    }
    return null;
}

const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);
// https only; http is accepted for this machine alone (tests, development)
function checkedUrl(raw, what) {
    let u;
    try { u = new URL(raw); } catch (e) { throw new Error(`${what} must be a full https address`); }
    if (u.protocol !== 'https:' && !(u.protocol === 'http:' && LOOPBACK.has(u.hostname))) throw new Error(`${what} must be an https address`);
    if (u.username || u.password) throw new Error(`${what} must not hold a user name or password`);
    return u;
}

// The keys of the provider that may have signed this token
function keysFor(jwks, header) {
    return (Array.isArray(jwks.keys) ? jwks.keys : []).filter((k) => k && (header.kid === undefined || k.kid === header.kid)
        && (!k.use || k.use === 'sig') && (!k.alg || k.alg === header.alg));
}

// The ID token's checks (OpenID Connect Core 3.1.3.7). -> its claims, or throws an OidcError.
// jwksOf(refresh): the provider's keys; asked again once when the key is not among them.
async function verifyIdToken(token, { jwksOf, issuer, clientId, nonce, now = Date.now }) {
    let parts;
    try { parts = extractJwtParts(token); } catch (e) { throw new OidcError('format'); }
    const { header, payload, signature, signingInput } = parts;
    if (!ALGS.has(header.alg)) throw new OidcError('algorithm');
    if (header.crit !== undefined) throw new OidcError('format');
    let keys = keysFor(await jwksOf(false), header);
    if (!keys.length) keys = keysFor(await jwksOf(true), header);
    const signed = keys.some((key) => {
        try { return verifySignature({ alg: header.alg, key, data: signingInput, signature }); } catch (e) { return false; }
    });
    if (!signed) throw new OidcError('signature');
    if (payload.iss !== issuer) throw new OidcError('issuer');
    const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!aud.includes(clientId)) throw new OidcError('audience');
    if (aud.length > 1 && payload.azp === undefined) throw new OidcError('audience');
    if (payload.azp !== undefined && payload.azp !== clientId) throw new OidcError('audience');
    const t = now() / 1000;
    if (!Number.isFinite(payload.exp) || payload.exp <= t) throw new OidcError('expired');
    if (!Number.isFinite(payload.iat) || payload.iat > t + SKEW_S) throw new OidcError('issued_at');
    if (payload.nbf !== undefined && !(payload.nbf <= t + SKEW_S)) throw new OidcError('issued_at');
    if (typeof payload.nonce !== 'string' || !nonce || payload.nonce !== nonce) throw new OidcError('nonce');
    if (typeof payload.sub !== 'string' || !payload.sub || payload.sub.length > 255) throw new OidcError('subject');
    return payload;
}

// Created only with AUTH_MODE=oidc, so the hosted database does not change
const TABLES = `
    CREATE TABLE IF NOT EXISTS oidc_users (
        id TEXT PRIMARY KEY, issuer TEXT NOT NULL, sub TEXT NOT NULL,
        email TEXT, email_verified INTEGER NOT NULL DEFAULT 0, name TEXT,
        signed_in_at INTEGER, revoked_at INTEGER);
    CREATE INDEX IF NOT EXISTS ix_oidc_users_email ON oidc_users(email);
    CREATE TABLE IF NOT EXISTS oidc_signed_out (jti TEXT PRIMARY KEY, exp INTEGER NOT NULL);`;

function createOidcAuth(env = process.env, { now = Date.now, fetchJson = null, log = (e) => console.log(JSON.stringify(e)) } = {}) {
    const issuer = String(env.OIDC_ISSUER || '').trim();
    const clientId = String(env.OIDC_CLIENT_ID || '').trim();
    const clientSecret = String(env.OIDC_CLIENT_SECRET || '');
    const secret = String(env.SESSION_SECRET || '');
    checkedUrl(issuer, 'OIDC_ISSUER');
    if (!clientId || !clientSecret.trim()) throw new Error('AUTH_MODE=oidc needs OIDC_CLIENT_ID and OIDC_CLIENT_SECRET');
    if (secret.length < 32) throw new Error('SESSION_SECRET must be 32 characters or more (openssl rand -hex 32)');
    if (!env.APP_URL) throw new Error('AUTH_MODE=oidc needs APP_URL (the public https address of this server)');
    const origin = checkedUrl(env.APP_URL, 'APP_URL').origin;
    const hours = Number(env.SESSION_HOURS || 12);
    if (!(hours > 0 && hours <= 168)) throw new Error('SESSION_HOURS must be a number above 0 and at most 168');
    if (env.OIDC_REVOKE_TOKEN && env.OIDC_REVOKE_TOKEN.length < 32) throw new Error('OIDC_REVOKE_TOKEN must be 32 characters or more');
    const admins = new Set(String(env.OIDC_ADMIN_EMAILS || '').split(',').map(emailOf).filter(Boolean));
    for (const a of admins) if (!/^[^@\s]+@[^@\s]+$/.test(a)) throw new Error('OIDC_ADMIN_EMAILS must be e-mail addresses separated by commas');
    const redirectUri = origin + '/login/callback';
    const signKey = hmac(secret, 'oidc-session|' + issuer);
    const flowKey = hmac(secret, 'oidc-flow|' + issuer);
    const revokeToken = revokeTokenOf(env);

    // ---- The provider: its settings and keys, kept for an hour ----
    const getJson = fetchJson || (async (url, opts = {}) => {
        const r = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(10000), ...opts, headers: { Accept: 'application/json', ...opts.headers } });
        const body = await r.json().catch(() => null);
        if (!r.ok || !body || typeof body !== 'object') throw new OidcError('provider', `HTTP ${r.status}${body && typeof body.error === 'string' ? ' ' + body.error.slice(0, 60) : ''}`);
        return body;
    });
    let meta = null;
    async function metadata() {
        if (meta && now() - meta.at < META_MS) return meta.doc;
        const doc = await getJson(issuer.replace(/\/+$/, '') + '/.well-known/openid-configuration');
        if (doc.issuer !== issuer) throw new OidcError('provider', 'the provider names another issuer than OIDC_ISSUER');
        for (const k of ['authorization_endpoint', 'token_endpoint', 'jwks_uri']) checkedUrl(doc[k], k);
        if (doc.userinfo_endpoint) checkedUrl(doc.userinfo_endpoint, 'userinfo_endpoint');
        meta = { at: now(), doc };
        return doc;
    }
    let jwks = null;
    async function jwksOf(refresh) {
        const age = jwks ? now() - jwks.at : Infinity;
        if (age < (refresh ? JWKS_MIN_MS : META_MS)) return jwks.doc;
        const doc = await getJson((await metadata()).jwks_uri);
        jwks = { at: now(), doc };
        return doc;
    }

    // ---- People and sessions (the gateway's database) ----
    let db = null;
    const useDb = (d) => { d.exec(TABLES); db = d; };
    const person = (id) => db.query('SELECT * FROM oidc_users WHERE id = ?').get(id);
    const revokedSince = (id, at) => { const u = person(id); return !u || (u.revoked_at !== null && u.revoked_at >= at); };
    const signedOut = (jti) => !!db.query('SELECT 1 FROM oidc_signed_out WHERE jti = ?').get(jti);

    const sign = (body) => hmac(signKey, body).toString('base64url');
    function sessionOf(req) {
        const tok = readCookie(req.headers && req.headers.cookie, COOKIE);
        const m = /^([A-Za-z0-9_-]{1,1000})\.([A-Za-z0-9_-]{43})$/.exec(tok || '');
        if (!db || !m || !sameText(m[2], sign(m[1]))) return null;
        const p = JSON.parse(Buffer.from(m[1], 'base64url').toString('utf8'));   // ours: the signature is right
        return p.exp * 1000 > now() ? p : null;
    }
    // The signed-in user, in the shape of the other sign-ins (web/auth.js), or null
    function userOf(req) {
        const p = sessionOf(req);
        if (!p || revokedSince(p.sub, p.at) || signedOut(p.jti)) return null;
        const u = person(p.sub);
        const email = u.email_verified ? u.email : null;
        const admin = !!email && admins.has(email);
        return { id: u.id, name: u.name, email, tenantId: null, workspaceId: null, roles: [admin ? 'admin' : 'member'], scopes: [], expiresAt: p.exp,
            platformAdmin: admin,
            // asked again by long-lived connections (server.js accessFor)
            revoked: () => revokedSince(p.sub, p.at) || signedOut(p.jti) };
    }

    function seal(o) {
        const iv = crypto.randomBytes(12);
        const c = crypto.createCipheriv('aes-256-gcm', flowKey, iv);
        const text = Buffer.concat([c.update(JSON.stringify(o), 'utf8'), c.final()]);
        return Buffer.concat([iv, c.getAuthTag(), text]).toString('base64url');
    }
    function unseal(s) {
        try {
            const b = Buffer.from(String(s || ''), 'base64url');
            const d = crypto.createDecipheriv('aes-256-gcm', flowKey, b.subarray(0, 12), { authTagLength: 16 });
            d.setAuthTag(b.subarray(12, 28));
            return JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8'));
        } catch (e) { return null; }
    }
    const cookie = (name, value, maxAge) => `${name}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
    const nextOf = (raw) => safeNext(typeof raw === 'string' && raw.startsWith(origin + '/') ? raw.slice(origin.length) : raw);

    // GET /login/start?next= : to the provider
    async function start(req, res) {
        res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
        const next = nextOf(req.query.next);
        try {
            const doc = await metadata();
            const flow = { state: random(), nonce: random(), verifier: random(), next: next.length > 1500 ? '/' : next, at: now() };
            const u = new URL(doc.authorization_endpoint);
            for (const [k, v] of Object.entries({
                response_type: 'code', client_id: clientId, redirect_uri: redirectUri, scope: 'openid email profile',
                state: flow.state, nonce: flow.nonce, code_challenge_method: 'S256',
                code_challenge: crypto.createHash('sha256').update(flow.verifier).digest('base64url'),
            })) u.searchParams.set(k, v);
            res.set('Set-Cookie', cookie(FLOW_COOKIE, seal(flow), FLOW_MS / 1000));
            res.redirect(302, u.href);
        } catch (e) {
            log({ event: 'auth.signin', mode: 'oidc', stage: 'start', result: 'failed', cause: e.cause || 'provider', error: String(e.message).slice(0, 200) });
            res.status(502).type('html').send(signInPage({ error: 'The sign-in service of your organisation did not answer. Try again in a minute.', next }));
        }
    }

    async function exchange(doc, code, verifier) {
        const form = { grant_type: 'authorization_code', code, redirect_uri: redirectUri, code_verifier: verifier };
        const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
        const methods = doc.token_endpoint_auth_methods_supported;
        if (Array.isArray(methods) && methods.includes('client_secret_post') && !methods.includes('client_secret_basic')) {
            Object.assign(form, { client_id: clientId, client_secret: clientSecret });
        } else {
            const enc = (s) => new URLSearchParams({ v: s }).toString().slice(2);   // RFC 6749 2.3.1
            headers.Authorization = 'Basic ' + Buffer.from(enc(clientId) + ':' + enc(clientSecret)).toString('base64');
        }
        return getJson(doc.token_endpoint, { method: 'POST', headers, body: new URLSearchParams(form).toString() });
    }

    // GET /login/callback: back from the provider
    async function callback(req, res) {
        res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
        const cleared = cookie(FLOW_COOKIE, '', 0);
        const flow = unseal(readCookie(req.headers.cookie, FLOW_COOKIE));
        try {
            const q = req.query;
            if (!flow || now() - flow.at > FLOW_MS || typeof q.state !== 'string' || !sameText(q.state, flow.state)) throw new OidcError('state');
            if (q.iss !== undefined && q.iss !== issuer) throw new OidcError('issuer');
            if (q.error !== undefined) throw new OidcError('refused', String(q.error).slice(0, 60));
            if (typeof q.code !== 'string' || !q.code) throw new OidcError('code');
            const doc = await metadata();
            const tokens = await exchange(doc, q.code, flow.verifier);
            const claims = await verifyIdToken(tokens.id_token, { jwksOf, issuer, clientId, nonce: flow.nonce, now });
            // Some providers give the e-mail and the name at the userinfo address only
            let info = claims;
            if (claims.email === undefined && doc.userinfo_endpoint && typeof tokens.access_token === 'string') {
                const more = await getJson(doc.userinfo_endpoint, { headers: { Authorization: 'Bearer ' + tokens.access_token } }).catch(() => ({}));
                if (more.sub === claims.sub) info = { ...more, ...claims };
            }
            const id = userIdOf(issuer, claims.sub);
            const name = [info.name, info.preferred_username].find((v) => typeof v === 'string' && v.trim());
            db.query(`INSERT INTO oidc_users (id, issuer, sub, email, email_verified, name, signed_in_at) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET email = excluded.email, email_verified = excluded.email_verified, name = excluded.name, signed_in_at = excluded.signed_in_at`)
                .run(id, issuer, claims.sub, emailOf(info.email) || null, info.email_verified === true ? 1 : 0, name ? name.trim().slice(0, 40) : null, now());
            if (revokedSince(id, flow.at)) throw new OidcError('revoked');
            const exp = Math.floor(now() / 1000) + Math.round(hours * 3600);
            const body = Buffer.from(JSON.stringify({ sub: id, at: flow.at, exp, jti: crypto.randomUUID() })).toString('base64url');
            log({ event: 'auth.signin', mode: 'oidc', result: 'ok', user: id });
            res.set('Set-Cookie', [cleared, cookie(COOKIE, body + '.' + sign(body), Math.round(hours * 3600))]);
            res.redirect(303, flow.next);
        } catch (e) {
            const cause = e instanceof OidcError ? e.cause : 'provider';
            // The reason only, never a code or a token
            log({ event: 'auth.signin', mode: 'oidc', stage: 'callback', result: 'failed', cause, error: String(e.message).slice(0, 200) });
            const error = cause === 'state' ? 'This sign-in took too long or was started in another tab. Start it again.'
                : cause === 'refused' ? 'Your organisation did not let you in. Ask its administrator for access.'
                    : 'The sign-in could not be completed. Try again; if it happens again, tell your administrator.';
            res.set('Set-Cookie', cleared);
            res.status(cause === 'provider' ? 502 : cause === 'refused' ? 403 : 401).type('html').send(signInPage({ error, next: flow ? flow.next : '/' }));
        }
    }

    function logoutRequest(req, res) {
        const p = sessionOf(req);
        if (p) {
            db.query('DELETE FROM oidc_signed_out WHERE exp < ?').run(Math.floor(now() / 1000));
            db.query('INSERT OR IGNORE INTO oidc_signed_out (jti, exp) VALUES (?, ?)').run(p.jti, p.exp);
        }
        res.set('Set-Cookie', cookie(COOKIE, '', 0));
    }

    // Every session of a person ends, one being started too. {sub} or {email}. -> their ids
    // (an e-mail nobody signed in with: none). A later sign-in is the provider's decision.
    function revoke({ sub, email } = {}) {
        let ids;
        if (typeof sub === 'string' && sub) {
            ids = [userIdOf(issuer, sub)];
            db.query('INSERT OR IGNORE INTO oidc_users (id, issuer, sub) VALUES (?, ?, ?)').run(ids[0], issuer, sub);
        } else {
            ids = db.query('SELECT id FROM oidc_users WHERE issuer = ? AND email = ?').all(issuer, emailOf(email)).map((r) => r.id);
        }
        for (const id of ids) db.query('UPDATE oidc_users SET revoked_at = ? WHERE id = ?').run(now(), id);
        return ids;
    }
    const mayRevoke = (req) => sameText(req.headers.authorization || '', 'Bearer ' + revokeToken);

    return { useDb, userOf, start, callback, logoutRequest, revoke, mayRevoke, issuer };
}

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
// After a sign-out or a failed sign-in: one button. Going to the provider by itself would sign a
// person who just signed out straight in again.
function signInPage({ error = '', next = '/' } = {}) {
    return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Sign in · abrdesk</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0B0F19;color:#e5e7eb;font:16px/1.6 system-ui,sans-serif;padding:16px;box-sizing:border-box}
main{width:100%;max-width:380px;padding:28px;border:1px solid rgba(148,163,184,.2);border-radius:16px;background:rgba(255,255,255,.04);box-sizing:border-box}
h1{font-size:20px;margin:0 0 16px}a{display:block;margin-top:18px;padding:11px;border-radius:10px;background:#5b5bd6;color:#fff;text-align:center;text-decoration:none}
.error{color:#fecaca;background:rgba(127,29,29,.4);padding:10px 12px;border-radius:10px;margin:0}</style></head>
<body><main><h1>Sign in to abrdesk</h1>
${error ? `<p class="error" role="alert">${esc(error)}</p>` : ''}
<a href="/login/start?next=${esc(encodeURIComponent(safeNext(next)))}">Sign in with your organisation</a>
</main></body></html>`;
}

module.exports = { createOidcAuth, verifyIdToken, userIdOf, revokeTokenOf, signInPage, OidcError, COOKIE, FLOW_COOKIE };
