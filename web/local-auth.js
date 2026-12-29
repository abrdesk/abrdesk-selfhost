// Local sign-in for self-host (AUTH_MODE=local; docs/PLAN-open-source.md 6.2). Off unless
// AUTH_MODE=local: web/auth.js keeps USSO for everything else.
//
// One admin, from the environment: ADMIN_EMAIL and ADMIN_PASSWORD_HASH (argon2id, made with
// web/bin/hash-password.js; the password itself is never stored). The session is a cookie
// `abrdesk_session` = body.signature: the body is the JSON {sub, iat, exp, jti}, the signature
// is HMAC-SHA256 with a key derived from SESSION_SECRET AND the password hash, so changing the
// password signs every session out. Cookie: HttpOnly, Secure, SameSite=Lax, path /, Max-Age.
// Logout revokes the session (jti) in this process; a restart clears that list, and the
// session then lasts until its own expiry (SESSION_HOURS, default 12).
// Login is rate limited: 5 failures per address and 10 per admin account in 15 minutes
// (an address can be faked behind a proxy, so the account limit is the one that holds).
// The request user has the same shape as USSO's (web/auth.js userFrom): one workspace, role owner.
const crypto = require('crypto');

const OWNER_ID = 'local-admin';
const COOKIE = 'abrdesk_session';
const WINDOW_MS = 15 * 60 * 1000;
const IP_MAX = 5;
const ACCOUNT_MAX = 10;
// A browser that has signed in here before keeps a mark (audit 2026-12-27, G5): failures from
// elsewhere, which stop everyone new, do not lock the admin out of it. It opens nothing by itself.
const DEVICE_COOKIE = 'abrdesk_known';
const DEVICE_S = 180 * 24 * 3600;
const ACCOUNT_KEY = '\u0000account';
const HASH_RE = /^\$(argon2id|argon2i|argon2d|2[aby])\$/;
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

const hashPassword = (password) => Bun.password.hash(String(password), { algorithm: 'argon2id' });
async function verifyPassword(password, hash) {
    try { return await Bun.password.verify(String(password), hash); } catch (e) { return false; }
}

// Where to go after sign-in: a path on this site only (no other host, no protocol-relative, no newline)
function safeNext(raw) {
    const s = typeof raw === 'string' ? raw : '';
    if (!s.startsWith('/') || s.startsWith('//') || s.startsWith('/\\') || s.length > 2048 || /[\u0000-\u001f\u007f]/.test(s)) return '/';
    return s;
}

const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function loginPage({ error = '', next = '/', email = '' } = {}) {
    return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Sign in · abrdesk</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0B0F19;color:#e5e7eb;font:16px/1.6 system-ui,sans-serif;padding:16px;box-sizing:border-box}
main{width:100%;max-width:380px;padding:28px;border:1px solid rgba(148,163,184,.2);border-radius:16px;background:rgba(255,255,255,.04)}
h1{font-size:20px;margin:0 0 16px}label{display:block;margin:12px 0 4px}
input{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:10px;border:1px solid #475569;background:#0f172a;color:inherit;font:inherit}
button{margin-top:18px;width:100%;padding:11px;border:0;border-radius:10px;background:#5b5bd6;color:#fff;font:inherit;cursor:pointer}
.error{color:#fecaca;background:rgba(127,29,29,.4);padding:10px 12px;border-radius:10px;margin:0 0 12px}</style></head>
<body><main><h1>Sign in to abrdesk</h1>
${error ? `<p class="error" role="alert">${esc(error)}</p>` : ''}
<form method="post">
<input type="hidden" name="next" value="${esc(safeNext(next))}">
<label for="email">Email</label>
<input id="email" name="email" type="email" autocomplete="username" required value="${esc(email)}">
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Sign in</button>
</form></main></body></html>`;
}

function readCookie(header, name) {
    for (const part of String(header || '').split(';')) {
        const i = part.indexOf('=');
        if (i > 0 && part.slice(0, i).trim() === name) {
            try { return decodeURIComponent(part.slice(i + 1).trim()); } catch (e) { return null; }
        }
    }
    return null;
}

function sameHost(origin, host) {
    try { return new URL(origin).host === host; } catch (e) { return false; }
}

// checkPassword and maxChecks exist for tests; the defaults are the real ones.
// At most MAX_CHECKS argon2 checks run at once: a flood of logins cannot exhaust memory.
const MAX_CHECKS = 2;
function createLocalAuth(env = process.env, { now = Date.now, checkPassword = verifyPassword, maxChecks = MAX_CHECKS } = {}) {
    const email = String(env.ADMIN_EMAIL || '').trim().toLowerCase();
    const hash = String(env.ADMIN_PASSWORD_HASH || '');
    const secret = String(env.SESSION_SECRET || '');
    if (!EMAIL_RE.test(email)) throw new Error('AUTH_MODE=local needs ADMIN_EMAIL (the admin e-mail address)');
    if (!hash) throw new Error('AUTH_MODE=local needs ADMIN_PASSWORD_HASH (make it with: bun web/bin/hash-password.js)');
    if (!HASH_RE.test(hash)) throw new Error('ADMIN_PASSWORD_HASH must be a password hash (argon2id, from the hash command), not the password itself');
    if (secret.length < 32) throw new Error('SESSION_SECRET must be 32 characters or more (openssl rand -hex 32)');
    const hours = Number(env.SESSION_HOURS || 12);
    if (!(hours > 0 && hours <= 168)) throw new Error('SESSION_HOURS must be a number above 0 and at most 168');
    const name = String(env.ADMIN_NAME || '').trim().slice(0, 40) || null;

    const signKey = crypto.createHmac('sha256', secret).update('session-key|' + hash).digest();
    const revoked = new Map();          // jti -> expiry (ms)
    const limits = new Map();           // key -> { count, start }

    const sign = (body) => crypto.createHmac('sha256', signKey).update(body).digest('base64url');
    function verifyToken(tok) {
        if (typeof tok !== 'string' || tok.length > 1024) return null;
        const i = tok.indexOf('.');
        if (i <= 0) return null;
        const body = tok.slice(0, i);
        const got = tok.slice(i + 1);
        // A signature is base64url text only. Anything else (a non-ASCII character, say) is
        // refused here, before the byte comparison, so it can never throw.
        if (!/^[A-Za-z0-9_-]+$/.test(got)) return null;
        const want = Buffer.from(sign(body));
        const have = Buffer.from(got);
        try {
            if (have.length !== want.length || !crypto.timingSafeEqual(have, want)) return null;
        } catch (e) { return null; }
        let p;
        try { p = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch (e) { return null; }
        if (!p || p.sub !== OWNER_ID || typeof p.exp !== 'number' || typeof p.jti !== 'string') return null;
        return p;
    }
    function verify(tok) {
        const p = verifyToken(tok);
        if (!p || p.exp * 1000 <= now()) return null;
        if (revoked.has(p.jti)) return null;
        return p;
    }

    function limitCheck(key, max) {
        const e = limits.get(key);
        if (!e || now() - e.start >= WINDOW_MS) { limits.delete(key); return 0; }
        if (e.count < max) return 0;
        return Math.max(1, Math.ceil((e.start + WINDOW_MS - now()) / 1000));
    }
    function limitFail(key) {
        const t = now();
        for (const [k, v] of limits) if (t - v.start >= WINDOW_MS) limits.delete(k);
        const e = limits.get(key) || { count: 0, start: t };
        e.count += 1;
        limits.set(key, e);
    }

    let checksRunning = 0;
    const deviceMark = (id, exp) => `${id}.${exp}.` + sign(`device|${id}|${exp}`);
    // -> the id of a mark this server gave and that has not run out, else null
    function deviceOf(mark) {
        const m = /^([0-9a-f-]{36})\.(\d{1,12})\.([A-Za-z0-9_-]+)$/.exec(String(mark || ''));
        if (!m || Number(m[2]) * 1000 <= now()) return null;
        const want = Buffer.from(sign(`device|${m[1]}|${m[2]}`)), have = Buffer.from(m[3]);
        return have.length === want.length && crypto.timingSafeEqual(have, want) ? m[1] : null;
    }

    async function login({ email: given, password, ip, device = null } = {}) {
        const known = deviceOf(device);
        // a known browser is counted by itself; anyone else by address and all together
        const addr = known ? 'device:' + known : 'ip:' + String(ip || 'unknown');
        // All of this before the first await: two requests cannot both pass the limit.
        // The attempt is counted first, so parallel requests count too.
        const wait = known ? limitCheck(addr, ACCOUNT_MAX) : Math.max(limitCheck(addr, IP_MAX), limitCheck(ACCOUNT_KEY, ACCOUNT_MAX));
        if (wait) return { ok: false, reason: 'rate-limited', retryAfterS: wait };
        if (checksRunning >= maxChecks) return { ok: false, reason: 'busy', retryAfterS: 1 };
        limitFail(addr);
        if (!known) limitFail(ACCOUNT_KEY);
        const sameMail = String(given || '').trim().toLowerCase() === email;
        let samePw;
        checksRunning += 1;
        try {
            // The hash is checked even for a wrong e-mail, so the answer takes the same time
            samePw = await checkPassword(password == null ? '' : password, hash);
        } finally { checksRunning -= 1; }
        if (!(sameMail && samePw)) return { ok: false, reason: 'bad-credentials' };
        limits.delete(addr);
        if (!known) limits.delete(ACCOUNT_KEY);
        const iat = Math.floor(now() / 1000);
        const exp = iat + Math.round(hours * 3600);
        const jti = crypto.randomUUID();
        const body = Buffer.from(JSON.stringify({ sub: OWNER_ID, iat, exp, jti })).toString('base64url');
        return { ok: true, token: body + '.' + sign(body), maxAge: exp - iat, device: deviceMark(known || crypto.randomUUID(), iat + DEVICE_S) };
    }

    function revokeToken(tok) {
        const p = verifyToken(tok);
        if (p) revoked.set(p.jti, p.exp * 1000);
    }

    return {
        ownerId: OWNER_ID,
        // the admin's address (ADMIN_EMAIL): the account a computer is linked to (server.js accountOf)
        email,
        cookieName: COOKIE,
        login,
        verify,
        revoke: revokeToken,
        sessionCookie: (tok, maxAgeS) => `${COOKIE}=${tok}; Path=/; Max-Age=${maxAgeS}; HttpOnly; Secure; SameSite=Lax`,
        clearCookie: () => `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`,
        // The signed-in user from the request's cookie, or null
        userOf(req) {
            const p = verify(readCookie(req.headers && req.headers.cookie, COOKIE));
            if (!p) return null;
            return { id: OWNER_ID, name, tenantId: null, workspaceId: null, roles: ['owner'], scopes: [], expiresAt: p.exp };
        },
        // POST /login: sets the cookie and goes on, or answers the form again with the reason
        async handleLogin(req, res) {
            const origin = req.get('origin');
            if (origin && !sameHost(origin, req.get('host'))) {
                return res.status(403).type('html').send(loginPage({ error: 'This sign-in came from another site. Open the sign-in page of this computer and try again.' }));
            }
            const body = req.body || {};
            const next = safeNext(body.next);
            const r = await login({ email: body.email, password: body.password, ip: req.ip, device: readCookie(req.headers && req.headers.cookie, DEVICE_COOKIE) });
            if (r.ok) {
                res.set('Set-Cookie', [`${COOKIE}=${r.token}; Path=/; Max-Age=${r.maxAge}; HttpOnly; Secure; SameSite=Lax`,
                    `${DEVICE_COOKIE}=${r.device}; Path=/login; Max-Age=${DEVICE_S}; HttpOnly; Secure; SameSite=Strict`]);
                return res.redirect(303, next);
            }
            if (r.reason === 'rate-limited' || r.reason === 'busy') {
                res.set('Retry-After', String(r.retryAfterS));
                const error = r.reason === 'busy'
                    ? 'Too many sign-in attempts at the same time. Wait a moment and try again.'
                    : 'Too many attempts. Wait a few minutes and try again.';
                return res.status(429).type('html').send(loginPage({ error, next, email: body.email }));
            }
            return res.status(401).type('html').send(loginPage({ error: 'Email or password is wrong.', next, email: body.email }));
        },
        // POST /api/logout: the session is revoked and the cookie cleared
        logoutRequest(req, res) {
            revokeToken(readCookie(req.headers && req.headers.cookie, COOKIE));
            res.set('Set-Cookie', `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`);
        },
    };
}

module.exports = { OWNER_ID, COOKIE, EMAIL_RE, createLocalAuth, hashPassword, verifyPassword, safeNext, loginPage, sameHost };
