// USSO sign-in for the gateway, the way USSO apps do it (no OAuth client).
//
// udesk has its own tenant on the central USSO: usso.example.com. That tenant puts its
// session cookies on the parent domain (.example.com, tenant config cookie_domain=parent), so
// the browser sends them to rdp.example.com as well:
//   usso-access-token   access JWT (10 min); verified with usso-jwt (./usso-jwt.js, the
//                       port of the Python package) against the tenant's JWKS, issuer
//                       and token_type "access", as usso-python's UssoAuth does
//   usso-refresh-token  used to renew an expired access token: the gateway calls USSO's
//                       own GET /api/sso/v1/auth/refresh with it and passes USSO's new
//                       cookies (still for .example.com) back to the browser
// Without a session, pages go to USSO's login page; the WebSocket and the API answer 401
// (the page fetches /api/token right before connecting, which renews the session).
//
// This module only says WHO the caller is. What they may do is decided per resource
// (docs/SPEC.md 6): the desktop itself belongs to its owner (UDESK_OWNER, else the first id
// in UDESK_ALLOWED_USERS); everyone else enters through a session they have access to.
// identifyUser never blocks (public share links work without signing in);
// requireSignedIn sends pages to USSO's login and answers API calls with 401.
// USSO is the only sign-in (no basic auth at the edge any more): without USSO_BASE_URL
// the gateway refuses to start, unless UDESK_INSECURE_NO_AUTH=1 says an isolated test
// wants it open on purpose.
//
// Sources: usso/app apps/identity/auth/routes.py (GET /auth/refresh), apps/tenant/config.py
// (cookie_domain), pkgs/usso src/usso/auth.py (cookie name, token_type check, JWKS URL).
const { JWT, JWTExpiredError, JWTInvalidIssuerError, JWTInvalidTokenTypeError, extractJwtParts } = require('./usso-jwt');

const USSO_BASE_URL = (process.env.USSO_BASE_URL || '').replace(/\/+$/, '');
// {url} = the address to come back to after login
const USSO_LOGIN_URL = process.env.USSO_LOGIN_URL || (USSO_BASE_URL + '/login?next={url}');
const list = (v) => (v || '').split(',').map(s => s.trim()).filter(Boolean);
const ALLOWED_USERS = list(process.env.UDESK_ALLOWED_USERS);

const AT_COOKIE = 'usso-access-token';
const RT_COOKIE = 'usso-refresh-token';

// Files the sign-in pages themselves need, served without a session
const PUBLIC_PATHS = new Set(['/favicon.ico', '/favicon-32.png', '/apple-touch-icon.png', '/logo.png']);

// Self-host sign-in (AUTH_MODE=local, web/local-auth.js): off unless AUTH_MODE=local. Hosted
// (USSO, or AUTH_MODE unset) takes the code below exactly as before.
let localMode = false;
let local = null;
// AUTH_MODE=oidc (web/oidc-auth.js): the same place in the code below as local sign-in
let oidc = null;
try {
    const s = require('./selfhost').settings();
    localMode = s.localAuth;
    if (s.oidcAuth) oidc = require('./oidc-auth').createOidcAuth(process.env);
} catch (e) { console.error(e.message); process.exit(1); }
if (localMode) {
    try { local = require('./local-auth').createLocalAuth(process.env); } catch (e) { console.error(e.message); process.exit(1); }
}

const own = local || oidc;           // this server's own sign-in: no USSO
const enabled = !!own || !!USSO_BASE_URL;
if (own) {
    if (USSO_BASE_URL) { console.error('AUTH_MODE=' + process.env.AUTH_MODE + ' cannot be used with USSO_BASE_URL: pick one'); process.exit(1); }
} else if (enabled) {
    if (!(process.env.UDESK_OWNER || '').trim() && !ALLOWED_USERS.length) {
        console.error('USSO is on but the desktop has no owner: set UDESK_OWNER (or UDESK_ALLOWED_USERS)');
        process.exit(1);
    }
} else if (process.env.UDESK_INSECURE_NO_AUTH === '1') {
    console.warn('UDESK_INSECURE_NO_AUTH=1: no sign-in at all; only for an isolated test');
} else {
    console.error('USSO_BASE_URL is not set: refusing to serve the desktop without sign-in');
    process.exit(1);
}

// The sign-in cookies live on the parent domain, which a box page (box-x.abrdesk.com) can write
// to as well: it could add a second usso-access-token for a longer path, which the browser sends
// first (audit 2026-12-27, G3). So a name sent twice with different values counts as no cookie; the
// added copies are deleted (strayCookies) and the next request has only USSO's own again.
// A value that is not valid percent-encoding is no cookie either (it used to answer 500).
function cookieValues(header, name) {
    const found = new Set();
    for (const part of (header || '').split(';')) {
        const i = part.indexOf('=');
        if (i > 0 && part.slice(0, i).trim() === name) found.add(part.slice(i + 1).trim());
    }
    return [...found];
}
function readCookie(header, name) {
    const values = cookieValues(header, name);
    if (values.length !== 1) return null;
    try { return decodeURIComponent(values[0]); } catch (e) { return null; }
}

function addCookies(res, cookies) {
    const prev = res.getHeader('Set-Cookie');
    res.setHeader('Set-Cookie', [].concat(prev || [], cookies));
}

// -> JWT payload, or throws a JWTError. As UssoAuth.user_data_from_token: the JWKS of
// the token's own issuer domain, fetched from USSO (?domain=), issuer must be this
// tenant, token_type must be "access" and it must expire. The gateway also needs a subject.
async function verifyAccessToken(token) {
    const claims = extractJwtParts(token).payload;
    // USSO signs all three into every access token. The library checks each only when present, and
    // the issuer is checked before the key is fetched for it.
    if (claims.iss !== USSO_BASE_URL) throw new JWTInvalidIssuerError();
    if (claims.token_type !== 'access') throw new JWTInvalidTokenTypeError({ expectedTokenType: 'access', providedTokenType: claims.token_type });
    if (typeof claims.exp !== 'number') throw new JWTExpiredError();
    const iss = claims.iss;
    let issDomain = '';
    try { issDomain = new URL(iss).host; } catch (e) { /* no or odd iss: the issuer check below fails it */ }
    const jwksUrl = USSO_BASE_URL + '/.well-known/jwks.json?domain=' + encodeURIComponent(issDomain);
    const jwt = new JWT({ token, config: { jwksUrl, issuer: USSO_BASE_URL } });
    await jwt.verify({ expectedTokenType: 'access' });
    const payload = jwt.unverifiedPayload;
    if (!payload.sub) throw new Error('token has no subject');
    return payload;
}

// USSO snapshots the user's display name into the token (usso app
// apps/identity/user/jwt_claims.py: claims.name); not every user has one
const nameFrom = (payload) => {
    const c = payload.claims || {};
    const name = [c.name, c.user_name, payload.name, payload.user_name].find(v => typeof v === 'string' && v.trim());
    return name ? name.trim().slice(0, 40) : null;
};

const userFrom = (payload) => ({
    id: payload.sub,
    name: nameFrom(payload),
    tenantId: payload.tenant_id || null,
    workspaceId: payload.workspace_id || null,
    // Layer 1 of the access design (docs/SPEC.md 6): user/workspace rights from USSO
    roles: payload.roles || [],
    scopes: payload.scopes || [],
    // USSO's own administrator inside a workspace that is not theirs (web/membership.js)
    visitingAdmin: Array.isArray(payload.amr) && payload.amr.includes('workspace_admin'),
    expiresAt: typeof payload.exp === 'number' ? payload.exp : null,
});

// The desktop's owner: UDESK_OWNER, else the first id in UDESK_ALLOWED_USERS. OIDC: nobody (every
// person has their own computers; the deployment has none)
const OWNER_ID = oidc ? null : local ? local.ownerId : ((process.env.UDESK_OWNER || '').trim() || ALLOWED_USERS[0] || null);
// UDESK_INSECURE_NO_AUTH=1 (isolated tests only): everyone is the owner
const INSECURE_USER = { id: OWNER_ID || 'owner', name: null, roles: [], scopes: [] };

// USSO renews with its refresh cookie and answers with new cookies + tokens.access.
// One call per refresh token at a time: the page fires several requests at once, and
// a rotated refresh token is only valid for the first of them.
const refreshing = new Map();
function refreshSession(refreshToken) {
    if (!refreshing.has(refreshToken)) {
        const job = (async () => {
            const r = await fetch(USSO_BASE_URL + '/api/sso/v1/auth/refresh', {
                headers: { Cookie: `${RT_COOKIE}=${encodeURIComponent(refreshToken)}`, Accept: 'application/json' },
                signal: AbortSignal.timeout(10000),
            });
            const data = await r.json().catch(() => ({}));
            const access = data.tokens && data.tokens.access;
            if (!r.ok || !access) throw new Error('refresh HTTP ' + r.status);
            return { payload: await verifyAccessToken(access), cookies: r.headers.getSetCookie(), access };
        })();
        refreshing.set(refreshToken, job);
        job.finally(() => setTimeout(() => refreshing.delete(refreshToken), 5000)).catch(() => {});
    }
    return refreshing.get(refreshToken);
}

// Renew a session this long before its access token expires. The page calls /api/session
// every minute (keep-alive), so a session in use never lapses: the desktop itself runs over
// a WebSocket and sends no HTTP requests that would renew it otherwise.
const REFRESH_AHEAD_S = 120;

// -> { user } | { status: 401, rejected }. With `res`, an expired or nearly expired
// session is renewed (USSO's new cookies go back to the browser).
async function authenticate(req, res) {
    const auth = req.headers.authorization || '';
    const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : null;
    if (!bearer && [AT_COOKIE, RT_COOKIE].some((n) => cookieValues(req.headers.cookie, n).length > 1)) {
        console.warn(JSON.stringify({ event: 'auth.duplicate_cookie', path: String(req.originalUrl || req.url || '').split('?')[0].slice(0, 200) }));
        if (res) addCookies(res, strayCookies(req));
        return { status: 401 };
    }
    const token = bearer || readCookie(req.headers.cookie, AT_COOKIE);
    let payload = null;
    let rejected = null;
    let used = token;
    if (token) {
        try {
            payload = await verifyAccessToken(token);
        } catch (e) {
            // The reason only (never the token): a rejected-but-present session is what
            // turns into a login redirect loop, so it must be visible in the logs.
            // Expiry is not a rejection: the refresh below or USSO's login handles it.
            console.warn('Access token rejected:', e.code || '', e.message);
            if (!(e instanceof JWTExpiredError)) rejected = e.code || e.message;
            payload = null;
        }
    }
    const expiresSoon = !!payload && typeof payload.exp === 'number' && payload.exp - Date.now() / 1000 < REFRESH_AHEAD_S;
    if ((!payload || expiresSoon) && !bearer && res) {
        const rt = readCookie(req.headers.cookie, RT_COOKIE);
        if (rt) {
            try {
                const fresh = await refreshSession(rt);
                payload = fresh.payload;
                used = fresh.access;
                addCookies(res, fresh.cookies);      // USSO's own cookies, for .example.com
            } catch (e) {
                // Nearly expired but still valid: keep using it; the next call tries again
                console.warn('Session refresh failed:', e.message);
            }
        }
    }
    if (!payload) return { status: 401, rejected };
    return { user: userFrom(payload), token: used };
}

// ---- Calls to USSO on the signed-in user's behalf (workspaces; docs/SPEC.md 9.2 D2) ----
// With the user's own access token: USSO decides what they may see and do.
async function ussoCall(token, method, path, body) {
    const r = await fetch(USSO_BASE_URL + '/api/sso/v1' + path, {
        method, signal: AbortSignal.timeout(15000),
        headers: { Authorization: 'Bearer ' + token, Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}) },
        body: body ? JSON.stringify(body) : undefined,
    });
    const out = await r.json().catch(() => ({}));
    if (!r.ok) {
        const e = new Error((out && (out.detail || out.error_code)) || 'USSO answered ' + r.status);
        e.status = r.status;
        e.code = (out && out.error_code) || null;     // USSO's own code (e.g. user_not_found)
        throw e;
    }
    return out;
}

// Switch the session to another workspace: USSO issues new tokens (one session per
// workspace) and sets its cookies; they go back to the browser as they are.
async function switchWorkspace(req, res, workspaceId) {
    const rt = readCookie(req.headers.cookie, RT_COOKIE);
    if (!rt) { const e = new Error('no refresh token'); e.status = 401; throw e; }
    const r = await fetch(USSO_BASE_URL + '/api/sso/v1/auth/workspace-login', {
        method: 'POST', signal: AbortSignal.timeout(15000),
        headers: { Cookie: `${RT_COOKIE}=${encodeURIComponent(rt)}`, Accept: 'application/json', 'Content-Type': 'application/json' },
        body: JSON.stringify({ workspace_id: workspaceId, refresh_token: rt }),
    });
    const out = await r.json().catch(() => ({}));
    if (!r.ok) { const e = new Error((out && (out.detail || out.error_code)) || 'USSO answered ' + r.status); e.status = r.status; throw e; }
    addCookies(res, r.headers.getSetCookie());
    return out;
}

// Sign out: USSO ends the session of the refresh cookie and clears its cookies (they go
// back to the browser as they are). The gateway also clears the copies it can see, so the
// browser is signed out here even if USSO cannot be reached.
async function logout(req, res) {
    if (own) return own.logoutRequest(req, res);
    const rt = readCookie(req.headers.cookie, RT_COOKIE);
    if (rt && enabled) {
        try {
            const r = await fetch(USSO_BASE_URL + '/api/sso/v1/auth/logout', {
                method: 'POST', signal: AbortSignal.timeout(10000),
                headers: { Cookie: `${RT_COOKIE}=${encodeURIComponent(rt)}`, Accept: 'application/json' },
            });
            addCookies(res, r.headers.getSetCookie());
        } catch (e) { console.warn('logout at USSO:', e.message); }
    }
    addCookies(res, clearedCookies(req.headers['x-forwarded-host'] || req.headers.host));
}

// Cookies to delete on sign-out: on this host and on the parent domain, where USSO keeps the
// access cookie and the "-available" flags (2026-11-01: clearing this host only left the
// user signed in). app.abrdesk.com -> .abrdesk.com; an IP or a one-part name has none.
const SIGN_IN_COOKIES = [AT_COOKIE, RT_COOKIE, 'usso-access-available', 'usso-refresh-available'];
function parentDomain(host) {
    const name = String(host || '').split(':')[0].toLowerCase();
    const parts = name.split('.');
    return parts.length > 2 && !/^[\d.]+$/.test(name) ? '.' + parts.slice(-2).join('.') : null;
}
function clearedCookies(host) {
    const parent = parentDomain(host);
    const out = [];
    for (const n of SIGN_IN_COOKIES) {
        out.push(`${n}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`);
        if (parent) out.push(`${n}=; Path=/; Domain=${parent}; Max-Age=0; HttpOnly; Secure; SameSite=Lax`);
    }
    return out;
}

// Deletes the copies of the sign-in cookies that USSO never sets: any path under "/" that this
// request's path matches, and this host's own. USSO's (parent domain, Path=/) stays. A WebSocket's
// answer cannot delete one, so its paths are always in.
const SOCKET_PATHS = ['/presence', '/media'];
function strayCookies(req) {
    const parent = parentDomain(req.headers['x-forwarded-host'] || req.headers.host);
    const segments = String(req.originalUrl || req.url || '/').split('?')[0].split('/').filter(Boolean).slice(0, 8);
    const paths = segments.flatMap((_, i) => { const p = '/' + segments.slice(0, i + 1).join('/'); return [p, p + '/']; })
        .filter((p) => p.length < 300 && /^[\x21-\x3a\x3c-\x7e]+$/.test(p));
    for (const p of SOCKET_PATHS) if (!paths.includes(p)) paths.push(p);
    const out = [];
    for (const n of [AT_COOKIE, RT_COOKIE]) {
        const gone = (path, domain) => `${n}=; Path=${path};${domain ? ` Domain=${domain};` : ''} Max-Age=0; HttpOnly; Secure; SameSite=Lax`;
        if (parent) out.push(gone('/', null));
        for (const p of paths) { out.push(gone(p, null)); if (parent) out.push(gone(p, parent)); }
    }
    return out;
}

function loginUrl(req) {
    if (oidc) return '/login/start?next=' + encodeURIComponent(req.originalUrl);
    if (local) return '/login?next=' + encodeURIComponent(req.originalUrl);
    const back = (req.headers['x-forwarded-proto'] || 'https') + '://' + req.headers.host + req.originalUrl;
    return USSO_LOGIN_URL.replace('{url}', encodeURIComponent(back));
}

function page(res, status, title, body) {
    const esc = (s) => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    res.status(status).type('html').send(`<!doctype html><html lang="en" dir="ltr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>abrdesk</title><link rel="icon" type="image/png" sizes="32x32" href="/favicon-32.png"><link rel="icon" href="/favicon.ico" sizes="any"><link rel="apple-touch-icon" href="/apple-touch-icon.png">
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0B0F19;color:#e5e7eb;font:15px/1.7 Vazirmatn,-apple-system,sans-serif}
main{max-width:420px;padding:28px;border:1px solid rgba(148,163,184,.16);border-radius:16px;background:rgba(255,255,255,.04)}
h1{font-size:18px;margin:0 0 8px}code{direction:ltr;unicode-bidi:embed;background:rgba(255,255,255,.08);padding:2px 6px;border-radius:6px;user-select:all}
a{color:#a5b4fc}button{margin-top:8px;padding:8px 18px;border:0;border-radius:999px;background:#5b5bd6;color:#fff;font:inherit;cursor:pointer}</style></head><body><main><h1>${esc(title)}</h1>${body(esc)}</main></body></html>`);
}

// Express middleware: who is calling. Never blocks: req.user is the user or null, and
// req.authRejected says why a present session was refused (see requireSignedIn).
function identifyUser(req, res, next) {
    if (!enabled) { req.user = INSECURE_USER; return next(); }
    if (own) { req.user = own.userOf(req); req.ussoToken = null; req.authRejected = null; return next(); }
    req.user = null;
    if (PUBLIC_PATHS.has(req.path)) return next();
    authenticate(req, res).then(({ user, rejected, token }) => {
        req.user = user || null;
        req.ussoToken = (user && token) || null;
        req.authRejected = rejected || null;
        next();
    }).catch(next);
}

// Express middleware, after identifyUser: pages go to USSO's login, API calls get 401
function requireSignedIn(req, res, next) {
    if (req.user) return next();
    const isPage = req.method === 'GET' && !req.path.startsWith('/api/') && (req.headers.accept || '').includes('text/html');
    // A session that USSO accepted but we reject must not go back to the login page:
    // USSO would send the user straight back here (redirect loop). Say why instead.
    if (isPage && req.authRejected) {
        return page(res, 401, 'Your session was not accepted', (esc) =>
            `<p>You signed in at USSO, but this computer did not accept the session.</p><p><code>${esc(req.authRejected)}</code></p>`
            + `<p><a href="${esc(USSO_BASE_URL)}/login">Sign in again</a></p>`);
    }
    if (isPage) return res.redirect(302, loginUrl(req));
    res.status(401).json({ success: false, error: 'login required' });
}

// Both: the old single gate (pages to login, API 401)
const requireUser = (req, res, next) => identifyUser(req, res, (err) => (err ? next(err) : requireSignedIn(req, res, next)));

// For the gateway's own upgrade router: -> { user } | { status }
function authenticateUpgradeUser(req) {
    if (!enabled) return Promise.resolve({ user: INSECURE_USER });
    if (own) { const u = own.userOf(req); return Promise.resolve(u ? { user: u } : { status: 401 }); }
    return authenticate(req).then(({ status, user }) => (status ? { status } : { user })).catch(() => ({ status: 500 }));
}
const authenticateUpgrade = (req) => authenticateUpgradeUser(req).then(r => r.status);

module.exports = { ussoCall, switchWorkspace, logout, identifyUser, requireSignedIn, requireUser, authenticateUpgrade, authenticateUpgradeUser, page, loginUrl, enabled, OWNER_ID, LOGIN_URL_TEMPLATE: oidc ? '/login/start?next={url}' : USSO_LOGIN_URL, local, oidc };
