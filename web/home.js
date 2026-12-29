// Home computers in the gateway (docs/PLAN-home-computer.md 4.4 removal, 4.6; task G1):
// removal and revocation at link, the check that the person who added a computer is still a
// member of its workspace (I18), and the guard that keeps them from the orchestrator (I11).
// I/O only through what is passed in (store, link, membership, log).
const crypto = require('crypto');
const net = require('net');
const url = require('url');
const express = require('express');
const WS = require('ws');
const { Level } = require('./permissions');
const D = require('./desktops');
const R = require('./roles');
const { LinkClient, LinkError, ENROLMENT_ID_RE, REQUEST_ID_RE, LINK_TOKEN_RE, INVISIBLE } = require('./link-client');
const { homeGuacdConnection } = require('./desktop');
const { Splitter, Decoder: ScreenDecoder, encode: encodeScreen } = require('./public/screen-framing');

// Every orchestrator call goes through this first: a call that names a home computer, by
// path (/desktops/{id}...) or by body ({id}), is a bug and is refused before it leaves.
// Sign in from the app (A1, 1.81): a request id and a device key, each 32 bytes in base64url
const APP_REQUEST_RE = /^[A-Za-z0-9_-]{43}$/;
const APP_KEY_RE = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const APP_SIG_RE = /^[A-Za-z0-9_-]{85}[AQgw]$/;
// link's fingerprint of a key (link/store.js fingerprintOf; PROTOCOL 2.3)
function fingerprintOf(raw) {
    const hash = crypto.createHash('sha256').update(raw).digest();
    let bits = '';
    for (const b of hash.subarray(0, 5)) bits += b.toString(2).padStart(8, '0');
    let out = '';
    for (let i = 0; i < 8; i++) out += '0123456789ABCDEFGHJKMNPQRSTVWXYZ'[parseInt(bits.slice(i * 5, i * 5 + 5), 2)];
    return `${out.slice(0, 4)}-${out.slice(4)}`;
}
// The app's Ed25519 signature over its question (Sign.kt appInput)
function appSigned(raw, purpose, enrolmentId, sig) {
    if (typeof sig !== 'string' || !APP_SIG_RE.test(sig)) return false;
    try {
        const key = crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]), format: 'der', type: 'spki' });
        return crypto.verify(null, Buffer.from(['abrdesk-app-signin/1', purpose, enrolmentId].join('\u0000'), 'ascii'), key, Buffer.from(sig, 'base64url'));
    } catch (e) { return false; }
}
const DESKTOP_PATH_RE = /^\/desktops\/([A-Za-z0-9_-]{16,32})(?:[/?]|$)/;
function assertNotHome(store, path, body) {
    const m = DESKTOP_PATH_RE.exec(String(path || ''));
    const ids = [m && m[1], body && typeof body.id === 'string' ? body.id : null].filter(Boolean);
    for (const id of ids) {
        if (D.isHome(store.getDesktop(id))) throw new Error('the orchestrator never gets a home computer');
    }
    if (body && body.kind === D.HOME_KIND) throw new Error('the orchestrator never gets a home computer');
}

// One attempt at link for a queued revocation; the outcome is kept in the store. Events: the
// first failure and the success, not every retry (the panel's list would fill up).
async function attempt({ store, link, log }, p, now = Date.now()) {
    const base = { event: 'link.revoke', device: p.device_id, desktop: p.desktop_id, workspace: p.workspace_id, user: p.user_id, reason: p.reason, request_id: p.request_id };
    let cause;
    if (link) {
        try {
            await link.revokeDevice(p.device_id, { requestId: p.request_id });
            store.revocationDone(p.device_id, p.request_id);
            log({ ...base, result: 'done', attempts: p.attempts + 1 });
            return true;
        } catch (e) { cause = errorCode(e); }
    } else {
        cause = 'link_off';
    }
    store.revocationFailed(p.device_id, cause, now);
    if (p.attempts === 0) log({ ...base, result: 'failed', cause });
    return false;
}

// Remove a home computer: first from the gateway's store (so Open fails at once even if
// link is down), with its revocation queued in the same transaction; then one try at link.
// A failed try stays queued for retryRevocations. onRemoved(d): the caller closes its room.
async function revokeHome({ store, link, log = () => {}, onRemoved = () => {} }, d, { reason, userId = null, requestId = null } = {}) {
    if (!D.isHome(d)) throw new Error('not a home computer');
    const out = store.removeHomeDesktop(d.id, { reason, userId, requestId });
    if (!out) return { removed: false };
    try { onRemoved(out.desktop); } catch (e) { log({ event: 'home.room_close', result: 'failed', desktop: d.id, cause: e.message }); }
    if (!out.deviceId) return { removed: true, revoked: false };
    const p = store.pendingRevocations().find((r) => r.device_id === out.deviceId);
    const revoked = p ? await attempt({ store, link, log }, p) : false;
    return { removed: true, revoked };
}

// A computer that unlinks itself (`abrdesk-connect unlink`, the device window's button): no
// session, the device's own key instead. The header is link's (PROTOCOL 3.4) with purpose
// `unlink` (3.1); link checks it (7.2 unlink-check: the nonce once, the device's stored key),
// so a stranger, or another of the owner's devices, can remove nothing. Then the computer is
// removed exactly as its owner removes it in the panel (revokeHome, reason 'removed'), and
// home.remove says by: 'device'. Answers: 200 removed (also when it was removed before: the
// computer forgets its key either way), 401 for any refused signature, 429 past `rate`
// well-formed calls a minute for one device id, or past `perAddress` a minute from one address
// (req.ip, which behind Cloudflare is the edge, so it is only a wide cap; both checked before link
// is asked; a malformed header is refused before it counts), 500 when the
// removal or the revocation record cannot be written, 503 when link cannot check it (the
// computer then tells the person to remove it in the panel). Refusals are logged once a minute
// per address. Nothing here logs the header, nonce or signature (I12).
// A device link approved whose computer is not made here yet (the approval's answer was lost)
// is revoked all the same, and its queued revocation keeps it from ever becoming a computer
// (store.createHomeDesktop).
const DEVICE_AUTH_RE = /^AbrdeskLink v=1, device=(d_[A-Za-z0-9_-]{21}[AQgw]), nonce=([A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]), sig=([A-Za-z0-9_-]{1,128})$/;
function deviceUnlink({ store, link, clientOf = (req) => req.ip || '', log = () => {}, onRemoved = () => {}, rate = new UserRate({ limit: 10, windowMs: 60000 }), perAddress = new UserRate({ limit: 120, windowMs: 60000 }) }) {
    const refusals = new UserRate({ limit: 1, windowMs: rate.windowMs });   // one log line per address per window
    return async (req, res) => {
        const requestId = newRequestId();
        res.set('x-request-id', requestId);
        const out = (status, body) => res.status(status).json(body);
        const client = clientOf(req);
        const refused = (cause, device = null) => { if (refusals.take(client)) log({ event: 'home.remove', result: 'refused', by: 'device', device, request_id: requestId, cause }); };
        const auth = req.get('authorization') || '';
        const m = auth.length <= 512 ? DEVICE_AUTH_RE.exec(auth) : null;
        if (!m) return out(401, { success: false, error: 'unauthorized' });   // costs nothing: not counted
        const deviceId = m[1];
        if (!perAddress.take(client) || !rate.take(deviceId)) { refused('rate_limited', deviceId); return out(429, { success: false, error: 'too_many_requests' }); }
        if (!link) return out(503, { success: false, error: 'link_unavailable' });
        let who;
        try { who = await link.checkUnlink(deviceId, { nonce: m[2], sig: m[3], requestId }); }
        catch (e) {
            log({ event: 'home.remove', result: 'failed', by: 'device', device: deviceId, request_id: requestId, cause: errorCode(e) });
            return out(503, { success: false, error: 'link_unavailable' });
        }
        if (!who) { refused('unauthorized', deviceId); return out(401, { success: false, error: 'unauthorized' }); }
        let d = null;
        try {
            d = store.getHomeDesktopByDevice(deviceId);
            if (!d) {
                // removed before (panel, sweep, or asked twice): its revocation is kept. None: approved
                // at link, its computer not made here yet; the revocation is queued before the answer
                // (no await in between), so the recovery never makes it (store.createHomeDesktop)
                if (!store.revocationOf(deviceId)) {
                    const revoked = await revokeOrphan({ store, link, log }, { deviceId, workspaceId: who.workspace_id, userId: who.user_id, reason: 'removed', requestId });
                    log({ event: 'home.remove', result: revoked ? 'done' : 'pending', by: 'device', workspace: who.workspace_id, device: deviceId, user: who.user_id, request_id: requestId, cause: 'no_computer_yet' });
                }
                return out(200, { success: true, removed: true });
            }
            // link's owner of the device and the gateway's must be the same; anything else is a bug
            if (d.owner_id !== who.user_id || d.workspace_id !== who.workspace_id) {
                log({ event: 'home.remove', result: 'failed', by: 'device', workspace: d.workspace_id, desktop: d.id, device: deviceId, request_id: requestId, cause: 'owner_mismatch' });
                return out(409, { success: false, error: 'owner_mismatch' });
            }
            const r = await revokeHome({ store, link, log, onRemoved }, d, { reason: 'removed', requestId });
            log({ event: 'home.remove', result: r.revoked ? 'done' : 'pending', by: 'device', workspace: d.workspace_id, desktop: d.id, device: deviceId, user: d.owner_id, request_id: requestId });
            return out(200, { success: true, removed: true });
        } catch (e) {
            log({ event: 'home.remove', result: 'failed', by: 'device', workspace: d ? d.workspace_id : who.workspace_id, desktop: d ? d.id : null, device: deviceId, user: who.user_id, request_id: requestId, cause: errorCode(e) });
            return out(500, { success: false, error: 'the computer could not be removed; try again' });
        }
    };
}

// Retried until link takes each one (PROTOCOL 7.2 DELETE is idempotent), each when its
// backoff is due (store.revocationFailed)
async function retryRevocations({ store, link, log = () => {} }, now = Date.now()) {
    let done = 0, failed = 0;
    for (const p of store.pendingRevocations(now)) {
        if (await attempt({ store, link, log }, p, now)) done++; else failed++;
    }
    return { done, failed };
}

// Revocations still not taken after `ageMs`: someone must look (link down, wrong token)
const overdueRevocations = (store, now = Date.now(), ageMs = 10 * 60 * 1000) => store.pendingRevocations().filter((p) => now - p.created_at > ageMs);

// A computer never outlives its adder's membership (plan 4.4, I18). membership(ws, user)
// -> 'member' | 'gone' | 'role_lost' | anything else (unknown). 'role_lost': still a member,
// but with a role that may not use computers (an accountant); it revokes like 'gone' (G1
// answer, built in G2), under the same two-sweep rule and brake. A revocation cannot be undone, so:
// - only a clear 'gone' counts; an outage or an odd answer must not remove anything;
// - 'gone' must be seen in two sweeps in a row (strikes: a Map kept by the caller);
// - a brake: when more owners (distinct workspace and person) are gone in one sweep than
//   BRAKE allows, nothing is revoked and the result says braked (a USSO fault or a
//   migration looks like this). The operator then removes by hand what must go.
//   Below the brake, two wrong "gone" in a row still revoke: the two-sweep rule is the guard.
// Owner mode (saas false: one owner, no workspaces) has no membership to lose.
const BRAKE = (checked) => Math.max(2, Math.ceil(checked * 0.2));
async function sweepMembership({ store, link, membership, saas = true, strikes = new Map(), log = () => {}, onRemoved = () => {} }) {
    const out = { checked: 0, revoked: 0, unknown: 0, braked: 0 };
    if (!saas) return out;
    const answers = new Map();
    const confirmed = [];
    const homes = store.listHomeDesktops();
    for (const d of homes) {
        out.checked++;
        const key = d.workspace_id + '\n' + d.owner_id;
        if (!answers.has(key)) {
            let a;
            try { a = await membership(d.workspace_id, d.owner_id); } catch (e) { a = 'unknown'; }
            if (a !== 'member' && a !== 'gone' && a !== 'role_lost') a = 'unknown';
            answers.set(key, a);
            log({ event: 'home.membership_check', result: a, workspace: d.workspace_id, user: d.owner_id });
        }
        const a = answers.get(key);
        if (a === 'gone' || a === 'role_lost') {
            const n = (strikes.get(d.id) || 0) + 1;
            strikes.set(d.id, n);
            if (n >= 2) confirmed.push(d);
        } else {
            strikes.delete(d.id);
            if (a === 'unknown') out.unknown++;
        }
    }
    for (const id of [...strikes.keys()]) if (!homes.some((d) => d.id === id)) strikes.delete(id);
    const goneOwners = new Set(confirmed.map((d) => d.workspace_id + '\n' + d.owner_id)).size;
    if (goneOwners > BRAKE(answers.size)) {
        out.braked = goneOwners;
        log({ event: 'home.membership_brake', result: 'braked', gone: goneOwners, owners: answers.size, computers: confirmed.length });
        return out;
    }
    for (const d of confirmed) {
        const why = answers.get(d.workspace_id + '\n' + d.owner_id) === 'role_lost' ? 'owner_role_lost' : 'owner_left';
        const r = await revokeHome({ store, link, log, onRemoved }, d, { reason: why });
        strikes.delete(d.id);
        if (r.removed) out.revoked++;
    }
    return out;
}

// Membership from USSO, asked as the gateway's agent:
// GET /api/sso/v1/workspaces/{ws}/members/{user} (usso workspace routes,
// get_workspace_member_identity; the agent needs read on sso/usso/workspace). 'gone' only
// on USSO's own "not a member" answer, which it also gives when the account no longer
// exists. "No such workspace" is not gone (USSO also says it for a workspace only switched
// off), nor is an inactive account (USSO switches accounts off and on again, e.g. KYC).
const GONE_CODES = new Set(['workspace_member_not_found']);
function ussoMembership({ ussoUrl, agent, fetchImpl = (...a) => fetch(...a), timeoutMs = 15000 }) {
    const base = String(ussoUrl || '').replace(/\/+$/, '');
    return async (workspaceId, userId) => {
        let r, body = {};
        try {
            r = await fetchImpl(`${base}/api/sso/v1/workspaces/${encodeURIComponent(workspaceId)}/members/${encodeURIComponent(userId)}`, {
                method: 'GET', signal: AbortSignal.timeout(timeoutMs), redirect: 'error',
                headers: { authorization: 'Bearer ' + await agent.token(), accept: 'application/json' },
            });
            body = await r.json().catch(() => ({}));
        } catch (e) {
            return 'unknown';
        }
        if (r.status === 401) { try { agent.drop(); } catch (e) { /* next time */ } return 'unknown'; }
        if (r.status === 404) return GONE_CODES.has(body && body.error_code) ? 'gone' : 'unknown';
        if (r.status !== 200 || !body || body.user_id !== userId || !body.user) return 'unknown';
        if (body.user.is_active === false) return 'unknown';
        // Its workspace roles (USSO WorkspaceMemberSchema.roles): a role that may not use
        // computers (roles.js: an accountant) loses them. No list, or no known role: a member.
        const roles = body.user.roles;
        if (Array.isArray(roles) && roles.length && !R.can(R.roleFrom(roles), 'computers.use')) return 'role_lost';
        return 'member';
    };
}


// The person's current workspace roles, for long-lived connections (docs/home/RC-share.md r5.1 2.2):
// the same USSO call as ussoMembership, with the roles and the active flag kept (ussoMembership folds
// owner, admin and member into 'member' and an inactive account into 'unknown').
// -> { status: 'member' | 'gone' | 'unknown', roles: [...], active }
function ussoMemberRoles({ ussoUrl, agent, fetchImpl = (...a) => fetch(...a), timeoutMs = 15000 }) {
    const base = String(ussoUrl || '').replace(/\/+$/, '');
    const unknown = () => ({ status: 'unknown', roles: [], active: false });
    return async (workspaceId, userId) => {
        let r, body = {};
        try {
            r = await fetchImpl(`${base}/api/sso/v1/workspaces/${encodeURIComponent(workspaceId)}/members/${encodeURIComponent(userId)}`, {
                method: 'GET', signal: AbortSignal.timeout(timeoutMs), redirect: 'error',
                headers: { authorization: 'Bearer ' + await agent.token(), accept: 'application/json' },
            });
            body = await r.json().catch(() => ({}));
        } catch (e) {
            return unknown();
        }
        if (r.status === 401) { try { agent.drop(); } catch (e) { /* next time */ } return unknown(); }
        if (r.status === 404) return GONE_CODES.has(body && body.error_code) ? { status: 'gone', roles: [], active: false } : unknown();
        if (r.status !== 200 || !body || body.user_id !== userId || !body.user) return unknown();
        const roles = Array.isArray(body.user.roles) ? body.user.roles.map(String) : [];
        return { status: 'member', roles, active: body.user.is_active !== false };
    };
}


// ---- The API of "Add my computer" and "my home computers" (task G2; plan 4.3, 4.4, 4.6) ----
// Mounted by server.js at /api/home behind its sign-in (requireSignedIn) and dashboard checks;
// everything else is here, so tests drive it over real HTTP (test/home-api.test.js).
//
// Access (H3): an enrolment is seen and acted on only by the user who started it, signed in
// to the workspace it was started in, with a role that may use computers; a home computer only
// by the person who added it (roles.js mayUse). Anyone else gets 404, the same answer as for
// an id that does not exist, so nobody learns that it exists (as the computers API does).
// CSRF: a state change must be sent as JSON (a form or plain text from another site is refused
// with 415 before anything runs; a cross-site JSON request needs CORS, which the gateway never
// grants), on top of the sign-in cookie's SameSite rule that every route has.
// Traceability (plan 6): the browser's x-request-id (or a new one) goes to link with every call
// and into every event; it is answered back in x-request-id.

// Text shown on the computer (PROTOCOL 2.4): no control or bidi characters, 1-64 characters
const REFUSED_CHARS = /[\u0000-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069]/;
const REFUSED_CHARS_ALL = new RegExp(REFUSED_CHARS.source, 'g');
// Characters that show nothing (link-client.js INVISIBLE: zero-width, soft hyphen, joiners,
// BOM, fillers): never in text the computer or the panel shows, so nothing can hide inside a
// name or an address
const INVISIBLE_ALL = new RegExp(INVISIBLE.source, 'g');
const visible = (v) => String(v == null ? '' : v).replace(INVISIBLE_ALL, '');
function textForComputer(v, fallback = 'Workspace') {
    const t = [...String(v == null ? '' : v).replace(REFUSED_CHARS_ALL, '').replace(INVISIBLE_ALL, '').trim()].slice(0, 64).join('').trim();
    return t || fallback;
}

// The account as the computer shows it before it links (plan 4.3, PROTOCOL 7.1): link never
// gets the full address. From USSO's identifiers of the user (type, identifier, is_active,
// is_primary, verified_at): only active, verified ones; an e-mail first (the primary one
// first), else a phone. E-mail: first character, •••, @domain (m•••@gmail.com). Phone (USSO takes Iranian
// numbers only: its tenant config): +98•••1234. null when nothing fits in 64 characters.
const IR_PHONE_RE = /^(?:\+98|0098|98|0)?(9\d{9})$/;
// The account of local sign-in: the admin's ADMIN_EMAIL, masked as a USSO address is (the
// operator set it, so it counts as verified).
// Local sign-in accepts any address its rule takes (local-auth.js EMAIL_RE), so this never gives
// nothing for one it took: without a usable first letter, •••@domain; without a domain that can
// be shown, a plain word. null only for no address at all.
function localAccount(email) {
    const id = String(email || '').trim();
    if (!id) return null;
    const m = maskAccount([{ type: 'email', identifier: id, verified_at: 1, is_primary: true }]);
    if (m) return m;
    const domain = url.domainToASCII(id.slice(id.lastIndexOf('@') + 1));
    const d = `•••@${domain}`;
    if (domain && !/[\s@•]/.test(domain) && !INVISIBLE.test(domain) && [...d].length <= 64 && !REFUSED_CHARS.test(d)) return d;
    return 'the administrator';
}

function maskAccount(identifiers) {
    if (!Array.isArray(identifiers)) return null;
    // verified only: an address a user merely typed in could be someone else's (S4)
    const usable = identifiers.filter((i) => i && i.is_active !== false && i.verified_at && typeof i.identifier === 'string');
    const rank = (i) => (i.is_primary ? 0 : 1);
    const pick = (type) => usable.filter((i) => i.type === type).sort((a, b) => rank(a) - rank(b));
    for (const i of pick('email')) {
        const id = i.identifier.trim();
        const at = id.lastIndexOf('@');
        const first = [...id][0];
        // the domain in its ASCII (punycode) form, so a look-alike domain is visible (as plan
        // 4.7 does for the server's host); the first character a visible letter or digit
        const domain = url.domainToASCII(id.slice(at + 1));
        if (at < 1 || !first || !/^[\p{L}\p{N}]$/u.test(first) || !domain || /[\s@•]/.test(domain) || INVISIBLE.test(id)) continue;
        const m = `${first}•••@${domain}`;
        if ([...m].length <= 64 && !REFUSED_CHARS.test(m)) return m;
    }
    for (const i of pick('phone')) {
        const p = IR_PHONE_RE.exec(i.identifier.replace(/[\s()-]/g, ''));
        if (p) return `+98•••${p[1].slice(-4)}`;
    }
    return null;
}

// link's view of a device (PROTOCOL 7.2) in the panel's words (plan 4.6). null: link has no
// such device (never signed in, or the computer deleted its key): offline.
function liveStatus(v) {
    if (!v) return 'offline';
    if (v.update_needed) return 'update_needed';
    if (!v.online) return 'offline';
    if (v.paused) return 'paused';
    if (v.screen === 'down') return 'screen_down';
    return 'online';
}

// The system of a computer from link's `os` ("windows 11 Home" -> windows); only those of
// D.HOME_OS can be added (macos: the connector sends exactly "macos", join.go osName;
// android: the phone app sends "android <release>", docs/home/A1-android.md)
const systemOf = (os) => String(os || '').split(' ')[0];
// A computer's first name: its host name, cut to the name rule of every computer (1-60)
function nameFromHost(hostname) {
    let n = '';
    for (const ch of visible(hostname).trim()) { if ((n + ch).length > 60) break; n += ch; }
    return n.trim() || 'My computer';
}
const newRequestId = () => 'gw' + crypto.randomBytes(12).toString('base64url');
const ENROL_PER_USER = 2;                 // open requests per person (task G3)
const ENROL_LIFE_MS = 10 * 60 * 1000;     // a code lives 10 minutes at link (PROTOCOL 2.2)
const FINAL = new Set(['refused', 'expired', 'cancelled']);

// A device link approved but that cannot be a computer here: queued and tried once, as a removal
async function revokeOrphan({ store, link, log }, { deviceId, workspaceId, userId, reason, requestId }) {
    store.queueRevocation({ deviceId, workspaceId, userId, reason, requestId });
    const p = store.pendingRevocations().find((r) => r.device_id === deviceId);
    return p ? attempt({ store, link, log }, p) : false;
}

// deps: store, link (link-client), log (events: {event, result, workspace, desktop, user, ...}),
// workspaceOf(req), roleOf(req), accountOf(req) -> masked account (async), workspaceLabelOf(req)
// -> the workspace's name (async), serverUrl(req) -> this server's address for the connector,
// downloadUrl: where the connector's packages are (null: not published yet), onRemoved(d)
// stillMayUse(workspaceId, userId) -> 'yes' | 'no' | anything else (unknown): may this person
// still use computers there (reconcile, which has no session to read the role from); without
// it, reconcile makes no computer
function createHomeApi({ store, link, clientOf = (req) => req.ip || '', log = () => {}, workspaceOf, roleOf, accountOf, workspaceLabelOf, serverUrl, downloadUrl = null, onRemoved = () => {}, stillMayUse = async () => 'unknown', now = Date.now }) {
    const router = express.Router();
    // Every route through this: an exception (a store write after a link call, say) is an
    // event with the request id and a 500, never a request left hanging
    const on = (method, p, fn) => router[method](p, (req, res) => Promise.resolve().then(() => fn(req, res)).catch((e) => {
        log({ event: 'home.api_error', result: 'failed', workspace: workspaceOf(req), user: req.user && req.user.id, request_id: req.homeRequestId, cause: errorCode(e) });
        if (!res.headersSent) fail(res, 500, 'that did not work; try again');
    }));
    const caller = (req) => ({ id: req.user.id, role: roleOf(req), ws: workspaceOf(req) });
    const fail = (res, status, error, extra = {}) => res.status(status).json({ success: false, error, ...extra });

    router.use((req, res, next) => {
        const h = req.get('x-request-id');
        req.homeRequestId = REQUEST_ID_RE.test(h || '') ? h : newRequestId();
        res.set('x-request-id', req.homeRequestId);
        if (!workspaceOf(req)) return fail(res, 403, 'no workspace in this session');
        if (req.method !== 'GET' && req.method !== 'HEAD' && !req.is('application/json')) return fail(res, 415, 'send JSON');
        // A browser says where a request comes from (Sec-Fetch-Site): a change from another site, a
        // sibling subdomain or no page at all is refused (review of 1.78.0-rc1: a page of another
        // site must not start an enrolment). Without the header (not a browser) the JSON rule holds.
        const site = req.get('sec-fetch-site');
        if (site && site !== 'same-origin' && req.method !== 'GET' && req.method !== 'HEAD') return fail(res, 403, 'cross-site request refused');
        if (!link) return fail(res, 503, 'home computers are not available here');
        return next();
    }, express.json({ limit: '2kb' }));

    // link failed: words for the panel, an event with the cause (never a secret, never link's own text)
    function linkFailed(res, e, ev) {
        log({ ...ev, result: 'failed', cause: linkCode(e) });
        if (e instanceof LinkError && e.code === 'bad_answer') return fail(res, 502, 'link_bad_answer');
        return fail(res, 503, 'link_unavailable');
    }

    // The caller's own enrolment, or a 404 answer (anyone else, any made-up id)
    function myEnrolment(req, res) {
        const me = caller(req);
        const row = ENROLMENT_ID_RE.test(req.params.id) ? store.getHomeEnrolment(req.params.id) : null;
        if (!row || row.user_id !== me.id || row.workspace_id !== me.ws || !R.can(me.role, 'computers.use')) {
            fail(res, 404, 'no such request');
            return null;
        }
        return row;
    }
    // The caller's own home computer, or a 404 answer
    function myComputer(req, res) {
        const me = caller(req);
        const d = store.getDesktop(req.params.id);
        if (!D.isHome(d) || d.workspace_id !== me.ws || !R.mayUse(d, me)) { fail(res, 404, 'no such computer'); return null; }
        return d;
    }
    const homeCount = (ws) => store.listWorkspaceDesktops(ws).filter(D.isHome).length;
    const base = (row, req) => ({ workspace: row.workspace_id, user: row.user_id, enrolment: row.id, request_id: req.homeRequestId });

    function computerOut(d, v = null, known = true, traffic = null) {
        return {
            id: d.id, name: d.name, kind: D.HOME_KIND, os: d.home_os, createdAt: d.created_at, url: '/d/' + d.id,
            deviceId: d.link_device_id,
            status: known ? liveStatus(v) : 'unknown',
            lastSeenSecondsAgo: v ? v.last_seen_s_ago : null,
            version: v ? v.version : null,
            replacedRecently: !!(v && v.replaced_recently),
            trafficThisMonth: traffic,
        };
    }

    // Bytes both ways since the 1st of this month (UTC) from link's daily counts (PROTOCOL
    // 7.2, L6; plan H4); null when link cannot say. Never fails the list.
    async function trafficThisMonth(deviceId, requestId) {
        if (!deviceId) return null;
        try {
            const t = await link.getTraffic(deviceId, { requestId });
            if (!t) return null;
            const month = new Date(now()).toISOString().slice(0, 7);
            return t.days.filter((d) => d.day.startsWith(month)).reduce((n, d) => n + d.bytes_from_device + d.bytes_to_device, 0);
        } catch (e) { return null; }
    }

    // Closes the gateway's record of an enrolment once; the first close records its event
    function close(row, req, state, { cause, desktopId = null } = {}) {
        if (store.closeHomeEnrolment(row.id, { state, desktopId, now: now() }) && state !== 'approved') {
            log({ event: state === 'failed' ? 'link.enroll.approve_failed' : 'link.enroll.' + state, result: state === 'failed' ? 'failed' : state, cause, ...base(row, req) });
        }
    }

    // link approved device `deviceId`: the home computer is made (once). If it cannot be, the
    // device is revoked (never left at link without a computer) and the reason thrown.
    // beforeMake(): 'yes' | 'no' | 'gave_up' | anything else, asked just before a new computer
    // is made (reconcile: the role of the person who started it, D4 minor); 'no' and 'gave_up'
    // (unknown for too long) revoke the device, anything else but 'yes' leaves everything as it
    // is (tried again)
    async function finish(row, req, deviceId, about, { beforeMake = null, via = null } = {}) {
        // The user's last word may have been "no" while this was waiting for link (refuse or
        // close, then a late approve or the sweep), or the device may be revoked already: then
        // never a computer; the device is revoked (again: idempotent)
        const cur = store.getHomeEnrolment(row.id) || row;
        if (cur.state === 'refusing' || (cur.closed_at && !cur.desktop_id && cur.state !== 'approved') || store.revocationOf(deviceId)) {
            if (!store.getHomeDesktopByDevice(deviceId)) {
                await revokeOrphan({ store, link, log }, { deviceId, workspaceId: row.workspace_id, userId: row.user_id, reason: 'not_wanted', requestId: req.homeRequestId });
            }
            close(row, req, 'refused', { cause: 'approved_then_refused' });
            const e = new Error('refused');
            e.refusal = 'refused';
            throw e;
        }
        // A computer that already holds this device must be this enrolment's own (same user and
        // workspace); link naming another person's device is not believed (row left open)
        const mineOr502 = (x) => {
            if (x.owner_id === row.user_id && x.workspace_id === row.workspace_id) return x;
            log({ event: 'link.enroll.approve_failed', result: 'failed', cause: 'device_of_another', ...base(row, req), device: deviceId });
            const e = new Error('link_bad_answer');
            e.refusal = 'link_bad_answer';
            throw e;
        };
        const had = store.getHomeDesktopByDevice(deviceId);
        if (had) { mineOr502(had); close(row, req, 'approved', { desktopId: had.id }); return { d: had, made: false }; }
        let d = null, why = null;
        if (!about || about.hostname === undefined || !D.HOME_OS.includes(systemOf(about.os))) why = 'unsupported_system';
        else if (beforeMake && (why = await beforeMake()) !== 'yes') {
            if (why !== 'no' && why !== 'gave_up') throw new Error('the role of the person who started it is not known now');
            why = why === 'no' ? 'role_lost' : 'role_unknown';
        } else {
            why = null;
            try {
                d = store.createHomeDesktop({ ownerId: row.user_id, workspaceId: row.workspace_id, name: nameFromHost(about.hostname), linkDeviceId: deviceId, homeOs: systemOf(about.os), now: now() });
            } catch (e) {
                const again = store.getHomeDesktopByDevice(deviceId);   // made meanwhile for the same device: not an orphan
                if (again) { mineOr502(again); close(row, req, 'approved', { desktopId: again.id }); return { d: again, made: false }; }
                why = e.code === 'home_limit' ? 'device_limit' : e.code === 'device_revoked' ? 'device_revoked' : 'not_made';
            }
        }
        if (!d) {
            // device_revoked: its revocation is queued already (unlinked from the computer meanwhile)
            if (why !== 'device_revoked') await revokeOrphan({ store, link, log }, { deviceId, workspaceId: row.workspace_id, userId: row.user_id, reason: why === 'role_lost' ? 'owner_role_lost' : why === 'role_unknown' ? 'role_unknown' : 'not_made', requestId: req.homeRequestId });
            close(row, req, 'failed', { cause: why });
            const e = new Error(why);
            e.refusal = why;
            throw e;
        }
        close(row, req, 'approved', { desktopId: d.id });
        log({ event: 'link.enroll.approved', result: 'ok', ...base(row, req), desktop: d.id, device: deviceId, fingerprint: about.fingerprint, ...(via ? { via } : {}) });
        return { d, made: true };
    }
    const REFUSAL_STATUS = { not_made: 500, link_bad_answer: 502 };
    const finishFailed = (res, e) => (e.refusal ? fail(res, REFUSAL_STATUS[e.refusal] || 409, e.refusal) : fail(res, 500, 'the computer could not be added; try again'));

    // ---- start: a code for the computer --------------------------------------------------
    on('post', '/enrolments', async (req, res) => {
        const me = caller(req);
        const ev = { event: 'link.enroll.created', workspace: me.ws, user: me.id, request_id: req.homeRequestId };
        const request = (req.body || {}).request;
        if (request !== undefined && !(typeof request === 'string' && APP_REQUEST_RE.test(request))) return fail(res, 400, 'bad request id');
        // a request kept in the tab through sign-in comes with that sign-in's tag: taken once
        const round = (req.body || {}).round;
        if (round !== undefined && !(request && typeof round === 'string' && ROUND_RE.test(round))) return fail(res, 400, 'bad sign-in tag');
        if (!R.can(me.role, 'computers.use')) return fail(res, 403, 'this role has no computers');
        if (homeCount(me.ws) >= D.HOME_PER_WORKSPACE) return fail(res, 409, 'device_limit', { limit: D.HOME_PER_WORKSPACE });
        // At most 2 open requests per person (task G3), next to link's 3 per workspace, so one
        // member cannot hold all of a workspace's. Requests being made right now count too.
        const mine = store.countOpenHomeEnrolments(me.id, now() - ENROL_LIFE_MS) + (starting.get(me.id) || 0);
        if (mine >= ENROL_PER_USER) { log({ ...ev, result: 'refused', cause: 'user_limit' }); return fail(res, 409, 'too_many_requests', { limit: ENROL_PER_USER }); }
        // The app's one-time request (sign in from the app): taken now, given back if no code is made
        const roundEntry = round === undefined ? null : signInRounds.get(round);
        const took = round === undefined ? 'ok' : takeRound(round, request, signInWho(me.id, me.ws), now());
        if (took === 'other_account') { log({ ...ev, result: 'refused', cause: 'round_other_account' }); return fail(res, 409, 'account_changed'); }
        if (took !== 'ok') { log({ ...ev, result: 'refused', cause: 'round_used' }); return fail(res, 404, 'request_expired'); }
        const app = request ? takeAppRequest(request) : null;
        if (request && !app) { log({ ...ev, result: 'refused', cause: 'request_expired' }); return fail(res, 404, 'request_expired'); }
        // both taken together, and given back together when no code is made
        starting.set(me.id, (starting.get(me.id) || 0) + 1);
        try { return await startEnrolment(req, res, me, ev, app); }
        finally {
            const n = starting.get(me.id) - 1; if (n > 0) starting.set(me.id, n); else starting.delete(me.id);
            if (app && !app.used) { appRequests.set(request, app); giveRoundBack(round, roundEntry); }
        }
    });
    const starting = new Map();   // user -> requests to link under way
    async function startEnrolment(req, res, me, ev, app = null) {
        let account = null, workspace = null;
        try { account = await accountOf(req); } catch (e) { account = null; }
        if (!account) { log({ ...ev, result: 'failed', cause: 'account_unavailable' }); return fail(res, 502, 'account_unavailable'); }
        try { workspace = textForComputer(await workspaceLabelOf(req)); } catch (e) { workspace = null; }
        if (!workspace) { log({ ...ev, result: 'failed', cause: 'workspace_unavailable' }); return fail(res, 502, 'account_unavailable'); }
        let e;
        try {
            e = await link.createEnrolment({ userId: me.id, workspaceId: me.ws, account, workspace }, { requestId: req.homeRequestId });
        } catch (err) {
            if (err instanceof LinkError && err.code === 'too_many_enrolments') { log({ ...ev, result: 'refused', cause: 'too_many_enrolments' }); return fail(res, 409, 'too_many_requests'); }
            return linkFailed(res, err, ev);
        }
        store.createHomeEnrolment({ id: e.enrolment_id, userId: me.id, workspaceId: me.ws, requestId: req.homeRequestId, now: now() });
        if (app) { app.used = true; bindToApp(e.enrolment_id, app, me); }
        log({ ...ev, result: 'ok', enrolment: e.enrolment_id, ...(app ? { via: 'app' } : {}) });
        const server = serverUrl(req);
        return res.status(201).json({
            id: e.enrolment_id, code: e.code, state: 'created', expiresIn: e.expires_in, server,
            download: { system: 'linux', url: downloadUrl, command: `sudo abrdesk-connect join --server ${server} ${e.code}` },
        });
    }

    // ---- poll: its state, and what the computer said about itself once it said yes ----------
    on('get', '/enrolments/:id', async (req, res) => {
        const row = myEnrolment(req, res);
        if (!row) return undefined;
        if (row.desktop_id) return res.json({ id: row.id, state: 'approved', computerId: row.desktop_id });
        if (row.closed_at) return res.json({ id: row.id, state: row.state });
        let v;
        try { v = await link.getEnrolment(row.id, { requestId: req.homeRequestId }); }
        catch (e) { return linkFailed(res, e, { event: 'link.enroll.poll', ...base(row, req) }); }
        if (!v) { close(row, req, 'expired', { cause: 'gone' }); return res.json({ id: row.id, state: 'expired' }); }
        if (v.state === 'approved') {
            // the approve answer was lost (PROTOCOL 7.1: link's read has device_id for this)
            try { const { d } = await finish(row, req, v.device_id, v); return res.json({ id: row.id, state: 'approved', computerId: d.id }); }
            catch (e) { return finishFailed(res, e); }
        }
        if (FINAL.has(v.state)) close(row, req, v.state, { cause: 'link' });
        const out = { id: row.id, state: v.state, expiresIn: v.expires_in };
        if (v.hostname !== undefined) {
            out.computer = { hostname: visible(v.hostname), os: visible(v.os), system: systemOf(v.os), version: v.version, fingerprint: v.fingerprint, supported: D.HOME_OS.includes(systemOf(v.os)) };
        }
        return res.json(out);
    });

    // ---- approve: the computer becomes this user's home computer -----------------------------
    on('post', '/enrolments/:id/approve', async (req, res) => {
        const row = myEnrolment(req, res);
        if (!row) return undefined;
        const me = caller(req);
        if (row.desktop_id) {
            const d = store.getDesktop(row.desktop_id);
            return d && D.isHome(d) && R.mayUse(d, me) ? res.json({ computer: computerOut(d) }) : fail(res, 409, 'wrong_state', { state: 'approved' });
        }
        return approveRow(row, req, res, me);
    });
    // The panel's approve, and the app's (as the person who tapped): link approves once the
    // computer said yes, then the home computer is made. notYet(): called when the computer has
    // not said yes yet (nothing was approved). fingerprint: the key the computer must have
    // claimed and said yes with (the app's).
    async function approveRow(row, req, res, me, { notYet = () => {}, answer = (d) => ({ computer: computerOut(d) }), via = null, fingerprint = null } = {}) {
        if (row.closed_at) return fail(res, 409, 'wrong_state', { state: row.state });
        if (row.state === 'refusing') return fail(res, 409, 'wrong_state', { state: 'refused' });
        const ev = { event: 'link.enroll.approved', ...base(row, req), ...(via ? { via } : {}) };
        let v;
        try { v = await link.getEnrolment(row.id, { requestId: req.homeRequestId }); }
        catch (e) { return linkFailed(res, e, ev); }
        if (!v) { close(row, req, 'expired', { cause: 'gone' }); return fail(res, 409, 'wrong_state', { state: 'expired' }); }
        if (fingerprint && v.fingerprint !== undefined && v.fingerprint !== fingerprint) { log({ ...ev, result: 'refused', cause: 'other_key' }); return fail(res, 409, 'not_this_device'); }
        let deviceId = null;
        if (v.state === 'approved') deviceId = v.device_id;
        else if (v.state !== 'confirmed') {
            if (FINAL.has(v.state)) close(row, req, v.state, { cause: 'link' });
            else notYet();
            return fail(res, 409, 'wrong_state', { state: v.state });
        } else {
            if (!D.HOME_OS.includes(systemOf(v.os))) { log({ ...ev, result: 'refused', cause: 'unsupported_system' }); return fail(res, 409, 'unsupported_system'); }
            if (homeCount(row.workspace_id) >= D.HOME_PER_WORKSPACE) { log({ ...ev, result: 'refused', cause: 'device_limit' }); return fail(res, 409, 'device_limit', { limit: D.HOME_PER_WORKSPACE }); }
            try {
                deviceId = (await link.approveEnrolment(row.id, { userId: me.id, requestId: req.homeRequestId })).device_id;
            } catch (e) {
                if (!(e instanceof LinkError)) return linkFailed(res, e, ev);
                if (e.code === 'device_limit') { log({ ...ev, result: 'refused', cause: 'device_limit' }); return fail(res, 409, 'device_limit', { limit: D.HOME_PER_WORKSPACE }); }
                if (e.code === 'wrong_state' && e.state === 'approved') {
                    // approved by an earlier try whose answer was lost: its device from the read
                    try { v = await link.getEnrolment(row.id, { requestId: req.homeRequestId }); } catch (e2) { return linkFailed(res, e2, ev); }
                    if (!v || v.state !== 'approved') return fail(res, 409, 'wrong_state', { state: v ? v.state : 'expired' });
                    deviceId = v.device_id;
                } else if (e.code === 'wrong_state') {
                    if (FINAL.has(e.state)) close(row, req, e.state, { cause: 'link' });
                    return fail(res, 409, 'wrong_state', { state: e.state });
                } else return linkFailed(res, e, ev);
            }
        }
        try {
            const { d, made } = await finish(row, req, deviceId, v, { via });
            return res.status(made ? 201 : 200).json(answer(d));
        } catch (e) { return finishFailed(res, e); }
    }

    // ---- sign in from the app (A1 doc, 1.81; review of 469d5eea) -----------------------------
    // The app starts a one-time request with its device key (no session) and opens the panel
    // page with the request's id. The person's one tap there turns that request into the code
    // (and only a tap: the page makes nothing on opening). The app claims the code and says yes
    // at link with that key (link checks the signature), then signs its questions here with
    // it: whether the code is its own (bound), so it can skip its question, and the approval,
    // which is made as the person who tapped, once, and only when link's enrolment carries the
    // same key. A code started without such a request (QR, typed, an old app) never opens here.
    // In memory: requests and codes live 10 minutes, and a restart only sends the app back to
    // the panel's approval. Five bad signatures end a code's way in.
    const appRequests = new Map();  // request id -> { key (raw), at }
    const boundToApp = new Map();   // enrolment id -> { key, fingerprint, user, ws, at, misses }
    function takeAppRequest(id) {
        const r = appRequests.get(id);
        appRequests.delete(id);
        return r && now() - r.at <= ENROL_LIFE_MS ? r : null;
    }
    function bindToApp(id, app, me) {
        if (boundToApp.size > 1000) for (const [k, b] of boundToApp) if (now() - b.at > ENROL_LIFE_MS) boundToApp.delete(k);
        boundToApp.set(id, { key: app.key, fingerprint: fingerprintOf(app.key), user: me.id, ws: me.ws, at: now(), misses: 0 });
    }
    // The enrolment's record when the app's key signed this question, else { cause } (a bad
    // signature is counted as a miss). The cause is for the log only; the app hears 404 either way.
    function openedBy(id, purpose, sig) {
        const b = ENROLMENT_ID_RE.test(id) ? boundToApp.get(id) : null;
        if (!b) return { cause: 'not_bound' };
        if (typeof sig !== 'string' || !APP_SIG_RE.test(sig)) return { cause: 'bad_sig' };
        if (now() - b.at > ENROL_LIFE_MS) { boundToApp.delete(id); return { cause: 'expired' }; }
        if (!appSigned(b.key, purpose, id, sig)) { if (++b.misses >= 5) boundToApp.delete(id); return { cause: 'bad_sig' }; }
        const row = store.getHomeEnrolment(id);
        if (!row) return { cause: 'no_row' };
        if (row.user_id !== b.user || row.workspace_id !== b.ws) return { cause: 'other_user' };
        if (row.closed_at || row.desktop_id) return { cause: 'closed' };
        return { b, row };
    }
    // No session: the key is the proof (as /api/device/unlink has its signature)
    const device = express.Router();
    const devicePerAddress = new UserRate({ limit: 30, windowMs: 60000, now });
    device.use((req, res, next) => {
        req.homeRequestId = newRequestId();
        res.set('x-request-id', req.homeRequestId);
        if (!req.is('application/json')) return fail(res, 415, 'send JSON');
        if (!link) return fail(res, 503, 'home computers are not available here');
        if (!devicePerAddress.take(clientOf(req))) return fail(res, 429, 'too_many_requests');
        return next();
    }, express.json({ limit: '1kb' }));
    const deviceOn = (p, fn) => device.post(p, (req, res) => Promise.resolve().then(() => fn(req, res)).catch((e) => {
        log({ event: 'home.api_error', result: 'failed', request_id: req.homeRequestId, cause: errorCode(e) });
        if (!res.headersSent) fail(res, 500, 'that did not work; try again');
    }));
    deviceOn('/requests', (req, res) => {
        const k = (req.body || {}).public_key;
        if (typeof k !== 'string' || !APP_KEY_RE.test(k)) return fail(res, 400, 'bad public key');
        if (appRequests.size > 10000) for (const [id, r] of appRequests) if (now() - r.at > ENROL_LIFE_MS) appRequests.delete(id);
        if (appRequests.size > 10000) return fail(res, 503, 'try_again');
        const id = crypto.randomBytes(32).toString('base64url');
        appRequests.set(id, { key: Buffer.from(k, 'base64url'), at: now() });
        log({ event: 'home.app_request', result: 'ok', request_id: req.homeRequestId });
        return res.status(201).json({ request: id });
    });
    deviceOn('/enrolments/:id/bound', (req, res) => {
        const o = openedBy(req.params.id, 'bound', (req.body || {}).sig);
        const ev = { event: 'home.app_bound', enrolment: ENROLMENT_ID_RE.test(req.params.id) ? req.params.id : null, request_id: req.homeRequestId };
        if (!o.row) { log({ ...ev, result: 'refused', cause: o.cause }); return fail(res, 404, 'no such request'); }
        log({ ...ev, result: 'ok', user: o.row.user_id, workspace: o.row.workspace_id });
        return res.json({ bound: true });
    });
    deviceOn('/enrolments/:id/approve', async (req, res) => {
        const ev = { event: 'link.enroll.approved', enrolment: req.params.id, request_id: req.homeRequestId, via: 'app' };
        const o = openedBy(req.params.id, 'approve', (req.body || {}).sig);
        if (!o.row) { log({ ...ev, result: 'refused', cause: o.cause }); return fail(res, 404, 'no such request'); }
        const { b, row } = o;
        boundToApp.delete(row.id);   // single use, before anything is awaited
        // The role now, as reconcile asks it (the tap was minutes ago, and there is no session)
        let may;
        try { may = await stillMayUse(row.workspace_id, row.user_id); } catch (e) { may = 'unknown'; }
        if (may !== 'yes') {
            log({ ...ev, ...base(row, req), result: 'refused', cause: may === 'no' ? 'role_lost' : 'role_unknown' });
            return may === 'no' ? fail(res, 403, 'not_allowed') : fail(res, 503, 'try_again');
        }
        return approveRow(row, req, res, { id: row.user_id, ws: row.workspace_id }, {
            notYet: () => boundToApp.set(row.id, b), answer: () => ({ state: 'approved' }), via: 'app', fingerprint: b.fingerprint,
        });
    });
    router.device = device;

    // Refuse or close met an approval whose answer never reached us (a lost approve answer;
    // there is no computer here): the user's last word is "no", so the device is revoked,
    // never left at link without a computer (it would also hold one of the 2 places of H4)
    async function unwantedApproval(row, req, res) {
        let v;
        try { v = await link.getEnrolment(row.id, { requestId: req.homeRequestId }); }
        catch (e) { return linkFailed(res, e, { event: 'link.enroll.refused', ...base(row, req) }); }
        if (v && v.state === 'approved' && !store.getHomeDesktopByDevice(v.device_id) && !store.revocationOf(v.device_id)) {
            await revokeOrphan({ store, link, log }, { deviceId: v.device_id, workspaceId: row.workspace_id, userId: row.user_id, reason: 'not_wanted', requestId: req.homeRequestId });
        }
        close(row, req, 'refused', { cause: 'approved_then_refused' });
        return res.json({ id: row.id, state: 'refused' });
    }

    async function refuse(row, req, res, viaDrop = false) {
        try {
            await link.refuseEnrolment(row.id, { userId: row.user_id, requestId: req.homeRequestId });
        } catch (e) {
            if (e instanceof LinkError && e.code === 'wrong_state' && e.state === 'approved') return unwantedApproval(row, req, res);
            if (e instanceof LinkError && e.code === 'wrong_state') {
                // link refuses only after the computer's yes (L2); before it, a "no" closes it
                if ((e.state === 'created' || e.state === 'claimed') && !viaDrop) return drop(row, req, res, true);
                if (FINAL.has(e.state)) close(row, req, e.state, { cause: 'link' });
                return fail(res, 409, 'wrong_state', { state: e.state });
            }
            return linkFailed(res, e, { event: 'link.enroll.refused', ...base(row, req) });
        }
        close(row, req, 'refused', { cause: 'panel' });
        return res.json({ id: row.id, state: 'refused' });
    }

    // ---- refuse: "this is not my computer". Before the computer said yes, link cannot refuse
    // it (L2): it is closed (dropped) instead, which ends it the same way for the computer.
    on('post', '/enrolments/:id/refuse', async (req, res) => {
        const row = myEnrolment(req, res);
        if (!row) return undefined;
        if (row.desktop_id) return fail(res, 409, 'wrong_state', { state: 'approved' });
        if (row.closed_at) return fail(res, 409, 'wrong_state', { state: row.state });
        store.markHomeEnrolmentRefusing(row.id);   // kept even if link cannot be reached now
        return refuse(row, req, res);
    });

    // ---- drop: the user closed "Add my computer". Before the computer said yes, link expires
    // it (7.1 drop); after, it is refused, so the computer does not wait for an answer that
    // will not come. Closing twice is fine.
    on('post', '/enrolments/:id/drop', async (req, res) => {
        const row = myEnrolment(req, res);
        if (!row) return undefined;
        if (row.desktop_id) return fail(res, 409, 'wrong_state', { state: 'approved' });
        if (row.closed_at) return res.json({ id: row.id, state: row.state });
        store.markHomeEnrolmentRefusing(row.id);   // kept even if link cannot be reached now
        return drop(row, req, res);
    });
    async function drop(row, req, res, viaRefuse = false) {
        try {
            await link.dropEnrolment(row.id, { userId: row.user_id, requestId: req.homeRequestId });
        } catch (e) {
            if (e instanceof LinkError && e.status === 404 && e.code === 'not_found') { close(row, req, 'expired', { cause: 'gone' }); return res.json({ id: row.id, state: 'expired' }); }
            if (e instanceof LinkError && e.code === 'wrong_state' && e.state === 'approved') return unwantedApproval(row, req, res);
            if (e instanceof LinkError && e.code === 'wrong_state') {
                if (e.state === 'confirmed' && !viaRefuse) return refuse(row, req, res, true);
                if (FINAL.has(e.state)) { close(row, req, e.state, { cause: 'link' }); return res.json({ id: row.id, state: e.state }); }
                return fail(res, 409, 'wrong_state', { state: e.state });
            }
            return linkFailed(res, e, { event: 'link.enroll.expired', ...base(row, req) });
        }
        close(row, req, 'expired', { cause: viaRefuse ? 'refused_before_yes' : 'dropped' });
        return res.json({ id: row.id, state: 'expired' });
    }

    // ---- browser link (PROTOCOL 4.4): the computer asked first; the page /link?t=TOKEN --------
    // The page finds the request by the long token of its address only (256 bits); the short code
    // is shown for matching by eye and never looked up. Look-ups: 20 a minute per client address.
    const lookupsPerAddress = new UserRate({ limit: 20, windowMs: 60000, now });
    const recent = new Map(); // user -> { id, at }: the request this person looked up last (approve needs it)
    on('post', '/link-requests/lookup', async (req, res) => {
        const me = caller(req);
        const ev = { event: 'link.request.lookup', workspace: me.ws, user: me.id, request_id: req.homeRequestId };
        if (!R.can(me.role, 'computers.use')) return fail(res, 403, 'this role has no computers');
        const token = typeof (req.body || {}).token === 'string' ? req.body.token : '';
        // per the real client behind Cloudflare (client-address.js)
        if (!lookupsPerAddress.take(clientOf(req))) { log({ ...ev, result: 'refused', cause: 'rate_limited' }); return fail(res, 429, 'too_many_requests'); }
        let v;
        try { v = await link.lookupLinkRequest(token, { userId: me.id, requestId: req.homeRequestId }); }
        catch (e) {
            if (e instanceof LinkError && e.status === 429) { log({ ...ev, result: 'refused', cause: 'link_rate_limited' }); return fail(res, 429, 'too_many_requests'); }
            return linkFailed(res, e, ev);
        }
        if (!v) { log({ ...ev, result: 'refused', cause: 'no_such_request' }); return fail(res, 404, 'no_such_request'); }
        recent.set(me.id, { id: v.enrolment_id, at: now() });
        if (recent.size > 10000) for (const [k, r] of recent) if (now() - r.at > ENROL_LIFE_MS) recent.delete(k);
        log({ ...ev, result: 'ok', enrolment: v.enrolment_id });
        return res.json({
            id: v.enrolment_id, code: v.code, expiresIn: v.expires_in,
            computer: { hostname: v.hostname, os: v.os, system: systemOf(v.os), version: v.version, fingerprint: v.fingerprint, supported: D.HOME_OS.includes(systemOf(v.os)) },
        });
    });
    // Only the request this person looked up (with its token) in the last 10 minutes
    const lookedUp = (req, res) => {
        const r = recent.get(req.user.id);
        if (!ENROLMENT_ID_RE.test(req.params.id) || !r || r.id !== req.params.id || now() - r.at > ENROL_LIFE_MS) { fail(res, 404, 'no such request'); return false; }
        return true;
    };

    on('post', '/link-requests/:id/approve', async (req, res) => {
        const me = caller(req);
        const ev = { event: 'link.request.approve', workspace: me.ws, user: me.id, enrolment: req.params.id, request_id: req.homeRequestId };
        // The workspace the page showed, by its id. The session's workspace (USSO issues one session
        // per workspace of this person) must be exactly that one: another tab may have switched
        // it, and the computer must never land in a workspace the person did not see.
        const named = (req.body || {}).workspace;
        if (typeof named !== 'string' || !named || named.length > 256) return fail(res, 400, 'workspace is needed');
        if (named !== me.ws) { log({ ...ev, result: 'refused', cause: 'workspace_changed' }); return fail(res, 409, 'workspace_changed'); }
        if (!R.can(me.role, 'computers.use')) return fail(res, 403, 'this role has no computers');
        if (!lookedUp(req, res)) return undefined;
        // A retry (the first answer was lost) finds its own record before the capacity is counted:
        // its computer may be the one that filled the last place
        let row = store.getHomeEnrolment(req.params.id);
        if (row && (row.user_id !== me.id || row.workspace_id !== me.ws)) return fail(res, 404, 'no such request');
        if (row && row.desktop_id) {
            const d = store.getDesktop(row.desktop_id);
            return d ? res.json({ computer: computerOut(d) }) : fail(res, 409, 'wrong_state', { state: 'approved' });
        }
        if (homeCount(me.ws) >= D.HOME_PER_WORKSPACE) { log({ ...ev, result: 'refused', cause: 'device_limit' }); return fail(res, 409, 'device_limit', { limit: D.HOME_PER_WORKSPACE }); }
        let account = null, workspace = null;
        try { account = await accountOf(req); } catch (e) { account = null; }
        try { workspace = textForComputer(await workspaceLabelOf(req)); } catch (e) { workspace = null; }
        if (!account || !workspace) { log({ ...ev, result: 'failed', cause: 'account_unavailable' }); return fail(res, 502, 'account_unavailable'); }
        // the gateway's record first: a lost answer is finished by reconcile, like "Add my computer"
        if (!row) {
            // another approval at the same moment may have made it: the same one is used
            try { row = store.createHomeEnrolment({ id: req.params.id, userId: me.id, workspaceId: me.ws, requestId: req.homeRequestId, now: now() }); }
            catch (e) { if (e.code === 'not_yours') return fail(res, 404, 'no such request'); throw e; }
        }
        let deviceId;
        try {
            deviceId = (await link.approveLinkRequest(row.id, { userId: me.id, workspaceId: me.ws, account, workspace, requestId: req.homeRequestId })).device_id;
        } catch (e) {
            if (!(e instanceof LinkError)) return linkFailed(res, e, ev);
            if (e.code === 'device_limit') { close(row, req, 'expired', { cause: 'device_limit' }); log({ ...ev, result: 'refused', cause: 'device_limit' }); return fail(res, 409, 'device_limit', { limit: D.HOME_PER_WORKSPACE }); }
            if (e.code !== 'wrong_state' || e.state !== 'approved') {
                if (e.code === 'wrong_state' || e.status === 404) { close(row, req, 'expired', { cause: 'link' }); return fail(res, 409, 'wrong_state', { state: e.state || 'expired' }); }
                return linkFailed(res, e, ev);
            }
            // approved by an earlier try whose answer was lost: the read below has the device
        }
        let v;
        try { v = await link.getEnrolment(row.id, { requestId: req.homeRequestId }); }
        catch (e) { return linkFailed(res, e, ev); }
        if (!v || v.state !== 'approved' || (deviceId && v.device_id !== deviceId)) return fail(res, 502, 'link_bad_answer');
        try {
            const { d, made } = await finish(row, req, v.device_id, v);
            return res.status(made ? 201 : 200).json({ computer: computerOut(d) });
        } catch (e) { return finishFailed(res, e); }
    });

    on('post', '/link-requests/:id/refuse', async (req, res) => {
        const me = caller(req);
        const ev = { event: 'link.request.refuse', workspace: me.ws, user: me.id, enrolment: req.params.id, request_id: req.homeRequestId };
        if (!lookedUp(req, res)) return undefined;
        try { await link.refuseLinkRequest(req.params.id, { userId: me.id, requestId: req.homeRequestId }); }
        catch (e) {
            if (e instanceof LinkError && (e.code === 'wrong_state' || e.status === 404)) return fail(res, 409, 'wrong_state', { state: e.state || 'expired' });
            return linkFailed(res, e, ev);
        }
        recent.delete(me.id);
        log({ ...ev, result: 'refused', cause: 'not_me' });
        return res.json({ id: req.params.id, state: 'refused' });
    });

    // ---- my home computers, with link's live status; and removals link has not taken yet ----
    on('get', '/computers', async (req, res) => {
        const me = caller(req);
        const mine = store.listWorkspaceDesktops(me.ws).filter((d) => D.isHome(d) && R.mayUse(d, me));
        let live = null;
        if (mine.length) {
            try { live = new Map((await link.listDevices(me.ws, { requestId: req.homeRequestId })).map((v) => [v.device_id, v])); }
            catch (e) { log({ event: 'home.status', result: 'failed', workspace: me.ws, user: me.id, request_id: req.homeRequestId, cause: linkCode(e) }); }
        }
        const traffic = live ? await Promise.all(mine.map((d) => trafficThisMonth(d.link_device_id, req.homeRequestId))) : mine.map(() => null);
        const computers = mine.map((d, i) => {
            const v = live ? live.get(d.link_device_id) || null : null;
            // link's answer naming another user for this device is not believed
            if (v && v.user_id !== d.owner_id) return computerOut(d, null, false);
            return computerOut(d, v, !!live, traffic[i]);
        });
        const t = now();
        const removing = R.can(me.role, 'computers.use') ? store.pendingRevocations()
            .filter((p) => p.desktop_id && p.workspace_id === me.ws && p.user_id === me.id)
            .map((p) => ({ id: p.desktop_id, name: p.name, since: p.created_at, attempts: p.attempts, overdue: t - p.created_at > 10 * 60 * 1000 })) : [];
        return res.json({ computers, removing, live: !mine.length || !!live });
    });

    // ---- rename: the same name rules as a cloud computer --------------------------------------
    on('patch', '/computers/:id', (req, res) => {
        const d = myComputer(req, res);
        if (!d) return undefined;
        let out;
        try { out = store.renameDesktop(d.id, (req.body || {}).name); }
        catch (e) { return fail(res, 400, e.message); }
        log({ event: 'home.rename', result: 'done', workspace: d.workspace_id, desktop: d.id, user: req.user.id, request_id: req.homeRequestId });
        return res.json(computerOut(out, null, false));
    });

    // ---- remove: gone here at once (Open fails even with link down), revocation queued and
    // tried now; one link does not take is retried (server.js) and listed under `removing`
    on('delete', '/computers/:id', async (req, res) => {
        const d = myComputer(req, res);
        if (!d) return undefined;
        try {
            const r = await revokeHome({ store, link, log, onRemoved }, d, { reason: 'removed', userId: req.user.id, requestId: req.homeRequestId });
            log({ event: 'home.remove', result: r.revoked ? 'done' : 'pending', workspace: d.workspace_id, desktop: d.id, device: d.link_device_id, user: req.user.id, request_id: req.homeRequestId });
            return res.json({ success: true, revoked: !!r.revoked, pending: !r.revoked });
        } catch (e) {
            log({ event: 'home.remove', result: 'failed', workspace: d.workspace_id, desktop: d.id, user: req.user.id, request_id: req.homeRequestId, cause: errorCode(e) });
            return fail(res, 500, 'the computer could not be removed; try again');
        }
    });

    // Enrolments left open here for longer than link keeps them open (10 minutes; 11 here):
    // the user never came back after an approve whose answer was lost. Approved at link: the
    // computer is made (the creator did approve it; it shows in the list and can be removed),
    // or the device revoked when it cannot be; anything else is closed. server.js runs this
    // every minute. -> { checked, made, closed, failed, gaveUp }
    // The session's role was checked at approve, but that may be long ago: before a computer is
    // made, the person's role is asked again (stillMayUse). A "no" counts only when it is still
    // "no" 10 minutes after the first one, with no other answer between (the membership
    // sweep's rule: revoking cannot be undone). Still not known an hour after the enrolment
    // began: the device is revoked rather than left at link without a computer (gaveUp, which
    // server.js reports).
    const ROLE_NO_MS = 10 * 60 * 1000, ROLE_GIVE_UP_MS = 60 * 60 * 1000;
    const roleNoSince = new Map();   // enrolment id -> when "no" was first answered
    const mayMake = (row, t) => async () => {
        let a;
        try { a = await stillMayUse(row.workspace_id, row.user_id); } catch (e) { a = 'unknown'; }
        if (a === 'yes') { roleNoSince.delete(row.id); return a; }
        if (a === 'no') {
            if (!roleNoSince.has(row.id)) roleNoSince.set(row.id, t);
            if (t - roleNoSince.get(row.id) >= ROLE_NO_MS) { roleNoSince.delete(row.id); return 'no'; }
        } else {
            roleNoSince.delete(row.id);
        }
        if (t - row.created_at >= ROLE_GIVE_UP_MS) { roleNoSince.delete(row.id); return 'gave_up'; }
        return 'unknown';
    };
    router.reconcile = async (t = now()) => {
        const out = { checked: 0, made: 0, closed: 0, failed: 0, gaveUp: 0 };
        const open = store.openHomeEnrolments(t - 11 * 60 * 1000);
        for (const id of [...roleNoSince.keys()]) if (!open.some((r) => r.id === id)) roleNoSince.delete(id);
        for (const row of open) {
            out.checked++;
            const req = { homeRequestId: newRequestId() };
            let v;
            try { v = await link.getEnrolment(row.id, { requestId: req.homeRequestId }); } catch (e) { out.failed++; continue; }
            if (v && v.state === 'approved') {
                try { if ((await finish(row, req, v.device_id, v, { beforeMake: mayMake(row, t) })).made) out.made++; }
                catch (e) {
                    out.failed++;
                    if (e.refusal === 'role_unknown') out.gaveUp++;
                    // not believed or refused: closed (logged once), not tried every minute
                    if (e.refusal) close(row, req, e.refusal === 'refused' ? 'refused' : 'failed', { cause: 'swept_' + e.refusal });
                }
                continue;
            }
            close(row, req, v && FINAL.has(v.state) ? v.state : 'expired', { cause: 'swept' });
            out.closed++;
        }
        return out;
    };

    return router;
}

// ---- Opening a session on a home computer (task G3; docs/home/G3-session.md) ----------------
// guacamole-lite dials guacd in the GuacdClient constructor, before processConnectionOpen runs
// (GuacdClient.js:23, ClientConnection.js:46), and link wants the pass-through's first line
// within 2 s of the TCP connect (PROTOCOL 6.2) while a stream can take 10 s (7.3). So "join
// or dial" is decided in the upgrade handler, before the browser connection is set up (S1's
// Q1 answer), and only a dial asks link for a stream. /api/token never comes here (I19).
const TICKET_RE = /^t_[A-Za-z0-9_-]{43}$/;   // PROTOCOL 2.1
const LINE_MAX = 512;                          // PROTOCOL 6.2

// The same rules as processConnectionOpen in server.js: a live connection is joined, a guest
// with nothing to join is refused, anything else dials
function branchFor({ live, guest }) {
    if (live) return 'join';
    if (guest) return 'refuse';
    return 'dial';
}

// The first line on a new pass-through connection (PROTOCOL 6.2): `LINK1 <token> <ticket>` for
// a dial, `LINK1 <token> join` for a join. Never logged: it carries the link token.
function passThroughLine({ branch, token, ticket }) {
    if (!LINK_TOKEN_RE.test(token || '')) throw new Error('link token is not 32+ printable characters');
    let word;
    if (branch === 'dial') {
        if (!TICKET_RE.test(ticket || '')) throw new Error('a dial needs its stream ticket');
        word = ticket;
    } else if (branch === 'join') {
        if (ticket !== undefined) throw new Error('a join has no ticket');
        word = 'join';
    } else {
        throw new Error('unknown branch: ' + branch);
    }
    const line = `LINK1 ${token} ${word}\n`;
    if (Buffer.byteLength(line) > LINE_MAX) throw new Error('link line too long');
    return line;
}

// Why a home computer cannot be opened: link's words (PROTOCOL 7.3) and one of the gateway's
// own (`unavailable`: link not set up, unreachable or answering badly). The browser connection
// is closed with the code and the reason `home:<word>`; the page shows the word
// (public/home-connect.js).
// The clipboard gate of a media stream: the desktop's clipboard belongs to the owner, and to the
// editor while editing (share.js mayUseDesktopData), as on the guacd path (server.js
// withoutClipboard). The relay's bytes are split into frames (SCREEN-PROTOCOL 1.5) and a
// `clipboard` frame (0x12, either way) passes only while mayUse() says so at that moment; every
// other frame passes as it is. A framing error throws (the stream is not screen/1 then).
const CLIPBOARD_CODE = 0x12;
// also(frame): another rule for the other frames (inputGate below).
function clipboardGate(mayUse, also = () => true) {
    const split = new Splitter();
    return (bytes) => {
        const frames = split.push(bytes);
        const keep = frames.filter((f) => (f[0] !== CLIPBOARD_CODE || mayUse()) && also(f));
        if (keep.length === 1) return Buffer.from(keep[0].buffer, keep[0].byteOffset, keep[0].length); // no copy
        return keep.length ? Buffer.concat(keep) : null;
    };
}

// The input of a person the computer is lent to (audit 2026-12-27, C12): mouse and keys pass only
// while they hold control (share.js), as on the guacd path, and what they hold down goes up when
// control moves on. Their `signal` never passes: a direct path to the computer would take their
// input past this gate. Only these two small bodies are read, and never logged. What is not exactly the
// protocol's pointer or key does not pass and is not remembered: up() writes it again later, and a
// field of any length or type broke that (review 2026-12-27: it stopped the whole gateway).
const POINTER_CODE = 0x20, KEY_CODE = 0x21, SIGNAL_CODE = 0x17, CHUNK_CODE = 0x30;
function inputGate(mayInput) {
    const keys = new Set();
    let pointer = null;                  // where the last one passed was, while a button is down
    const decoder = new ScreenDecoder('session', 'viewer');
    decoder.hello = true;                // the hello passes by this gate: only single messages are read here
    const up = () => {
        const out = [...keys].map((keysym) => encodeScreen('session', 'viewer', 'key', { keysym, down: false }));
        if (pointer) out.push(encodeScreen('session', 'viewer', 'pointer', { ...pointer, buttons: 0, wheel: 0 }));
        keys.clear(); pointer = null;
        return out.length ? Buffer.concat(out.flat()) : null;
    };
    const passes = (f) => {
        if (f[0] === SIGNAL_CODE || f[0] === CHUNK_CODE) return false;   // a viewer sends no chunks
        if (f[0] !== POINTER_CODE && f[0] !== KEY_CODE) return true;
        if (!mayInput()) return false;
        let m;
        try { m = decoder.push(f).fields; } catch (e) { return false; }
        if (f[0] === POINTER_CODE) { pointer = m.buttons ? { x: m.x, y: m.y } : null; return true; }
        if (m.down) { if (keys.size >= 64) return false; keys.add(m.keysym); } else keys.delete(m.keysym);
        return true;
    };
    return { passes, up };
}

const HOME_CLOSE = { offline: 4801, paused: 4802, screen_down: 4803, busy: 4804, revoked: 4805, timeout: 4806, unavailable: 4807, replaced: 4808, traffic_cap: 4809 };
// The viewer's line closed with 4812: the device's path went silent, link holds the session, and the viewer
// rejoins it (screen-viewer.js). Not a home-connection word: it is not in HOME_CLOSE.
const MEDIA_RECONNECT_CLOSE = 4812;
// A held media session (its device's path went silent) waits this long for the viewer to rejoin; link holds
// it for the same time (link/streams.js holdMs) and the device for its own (media.Resume).
const MEDIA_HOLD_MS = 45 * 1000;
const LINK_WORDS = new Set(['offline', 'paused', 'screen_down', 'busy', 'revoked', 'timeout', 'traffic_cap']);
// What a link failure is logged as: one of link's known words, else its HTTP status. link's own
// text (its `error` field) may hold anything, so it is never logged as it came.
const LINK_CODES = new Set([...LINK_WORDS, 'not_found', 'not_chosen', 'unsupported', 'unauthorized', 'bad_request', 'unreachable', 'bad_answer',
    'too_many_enrolments', 'wrong_state', 'device_limit', 'home_limit', 'device_revoked', 'not_yours']);
const linkCode = (e) => (e instanceof LinkError ? (LINK_CODES.has(e.code) ? e.code : (e.status ? `http_${e.status}` : 'error')) : 'error');
// Any failure as logged or stored: link's code (linkCode), else only the error's class name (TypeError, Error), never
// its text (it may hold link's answer, a path or a person's data)
const errorCode = (e) => (e instanceof LinkError ? linkCode(e) : (e && /^[A-Za-z]{1,40}$/.test(e.name || '') ? e.name : 'error'));
function wordOf(e) {
    if (e instanceof LinkError && e.status === 409 && LINK_WORDS.has(e.code)) return { word: e.code, result: 'refused', cause: e.code };
    if (e instanceof LinkError && e.code === 'timeout' && !e.status) return { word: 'timeout', result: 'failed', cause: 'link_timeout' };
    return { word: 'unavailable', result: 'failed', cause: linkCode(e) };
}

// At most `limit` in any `windowMs` per user (task G3: 20 stream requests a minute, so one
// member cannot use up a workspace's 60 at link). In memory: a restart forgets, which only
// ever allows more, never locks the owner of a computer out for good.
class UserRate {
    constructor({ limit = 20, windowMs = 60000, now = Date.now, maxUsers = 10000 } = {}) {
        Object.assign(this, { limit, windowMs, now, maxUsers });
        this.byUser = new Map();
    }
    take(userId) {
        const t = this.now();
        const since = t - this.windowMs;
        const seen = (this.byUser.get(userId) || []).filter((x) => x > since);
        this.byUser.delete(userId);                    // most recently used last: the oldest go first below
        if (seen.length >= this.limit) { this.byUser.set(userId, seen); return false; }
        seen.push(t);
        this.byUser.set(userId, seen);
        if (this.byUser.size > this.maxUsers) this.prune(since);
        return true;
    }
    prune(since = this.now() - this.windowMs) {
        for (const [u, seen] of this.byUser) if (!seen.some((x) => x > since)) this.byUser.delete(u);
        while (this.byUser.size > this.maxUsers) this.byUser.delete(this.byUser.keys().next().value);
    }
    size() { this.prune(); return this.byUser.size; }
}

const BROWSER_REQUEST_RE = /^[A-Za-z0-9_-]{1,64}$/;
// The browser went away while its upgrade waited (ws's own test before it upgrades; under Bun
// a closed upgrade socket is ended, not destroyed)
const gone = (socket) => socket.destroyed || !socket.readable || !socket.writable;
const SIZE = (v, fallback) => { const n = Math.round(Number(v)); return Number.isFinite(n) && n >= 320 && n <= 4096 ? n : fallback; };

// The opener of one gateway. link: web/link-client.js (null: home computers are off here);
// token: LINK_API_TOKEN, sent on the pass-through's first line; liveOf(room): the guacd
// connection id the room's next browser connection would join (live or held), or null.
// upgrade() takes over a desktop WebSocket upgrade of a home room the caller has already
// authorised (rooms.resolve: only the adder); wss is the guacamole-lite server object that
// dials link's pass-through.
function createHomeOpener({ link, token, liveOf, log = () => {}, now = Date.now, streamsPerMinute = 20, openingMs = 25000, maxWaiting = 8, quietMs = 60000 }) {
    const rate = new UserRate({ limit: streamsPerMinute, windowMs: 60000, now });
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    // The first line, made at connect (installHomeLine); the link token stays in this closure,
    // never on the request
    const line = (branch, ticket) => passThroughLine({ branch, token, ticket });
    // The same refusal of the same computer again within quietMs (a page retrying an Offline
    // computer): counted (metrics) but marked `quiet`, so server.js keeps one event, not dozens
    const lastRefusal = new Map();
    function quiet(key) {
        const t = now();
        const seen = lastRefusal.get(key);
        if (lastRefusal.size > 5000) for (const [k, v] of lastRefusal) if (t - v >= quietMs) lastRefusal.delete(k);
        if (seen !== undefined && t - seen < quietMs) return true;
        lastRefusal.set(key, t);
        return false;
    }

    // A dial in flight for a room (from the stream request until its guacd connection is live
    // or ends): another browser connection of the same room waits for it and then joins, so
    // two tabs opened at once wake the computer once
    function startOpening(room) {
        let timer = null;
        const o = {
            ended: false, ws: null, guacd: null,
            end: () => { if (o.ended) return; o.ended = true; clearTimeout(timer); if (room.homeOpening === o) room.homeOpening = null; },
            // its browser connection or its guacd connection ended (guacamole-lite removes the
            // socket's close listeners before it destroys it, so this is read, not heard)
            over: () => o.ended || (o.ws && o.ws.readyState >= 2) || (o.guacd && o.guacd.state === o.guacd.STATE_CLOSED),
        };
        timer = setTimeout(o.end, openingMs);
        if (timer.unref) timer.unref();
        room.homeOpening = o;
        return o;
    }
    // The room's dial in flight, if it is still going
    const openingOf = (room) => {
        const o = room.homeOpening;
        if (o && o.over()) o.end();
        return room.homeOpening;
    };

    // allowed(): the person's access asked again after each wait (a revoke may have come meanwhile)
    async function upgrade({ req, socket, head, wss, room, deviceId, userId, guest = false, workspaceId = null, allowed = () => true }) {
        const asked = new URL(req.url, 'http://x').searchParams.get('udesk_request');
        const requestId = BROWSER_REQUEST_RE.test(asked || '') ? asked : newRequestId();
        const ev = { event: 'home.stream', workspace: workspaceId, desktop: room.key, device: deviceId || null, user: userId, request_id: requestId };
        const refuse = (word, result, cause) => {
            log({ ...ev, result, word, cause, ...(quiet(`${room.key}|${word}|${cause}`) ? { quiet: true } : {}) });
            if (gone(socket)) return;
            try { wss.handleUpgrade(req, socket, head, (ws) => ws.close(HOME_CLOSE[word], 'home:' + word)); } catch (e) { socket.destroy(); }
        };
        const accept = (decision) => {
            req.udeskLink = decision;
            try {
                wss.handleUpgrade(req, socket, head, (ws) => {
                    if (decision.opening) decision.opening.ws = ws;
                    // a connection that ends before guacd answered keeps nothing of the stream
                    ws.once('close', () => { delete decision.stream; delete decision.ticket; });
                    // and in any case once link's ticket is dead (guacamole-lite may remove the
                    // close listener above)
                    if (decision.ticket) { const t = setTimeout(() => { delete decision.stream; delete decision.ticket; }, openingMs); if (t.unref) t.unref(); }
                    wss.emit('connection', ws, req);
                });
            } catch (e) {
                if (decision.opening) decision.opening.end();
                delete decision.stream; delete decision.ticket;
                socket.destroy();
                log({ ...decision.ev, result: 'failed', cause: 'upgrade_error' });
            }
        };
        // A page of another site, or a token that is bad, expired or for another computer, was
        // turned away by the caller before this runs (server.js upgrade handler: originAllowed,
        // openToken, the same rules as for cloud computers), so link is never asked for it (I19)
        if (!link || !token || !deviceId) return refuse('unavailable', 'failed', 'link_off');

        // Another connection of this room is dialling: wait until it is live (then join it) or
        // has ended. The last test and the start of a new dial are one synchronous step.
        let waitedOn = null;
        room.homeWaiting = (room.homeWaiting || 0) + 1;
        try {
            if (room.homeWaiting > maxWaiting) return refuse('busy', 'refused', 'too_many_waiting');
            const until = Date.now() + openingMs;
            while (openingOf(room) && !liveOf(room)) {
                waitedOn = room.homeOpening;
                if (gone(socket)) return undefined;
                if (Date.now() >= until) return refuse('timeout', 'failed', 'waited_for_another');
                await sleep(50);
            }
        } finally {
            room.homeWaiting--;
        }
        if (gone(socket)) return undefined;
        // Removed (or its owner lost it), or the person lost it, while this waited: access was checked before the wait
        if (room.dropped) return refuse('revoked', 'refused', 'removed');
        if (!allowed()) return refuse('revoked', 'refused', 'access_lost');
        // The dial it waited for failed: the same answer, without asking link (and waking the
        // computer) again at once
        if (waitedOn && waitedOn.failed && !liveOf(room)) return refuse(waitedOn.failed.word, waitedOn.failed.result, 'same_as_another_tab');
        const branch = branchFor({ live: liveOf(room), guest });
        if (branch === 'refuse') return refuse('unavailable', 'refused', 'guest');
        if (branch === 'join') return accept({ branch, line, ev });

        if (!rate.take(userId)) return refuse('busy', 'refused', 'user_limit');
        const o = startOpening(room);
        let s;
        try { s = await link.openStream(deviceId, { requestId }); } catch (e) {
            const w = wordOf(e);
            o.failed = w;                              // for the connections that waited for it
            o.end();
            return refuse(w.word, w.result, w.cause);
        }
        const sev = { ...ev, stream: s.stream_id };
        const lost = room.dropped ? 'removed' : (!allowed() ? 'access_lost' : null);
        if (gone(socket) || lost) {
            o.end();
            log({ ...sev, result: 'unused', cause: lost || 'browser_gone' });
            return lost ? refuse('revoked', 'refused', lost) : undefined;
        }
        log({ ...sev, result: 'ok' });
        return accept({ branch, line, ticket: s.ticket, stream: { host: s.host, port: s.port, screen_password: s.screen_password, protocol: s.protocol || 'vnc', screen_username: s.screen_username }, ev: sev, opening: o, log });
    }

    return { upgrade, rate };
}

// What guacd is told for a home computer: exactly the fixed list (desktop.js
// homeGuacdConnection; I17), with the size the browser asked for; nothing from the token.
// `args: 'connect'` is not a guacd setting: guacamole-lite answers guacd's `args` list by
// looking each name up in this object, and the first name, `args`, gives the instruction's
// own name (`connect`; its default in Server.js, which this object replaces).
function homeSettings(compiled, stream) {
    const c = compiled || {};
    return { args: 'connect', ...homeGuacdConnection({ width: SIZE(c.width, 1024), height: SIZE(c.height, 768) }, stream).settings };
}
// The protocol guacd is told to select for a dial: the stream's (C7: rdp for GNOME Remote
// Desktop), vnc otherwise
const homeType = (stream) => (stream && stream.protocol === 'rdp' ? 'rdp' : 'vnc');

// Wraps GuacdClient.processConnectionOpen once per process. A connection whose upgrade carries
// a home decision gets, on its fresh pass-through socket and before guacd's first message: the
// fixed guacd settings and type `vnc` (built from the room and link's answer, whatever the token
// said), then the first line. The branch is taken again here against the room's live
// connection, in the same tick as server.js's join patch (which runs right after this one), so
// the line and guacd's select always agree: live now → join (a dial's stream is then left
// unused and closes at link after 10 s: S1 Q3); nothing live for a join → closed (the page
// tries again). Install it after server.js's join patch. Connections without a decision
// (cloud computers) take the old path unchanged.
function installHomeLine(GuacdClientClass, { roomOf = (conn) => conn.webSocket.upgradeReq.udeskRoom, liveOf = (room) => room.liveConnectionId() || (room.held && room.held.id) || null } = {}) {
    const before = GuacdClientClass.prototype.processConnectionOpen;
    if (before.udeskHomeLine) return;
    const patched = function () {
        const conn = this.clientConnection;
        const ws = conn && conn.webSocket;
        const d = ws && ws.upgradeReq && ws.upgradeReq.udeskLink;
        if (!d) return before.call(this);
        const room = roomOf(conn);
        const live = liveOf(room);
        const stream = d.stream || null;
        delete d.stream;                               // the screen password lives on in guacd's settings only
        if (d.opening) d.opening.guacd = this;
        if (room.dropped) { delete d.ticket; return conn.close(new Error('home: the computer was removed')); }
        this.udeskHome = true;
        let branch;
        if (live) {
            branch = 'join';
            if (d.branch === 'dial' && d.log) d.log({ ...d.ev, result: 'unused', cause: 'joined' });
        } else if (d.branch === 'dial') {
            branch = 'dial';
        } else {
            return conn.close(new Error('home: the connection to join has ended'));
        }
        try {
            // VNC here has no sound or video: nothing of the browser's query goes into the
            // handshake but the image types server.js filters
            conn.query.GUAC_AUDIO = [];
            conn.query.GUAC_VIDEO = [];
            conn.connectionType = homeType(branch === 'dial' ? stream : null);
            conn.connectionSettings = { connection: homeSettings(conn.connectionSettings && conn.connectionSettings.connection, branch === 'dial' ? stream : null) };
            this.guacdConnection.write(d.line(branch, branch === 'dial' ? d.ticket : undefined));
        } catch (err) {
            return conn.close(new Error('home: ' + err.message));
        } finally {
            delete d.ticket;                           // presented once; never kept
        }
        return before.call(this);
    };
    patched.udeskHomeLine = true;
    GuacdClientClass.prototype.processConnectionOpen = patched;
    // guacd has been told the screen password in the handshake reply: not kept after it (the
    // connection may be held for a while)
    const reply = GuacdClientClass.prototype.sendHandshakeReply;
    GuacdClientClass.prototype.sendHandshakeReply = function () {
        // Removed while guacd was answering: no connect goes out, nothing is held
        if (this.udeskHome && roomOf(this.clientConnection).dropped) {
            this.clientConnection.noHold = true;
            return this.clientConnection.close(new Error('home: the computer was removed'));
        }
        const r = reply.call(this);
        if (this.udeskHome) {
            const c = this.clientConnection.connectionSettings.connection;
            delete c.password; delete c.hostname; delete c.port; delete c.username;
        }
        return r;
    };
}

// ---- On or off at start (D4 review S-6, S-7 and the APP_URL minor) -------------------------
// Home computers run only with everything that keeps them safe: link's internal API at an IP
// address (the token is never sent to a name another container on a shared network could
// take), its pass-through at an IP address, link's token by its rule, this place's own address
// for the install command (never the Host header), and in SaaS the USSO agent the membership
// check needs (I18: a member who leaves must lose their computers). Anything missing or
// malformed keeps home computers off, with every reason in one line (server.js prints and
// reports it); the gateway itself, with every cloud computer, runs on: a slip in a setting of
// one feature must not take the others down. link itself is kept when its address and token
// are good, for revocations already queued.
// env: process.env; saas: workspaces (UDESK_SAAS=1); makeAgent(): the USSO agent (reads the
// key file; throws when it cannot). -> { on, reason, link, token, pass: {host, port}, appUrl, agent }
const IP_URL_RE = /^http:\/\/(\[[0-9A-Fa-f:.]+\]|[0-9.]+):(\d{1,5})\/?$/;
const PORT_RE = /^\d{1,5}$/;
const portOk = (p) => PORT_RE.test(p) && Number(p) >= 1 && Number(p) <= 65535;
function linkApiUrlOk(s) {
    const m = IP_URL_RE.exec(s);
    return !!m && net.isIP(m[1].replace(/^\[|\]$/g, '')) !== 0 && portOk(m[2]);
}
const LOOPBACK = (h) => h === 'localhost' || h === '[::1]' || (net.isIPv4(h) && h.startsWith('127.'));
// APP_URL: https (http on loopback only), nothing but scheme, host and port -> its origin, or null
function appOrigin(s) {
    if (!s || /[\s@?#]/.test(s)) return null;
    let u;
    try { u = new URL(s); } catch (e) { return null; }
    if (u.pathname !== '/' || u.username || u.password) return null;
    // a host name a shell takes as one plain word (it goes into the install command)
    if (!/^(?:[a-z0-9-]+(?:\.[a-z0-9-]+)*|\[::1\])(?::\d{1,5})?$/.test(u.host)) return null;
    if (u.protocol !== 'https:' && !(u.protocol === 'http:' && LOOPBACK(u.hostname))) return null;
    return u.origin;
}
function homeConfig(env = process.env, { saas = false, makeAgent = () => null } = {}) {
    const out = { on: false, reason: null, link: null, token: null, pass: null, appUrl: null, agent: null };
    const apiUrl = env.LINK_API_URL || '', token = env.LINK_API_TOKEN || '';
    if (!apiUrl && !token) return out;                       // not set up here: off, nothing to say
    const why = [];
    if (!apiUrl || !token) why.push('LINK_API_URL and LINK_API_TOKEN must both be set');
    if (apiUrl && !linkApiUrlOk(apiUrl)) why.push('LINK_API_URL must be http://<IP address>:<port> (no name, user, path, query or fragment)');
    if (token && !LINK_TOKEN_RE.test(token)) why.push("LINK_API_TOKEN must be 32+ printable characters without spaces (link's rule)");
    if (!why.length) {
        out.link = new LinkClient({ url: apiUrl, token });
        out.token = token;
    }
    const passHost = env.LINK_PASS_HOST || '', passPort = env.LINK_PASS_PORT || '4822';
    const passWhy = [];
    if (!net.isIP(passHost)) passWhy.push("LINK_PASS_HOST must be set to link's IP address");
    if (!portOk(passPort)) passWhy.push('LINK_PASS_PORT must be a port (1-65535)');
    if (!passWhy.length) out.pass = { host: passHost, port: Number(passPort) };
    why.push(...passWhy);
    out.appUrl = appOrigin(env.APP_URL || '');
    if (!out.appUrl) why.push("APP_URL must be this place's own https address (http only on loopback): the install command is built from it");
    if (saas) {
        if (!env.USSO_AGENT_ID || !env.USSO_AGENT_KEY_FILE) {
            why.push('no USSO agent (USSO_AGENT_ID, USSO_AGENT_KEY_FILE): the check that the person who added a computer is still a member (I18) cannot run');
        } else {
            let cause = 'none made';
            try { out.agent = makeAgent() || null; } catch (e) { out.agent = null; cause = String(e && e.message).slice(0, 120); }
            if (!out.agent) why.push(`USSO agent cannot be used (${cause}): the membership check (I18) cannot run`);
        }
    }
    out.on = !why.length;
    out.reason = why.length ? why.join('; ') : null;
    return out;
}

// ---- Media sessions of home computers (task R3; docs/home/SCREEN-PROTOCOL.md 7; docs/PLAN-own-screen.md 9.4) ----
// A viewer's WebSocket at /media, beside the guacamole one. The upgrade handler (server.js) runs
// the same checks as for the desktop first (origin, sign-in, access, page token). Then the media
// opener: a stream from link (7.9), the pass-through line (7.5), and the frames piped both ways as
// they are. The gateway reads only the frame headers (1.5), to drop clipboard frames the person may
// not use now (clipboardGate); it parses no body (7.3). It lives here, not in its own file: the
// compose file mounts only the modules listed in it (compose-mounts test).
//
// Lease (7.7). While a viewer is attached, the gateway refreshes link's lease every 20 s. On the
// direct path the viewer keeps the lease itself, with keep (HTTPS). A session ends when the
// viewer leaves and is not on the direct path (DELETE); when the computer is removed (endRoom:
// the viewer gets 4805, DELETE); when link ends the stream or its lease runs out (the viewer's
// socket closes, no DELETE needed). Every call of a session carries the request id of its
// upgrade, so one id follows it from the gateway to link (plan A7).
//
// Join. One viewer per session: a second viewer of ANOTHER person while one is attached is busy (4804).
// A second viewer of the SAME person takes over: the older viewer closes with 4808 (replaced), its
// session ends at link (cause `replaced`) and a new stream opens for the newer one. The
// gateway does not fan a session out to two viewers: it would have to take the second viewer's
// hello out of the stream, which means parsing it. A held session (its viewer went direct) is
// ended when another viewer comes (DELETE), and a new one is dialled.
//
// Never logged: the ticket, the link token and any frame or key (I12, N7).
const WebSocketServer = WS.WebSocketServer || WS.Server;
const MEDIA_LEASE_REFRESH_MS = 20 * 1000;   // 7.7: every 20 s while a viewer is attached
const MEDIA_DIRECT_KEEP_MS = 60 * 1000;     // a keep for the direct path this recent: the session stays at link
const MEDIA_DIAL_MS = 2000;                 // 7.5: the first line within 2 s of the connect
const MEDIA_PENDING_MAX = 64;               // viewer messages kept until the pass-through is up
const MEDIA_MAX_PAYLOAD = 65536;            // one viewer message at most (a screen/1 frame is smaller; 1009 above)
const MEDIA_BUFFER_MAX = 4 * 1024 * 1024;   // device bytes the viewer's socket may hold: above it the pass-through pauses
const MEDIA_BUFFER_LOW = 1024 * 1024;       // ...and it resumes once the viewer's socket holds this much or less
const MEDIA_DRAIN_POLL_MS = 20;
const DELETE_HOLD_MS = 2000;                // the pass-through stays open at most this long for a DELETE to link
const DELETE_TRIES = 5;                     // a removal's DELETE: tried this often (1+2+4+8 s apart by default)
const ROOM_KEY_RE = /^[A-Za-z0-9_-]{16,32}$/;

// The first line of a media pass-through connection (7.5). Never logged: it carries the token.
const mediaLine = (token, ticket) => `LINK1 ${token} media ${ticket}\n`;
const mediaEv = (e) => ({ event: 'home.media', workspace: e.workspaceId, desktop: e.roomKey, device: e.deviceId, user: e.userId, request_id: e.requestId, stream: e.streamId });



// deps: link (link-client, or null when home computers are off here), token (LINK_API_TOKEN),
// pass ({host, port}: link's pass-through), log(event), now(), setIntervalFn / clearIntervalFn
// (the lease timer; a fake clock in tests), streamsPerMinute (per person, as the home opener).
// deleteRetryMs: a DELETE that fails after a person lost the computer is tried again after this,
// doubling (DELETE_TRIES in all); link's lease ends the stream in any case.
function createMediaOpener({ link, token, pass, log = () => {}, now = Date.now, setIntervalFn = setInterval, clearIntervalFn = clearInterval, streamsPerMinute = 20, leaseMs = MEDIA_LEASE_REFRESH_MS, directMs = MEDIA_DIRECT_KEEP_MS, dialMs = MEDIA_DIAL_MS, connect = (o) => net.connect(o), deleteRetryMs = 1000 }) {
    if (token && !LINK_TOKEN_RE.test(token)) throw new Error('link token is not 32+ printable characters');
    const rate = new UserRate({ limit: streamsPerMinute, windowMs: 60000, now });
    const wss = new WebSocketServer({ noServer: true, maxPayload: MEDIA_MAX_PAYLOAD });
    const sessions = new Map();   // room key -> session (attached, or held after a direct path)
    // room key -> the upgrade in progress (only one at a time): { userId, cancelled }. endUser
    // finds it there before it is a session, and marks it, so the stream link opens is never given.
    const opening = new Map();

    const recentDirect = (e) => e.lastDirect > 0 && now() - e.lastDirect < directMs;

    function clearLease(e) {
        if (e.timer) { clearIntervalFn(e.timer); e.timer = null; }
    }
    // The session leaves the registry and its pass-through closes (no call to link)
    function release(e) {
        const t = detach(e);
        if (t) t.destroy();
    }
    // The session leaves the registry; -> the pass-through socket, not yet closed
    function detach(e) {
        e.ended = true;
        clearLease(e);
        if (sessions.get(e.roomKey) === e) sessions.delete(e.roomKey);
        const t = e.tcp;
        e.tcp = null;
        return t;
    }
    // The session ends at link (DELETE, with the cause), and only then does the pass-through close:
    // link must see the gateway's request before the pass-through's end, or it ends the stream as
    // `swept` and not as `left` (SCREEN-PROTOCOL 7.6). The hold is bounded: a link that does not answer
    // in DELETE_HOLD_MS loses only the reason.
    function endAtLink(e, cause, tries = 1) {
        const t = detach(e);
        const done = deleteAtLink(e, cause, tries);
        if (t) {
            const bound = new Promise((r) => { const tm = setTimeout(r, DELETE_HOLD_MS); if (tm.unref) tm.unref(); });
            Promise.race([done, bound]).then(() => t.destroy());
        }
        return done;
    }
    // The viewer's socket closes with a word. ws's own close event is ignored from here on.
    function closeViewer(e, code, reason) {
        const ws = e.ws;
        e.ws = null;
        if (ws) { try { ws.close(code, reason); } catch (err) { /* gone */ } }
    }
    // link is asked to end the stream (DELETE, idempotent): its failure is logged and, `tries` > 1,
    // tried again with a doubling wait; the lease ends it anyway. Callers that must not wait on
    // link (a removal) do not await it.
    async function deleteAtLink(e, cause, tries = 1) {
        for (let i = 0; ; i++) {
            try {
                await link.endMediaStream(e.streamId, { requestId: e.requestId });
                log({ ...mediaEv(e), result: 'ended', cause });
                return;
            } catch (err) {
                log({ ...mediaEv(e), result: 'failed', cause: 'delete_' + linkCode(err), attempt: i + 1 });
                if (i + 1 >= tries) return;
                await new Promise((r) => { const t = setTimeout(r, deleteRetryMs * 2 ** i); if (t.unref) t.unref(); });
            }
        }
    }
    function startLease(e) {
        clearLease(e);
        e.timer = setIntervalFn(() => { refresh(e); }, leaseMs);
        if (e.timer && typeof e.timer.unref === 'function') e.timer.unref();
    }
    async function refresh(e) {
        if (e.ended) return;
        if (!e.ws) {
            // a held session (7.8): link's lease ends it 60 s after the last keep; so does this entry
            // (within one lease tick of that moment, no call to link)
            const expired = e.heldUntil ? now() >= e.heldUntil : !recentDirect(e);
            if (e.held && expired) { log({ ...mediaEv(e), result: 'ended', cause: 'held_expired' }); release(e); }
            return;
        }
        let alive;
        try { alive = await link.refreshMediaLease(e.streamId, { requestId: e.requestId }); }
        catch (err) { log({ ...mediaEv(e), result: 'failed', cause: 'lease_refresh' }); return; }   // two may be lost (7.7)
        if (!alive) { log({ ...mediaEv(e), result: 'ended', cause: 'lease' }); closeViewer(e, 1000, 'home:ended'); release(e); }
    }

    // link's word for the stream: 'held' or 'live'; null when it is gone or cannot be asked (then it ends)
    async function linkState(e) {
        try { return await link.mediaStreamState(e.streamId, { requestId: e.requestId }); }
        catch (err) { log({ ...mediaEv(e), result: 'failed', cause: 'link_state' }); return null; }
    }
    // The viewer's socket closed. On the direct path the session is held at link; otherwise it ends.
    function viewerGone(e) {
        if (e.ended) return;
        e.ws = null;
        if (recentDirect(e)) {
            // held: the lease timer goes on, and refresh() ends the entry when no keep comes for 60 s
            e.held = true;
            const t = e.tcp;
            e.tcp = null;
            if (t) t.destroy();
            log({ ...mediaEv(e), result: 'held', cause: 'direct' });
            return;
        }
        clearLease(e);
        endAtLink(e, 'left');
    }
    // The pass-through closed without our doing: link ended the stream (7.6, lease, removal) or the
    // device did. Before the line went out, the computer is unavailable (4807).
    async function linkGone(e, sent) {
        if (e.ended) return;
        e.tcp = null;
        if (!sent) {
            closeViewer(e, HOME_CLOSE.unavailable, 'home:unavailable');
            release(e);
            deleteAtLink(e, 'no_pass_through');
            return;
        }
        if (recentDirect(e)) {        // link keeps the session while its last report was direct
            e.held = true;
            clearLease(e);
            closeViewer(e, 1000, 'home:ended');
            return;
        }
        // The device's path went silent: link holds the session (it does not end it). The viewer is told to
        // reconnect (4812) and joins the same session with its token; the entry keeps it for MEDIA_HOLD_MS.
        if (await linkState(e) === 'held') {
            e.held = true;
            e.heldUntil = now() + MEDIA_HOLD_MS;
            closeViewer(e, MEDIA_RECONNECT_CLOSE, 'home:reconnecting');
            log({ ...mediaEv(e), result: 'held', cause: 'path_silent' });
            return;
        }
        closeViewer(e, 1000, 'home:ended');
        release(e);
        deleteAtLink(e, 'ended');
    }

    // Backpressure, device to viewer: the pass-through is not read while the viewer's socket is full.
    function pauseUntilDrained(sock, e) {
        sock.pause();
        const timer = setInterval(() => {
            if (e.tcp !== sock || sock.destroyed) { clearInterval(timer); return; }
            if (!e.ws) return;   // the viewer is gone: the session ends or is held (its socket is closed then)
            if (e.ws.bufferedAmount <= MEDIA_BUFFER_LOW) { clearInterval(timer); sock.resume(); }
        }, MEDIA_DRAIN_POLL_MS);
        if (timer.unref) timer.unref();
    }
    // Backpressure, viewer to device: the viewer's socket is not read while the device does not take
    // the bytes (the pass-through's write buffer is over its high-water mark).
    function pauseViewerUntilDrained(ws, sock) {
        try { ws.pause(); } catch (err) { return; /* not open */ }
        sock.once('drain', () => { try { ws.resume(); } catch (err) { /* gone */ } });
    }

    // The viewer's socket is attached to the stream: the pass-through is dialled and the bytes flow
    function attach(e, ws) {
        e.ws = ws;
        e.held = false;
        startLease(e);
        ws.on('error', () => {});
        ws.on('close', () => { if (e.ws === ws) viewerGone(e); });
        const sock = connect({ host: pass.host, port: pass.port });
        e.tcp = sock;
        const toViewer = clipboardGate(e.mayUseData);
        const input = e.mayInput ? inputGate(e.mayInput) : null;
        const toDevice = clipboardGate(e.mayUseData, input ? input.passes : undefined);
        e.liftInput = input ? () => { const b = input.up(); if (b && ready && e.tcp === sock) sock.write(b); } : null;
        // not screen/1 on the relay: the stream ends (the viewer's and the device's codecs would refuse it too)
        const broken = () => {
            log({ ...mediaEv(e), result: 'failed', cause: 'framing' });
            closeViewer(e, HOME_CLOSE.unavailable, 'home:unavailable');
            endAtLink(e, 'framing');
        };
        let ready = false;
        const dial = setTimeout(() => {
            if (!ready && e.tcp === sock) {
                log({ ...mediaEv(e), result: 'failed', cause: 'pass_timeout' });
                // linkGone drops e.tcp before release(), which would then not close this socket
                sock.destroy();
                linkGone(e, false);
            }
        }, dialMs);
        sock.setNoDelay(true);
        sock.once('connect', () => {
            clearTimeout(dial);
            // the session ended while the pass-through was dialled: nothing is written on it, and it
            // closes now (no line went out, so link ends the stream as `left`, not `swept`)
            if (e.ended || e.tcp !== sock) { sock.destroy(); return; }
            ready = true;
            sock.write(mediaLine(token, e.ticket));
            delete e.ticket;
            for (const b of e.pending) sock.write(b);
            e.pending = [];
        });
        sock.on('data', (raw) => {
            if (!e.ws || e.tcp !== sock) return;
            let d;
            try { d = toViewer(raw); } catch (err) { broken(); return; }
            if (!d) return;
            try { e.ws.send(d, { binary: true }); } catch (err) { return; /* gone */ }
            if (e.ws.bufferedAmount > MEDIA_BUFFER_MAX) pauseUntilDrained(sock, e);
        });
        sock.on('error', () => {});
        sock.on('close', () => { clearTimeout(dial); if (e.tcp === sock) linkGone(e, ready); });
        ws.on('message', (data) => {
            if (e.ended) return;
            let b;
            try { b = toDevice(Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'latin1')); } catch (err) { broken(); return; }
            if (!b) return;
            if (ready && e.tcp === sock) {
                if (!sock.write(b)) pauseViewerUntilDrained(ws, sock);
                return;
            }
            if (e.pending.length < MEDIA_PENDING_MAX) { e.pending.push(b); return; }
            log({ ...mediaEv(e), result: 'failed', cause: 'pending_full' });
            closeViewer(e, HOME_CLOSE.unavailable, 'home:unavailable');
            endAtLink(e, 'overflow');
        });
    }

    // The upgrade of /media, for a room the caller has already authorised (server.js). Refusals
    // are answered as the desktop's: the socket is upgraded and closed with the word (4801-4807).
    // mayUseData: whether this person may use the desktop's clipboard now (asked for each clipboard
    // message; no answer given means no clipboard).
    // mayInput: whether this person's mouse and keys pass now, asked for each one (null: always, the owner).
    // inControl: whether control is theirs, only asked (mayInput may take a free computer's control).
    // pid: their tab on presence.
    // owner: the room's owner (a link room with the fan-out off, finding 1): takes the computer back from another
    // person's attached stream (4808 to that viewer; its stream ends at link). via: the share the person came through
    // (null: the owner, by the computer itself). allowed(): the person's access asked again once link answered (a
    // revoke may have come meanwhile).
    async function upgrade({ req, socket, head, room, deviceId, userId, guest = false, owner = false, via = null, workspaceId = null, mayUseData = () => false, mayInput = null, inControl = mayInput, pid = null, allowed = () => true }) {
        const asked = new URL(req.url, 'http://x').searchParams.get('udesk_request');
        const requestId = BROWSER_REQUEST_RE.test(asked || '') ? asked : newRequestId();
        const base = { event: 'home.media', workspace: workspaceId, desktop: room.key, device: deviceId || null, user: userId, request_id: requestId };
        const refuse = (word, result, cause) => {
            log({ ...base, result, word, cause });
            if (gone(socket)) return undefined;
            try { wss.handleUpgrade(req, socket, head, (ws) => ws.close(HOME_CLOSE[word], 'home:' + word)); } catch (e) { socket.destroy(); }
            return undefined;
        };
        if (!link || !token || !pass || !deviceId) return refuse('unavailable', 'failed', 'link_off');
        // Removed while the upgrade was made: never a stream
        if (room.dropped) return refuse('revoked', 'refused', 'removed');
        if (guest) return refuse('unavailable', 'refused', 'guest');
        const held = sessions.get(room.key);
        // The same person on a second device takes over (4808, below); another person is busy
        if (held && held.ws && held.userId !== userId && !owner) return refuse('busy', 'refused', 'attached');
        // A tab that retries after its network dropped (udesk_retry=1) must not take the computer back from the tab
        // or device the same person opened since (attached, or on the direct path with no relay; 4808 there): it
        // gets 4808 itself, and the person decides (Take it back).
        const q = new URL(req.url, 'http://x').searchParams;
        const tab = q.get('udesk_tab') || null;
        if (held && held.userId === userId && q.get('udesk_retry') === '1' && held.tab && held.tab !== tab) return refuse('replaced', 'refused', 'retry_after_takeover');
        if (!rate.take(userId)) return refuse('busy', 'refused', 'user_limit');
        // One opening per computer at a time (7.4): a second upgrade while the first is still opening
        // would see no attached session and open a second stream.
        if (opening.has(room.key)) return refuse('busy', 'refused', 'opening');
        const pending = { userId, via, cancelled: null };
        opening.set(room.key, pending);
        try {
            return await (async () => {
                // decided before the viewer is closed: closing clears held.ws, and a takeover must never pass as a resume
                const wasAttached = !!(held && held.ws);
                if (wasAttached) closeViewer(held, HOME_CLOSE.replaced, 'home:replaced');
                // A held entry (its device's path went silent, or the viewer went direct) is detached only once
                // the new stream is open: a refused open (the device is not back yet) keeps it, so the viewer's
                // next try with its token still finds the same session (SCREEN-PROTOCOL 5, 7.8).
                let resumed = null;
                if (held) {
                    // A viewer that falls back from the direct path asks for its own session again
                    // (udesk_resume=1, SCREEN-PROTOCOL 7.8): the held stream is not ended first, because its
                    // `end` would end the session on the device before the viewer joins it. Its lease ends it.
                    const resume = new URL(req.url, 'http://x').searchParams.get('udesk_resume') === '1';
                    if (resume && held.userId === userId && !wasAttached) resumed = held;
                    else await endAtLink(held, 'replaced');
                }

                let s;
                try { s = await link.openMediaStream(deviceId, { requestId }); } catch (err) {
                    const w = wordOf(err);
                    return refuse(w.word, w.result, w.cause);
                }
                const e = {
                    roomKey: room.key, workspaceId, deviceId, userId, via, tab, requestId, streamId: s.stream_id, ticket: s.ticket,
                    ws: null, tcp: null, pending: [], lastDirect: 0, timer: null, ended: false, held: false, mayUseData, mayInput, inControl, pid,
                };
                // removed, or the person lost it (kicked, revoked), while link answered: the stream
                // never reaches them; its DELETE goes on in the background (the slot is free at once)
                const lost = room.dropped ? 'removed' : (pending.cancelled || (!allowed() ? 'access_lost' : null));
                if (lost) {
                    deleteAtLink(e, lost, DELETE_TRIES);
                    return refuse('revoked', 'refused', lost);
                }
                if (gone(socket)) { await deleteAtLink(e, 'browser_gone'); return undefined; }
                sessions.set(room.key, e);
                if (resumed) detach(resumed); // the new stream is open: the held entry is over
                log({ ...mediaEv(e), result: 'ok' });
                try {
                    wss.handleUpgrade(req, socket, head, (ws) => attach(e, ws));
                } catch (err) {
                    release(e);
                    socket.destroy();
                    log({ ...mediaEv(e), result: 'failed', cause: 'upgrade_error' });
                    await deleteAtLink(e, 'upgrade_error');
                }
                return undefined;
            })();
        } finally {
            opening.delete(room.key);
        }
    }

    // The viewer's own call (HTTPS, keepHandler): refreshes the lease of its session. 'ok', or
    // 'not_found' (no such session for this person; link no longer knows it). Throws when link
    // cannot be reached: the viewer tries again, the session is not dropped.
    async function keep({ roomKey, userId, direct }) {
        const e = sessions.get(roomKey);
        if (!e || e.ended || e.userId !== userId) return 'not_found';
        e.lastDirect = direct ? now() : 0;
        const alive = await link.refreshMediaLease(e.streamId, { requestId: e.requestId });
        if (!alive) { closeViewer(e, 1000, 'home:ended'); release(e); return 'not_found'; }
        return 'ok';
    }

    // The computer was removed (or its owner lost it): the viewer gets revoked (4805), link is asked
    // to end the stream. -> whether a session was open.
    // close: the viewer's word (default: 4805 revoked, as a removed computer; a room closed for another reason
    // passes its own, as the fan-out does)
    async function endRoom(roomKey, close = { code: HOME_CLOSE.revoked, reason: 'home:revoked' }) {
        const e = sessions.get(roomKey);
        if (!e) return false;
        closeViewer(e, close.code, close.reason);
        endAtLink(e, 'removed', DELETE_TRIES);      // the DELETE and its retries go on in the background
        return true;
    }

    // A person may no longer open the room (the loan ended, the share closed, the role changed): the viewer is closed
    // (4805) and the stream ends at link. mayStay(entry) -> whether the entry's person may still hold it. -> ended?
    async function recheckRoom(roomKey, mayStay) {
        const e = sessions.get(roomKey);
        if (!e || e.ended || mayStay(e)) return false;
        closeViewer(e, HOME_CLOSE.revoked, 'home:revoked');
        endAtLink(e, 'access', DELETE_TRIES);
        return true;
    }

    // One person lost the computer (kicked, loan revoked or run out, share closed, control taken
    // away): their own session ends, held or attached. The viewer gets revoked (4805) and link is
    // asked to end the stream: the page's word alone would not do, a changed page can ignore it.
    // Anyone else's session stays. -> whether a session of theirs was open.
    // An open of theirs still waiting for link is marked: it is refused once link answers.
    // It does not wait on link: the DELETE and its retries go on in the background.
    // via: only what came through this share (a share's revoke); undefined: all of theirs (a kick).
    async function endUser(roomKey, userId, reason, via = undefined) {
        const ours = (x) => x.userId === userId && (via === undefined || x.via === via);
        const p = opening.get(roomKey);
        const marked = !!(p && ours(p) && !p.cancelled);
        if (marked) p.cancelled = reason;
        const e = sessions.get(roomKey);
        if (!e || e.ended || !ours(e)) return marked;
        log({ ...mediaEv(e), result: 'revoked', cause: reason });
        closeViewer(e, HOME_CLOSE.revoked, 'home:revoked');
        endAtLink(e, reason, DELETE_TRIES);
        return true;
    }

    // Control moved on: what this session's person holds down goes up, unless control is theirs. Called
    // while control moves (share.js 'editor'): it never throws into that.
    function controlMoved(roomKey) {
        const e = sessions.get(roomKey);
        if (!e || e.ended || !e.liftInput) return;
        try { if (!e.inControl()) e.liftInput(); } catch (err) { log({ ...mediaEv(e), result: 'failed', cause: 'lift_input' }); }
    }

    return { upgrade, keep, endRoom, recheckRoom, endUser, controlMoved, rate, sessions };
}

// The keep route (POST /api/home/media/keep, mounted by server.js behind the page's sign-in):
// { desktop, direct } from the viewer. The person must be allowed into the computer now (the same
// rule as the page), and must hold the session. 204 ok; 404 not_found; 503 link unreachable.
function keepHandler({ opener, accessFor }) {
    const router = express.Router();
    router.post('/keep', (req, res, next) => (req.is('application/json') ? next() : res.status(415).json({ success: false, error: 'send JSON' })),
        express.json({ limit: '1kb' }), async (req, res) => {
            const b = req.body || {};
            const desktop = typeof b.desktop === 'string' && ROOM_KEY_RE.test(b.desktop) ? b.desktop : null;
            if (!desktop || typeof b.direct !== 'boolean') return res.status(400).json({ success: false, error: 'bad request' });
            const { room, level } = accessFor(req.user, null, desktop);
            if (!room || !room.home || level < Level.VIEW) return res.status(404).json({ success: false, error: 'no such computer' });
            let r;
            try { r = await opener.keep({ roomKey: room.key, userId: req.user.id, direct: b.direct }); } catch (e) {
                return res.status(503).json({ success: false, error: 'link_unavailable' });
            }
            if (r === 'ok') return res.status(204).end();
            return res.status(404).json({ success: false, error: 'not_found' });
        });
    return router;
}

// What a computer can do, as link says (7.1), cached: 30 s for an answer, 5 s for a failure (so a
// link that is down does not hold up every page load, and a computer's change shows in 30 s).
// -> async (deviceId) => [caps]. No link: nothing.
function createCaps({ link, ttlMs = 30 * 1000, failMs = 5 * 1000, now = Date.now }) {
    const cache = new Map();
    return async (deviceId) => {
        if (!link || !deviceId) return [];
        const t = now();
        const c = cache.get(deviceId);
        if (c && c.until > t) return c.caps;
        try {
            const caps = await link.deviceCaps(deviceId, { requestId: newRequestId() });
            cache.set(deviceId, { caps, until: t + ttlMs });
            return caps;
        } catch (e) {
            cache.set(deviceId, { caps: [], until: t + failMs });
            return [];
        }
    };
}

// The Android sign-in page (/w/connect/android, docs/home/A1-android.md 2): opened by the app
// with its request, it adds the phone without a tap. Another site can open the same address for a
// signed-in person, so only an opening the browser vouches for skips the tap: Sec-Fetch-Site
// "none" (an app or the address bar) or "same-origin" (back from sign-in). Anything else, a
// browser that does not say included, goes to ?tap=1, the page with its one button (the fragment
// with the request survives the redirect).
function connectAndroidOpen(req, res, next) {
    const site = req.headers['sec-fetch-site'];
    if (site === 'none' || site === 'same-origin' || req.query.tap === '1') return next();
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(req.query)) if (typeof v === 'string') q.set(k, v);
    q.set('tap', '1');
    res.set({ 'Cache-Control': 'no-store', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': "frame-ancestors 'none'" });
    return res.redirect(303, '/w/connect/android?' + q);
}

// Whether the panel's router (react-router 7, basename /w: dashboard/src/main.tsx) opens this raw
// address path as the Android page (second Codex review of 1.81): its own rules, in its order.
// The basename is taken off the raw path (case aside), then each segment is decoded (an encoded
// slash stays one); the route "connect/android" then matches without case, with any number of
// trailing slashes. A path that cannot be decoded is matched as it is, as the router does.
function isConnectAndroidPath(raw) {
    const p = String(raw || '');
    if (!p.toLowerCase().startsWith('/w')) return false;
    const next = p.charAt(2);
    if (next && next !== '/') return false;
    const rest = p.slice(2) || '/';
    let decoded;
    try { decoded = rest.split('/').map((v) => decodeURIComponent(v).replace(/\//g, '%2F')).join('/'); }
    catch (e) { decoded = rest; }
    return /^\/connect\/android\/*$/i.test(decoded);
}

// Signed out on that page (production 1.81.0-rc4): sign-in (USSO, a script page) goes back to
// the address it was given and drops the fragment, so the panel came back without the app's
// request and the phone asked for the second approval. So before sign-in this small page keeps
// the request in this tab (sessionStorage: never in an address, a referrer or a log) and then
// goes to sign-in; the panel page takes it once (dashboard/src/pages/connect-android.tsx).
// "direct": opened as the app opens it (no ?tap=1, connectAndroidOpen above), so that page may
// skip its tap although sign-in brings it back from another site. A refused session goes on to
// requireSignedIn, whose page says why.
// The sign-in tags this gateway gave (second Codex review of 1.81): a kept request makes a code
// only with its tag, once, within 10 minutes. In memory, as the app's requests are.
// Third review: a tag is bound, each once, to the app's request (the page before sign-in tells
// it, connectAndroidBind) and to the account and workspace that came back from that sign-in (its
// first signed-in visit, connectAndroidSignIn). The code is made only for that account, so a
// switch in another tab while the page waits for the tap makes none for the new one.
const ROUND_RE = /^[A-Za-z0-9_-]{22}$/;
const ROUND_LIFE_MS = 10 * 60 * 1000;
const signInRounds = new Map();   // tag -> { at: when it was given, request, who }
const signInWho = (id, ws) => `${id}\n${ws}`;
const freshRound = (round, at) => {
    const r = typeof round === 'string' ? signInRounds.get(round) : undefined;
    return r && at - r.at >= 0 && at - r.at <= ROUND_LIFE_MS ? r : null;
};
function rememberRound(round, at = Date.now()) {
    if (signInRounds.size > 10000) for (const [k, r] of signInRounds) if (at - r.at > ROUND_LIFE_MS) signInRounds.delete(k);
    if (signInRounds.size > 10000) return false;
    signInRounds.set(round, { at, request: null, who: null });
    return true;
}
function bindRoundRequest(round, request, at = Date.now()) {
    const r = freshRound(round, at);
    if (!r || !(typeof request === 'string' && APP_REQUEST_RE.test(request)) || (r.request !== null && r.request !== request)) return false;
    r.request = request;
    return true;
}
function bindRoundSession(round, who, at = Date.now()) {
    const r = freshRound(round, at);
    if (!r || r.request === null || (r.who !== null && r.who !== who)) return false;
    r.who = who;
    return true;
}
// -> 'ok' | 'other_account' | 'used' (unknown, old, another request, never back from sign-in)
function takeRound(round, request, who, at = Date.now()) {
    const r = freshRound(round, at);
    signInRounds.delete(round);
    if (!r || r.request !== request || r.who === null) return 'used';
    return r.who === who ? 'ok' : 'other_account';
}
// A tag taken for a code that was not made goes back as it was (fourth Codex review of 1.81),
// with the app's request: its time, request and account stay
function giveRoundBack(round, entry) {
    if (entry) signInRounds.set(round, entry);
}
const APP_REQUEST_KEY = 'abrdesk.app-request';
// POST /w/connect/android/round { round, request }: the page before sign-in binds its tag to the
// app's request (no session: the person is not signed in yet). 204, or 404 for a tag it cannot bind.
function connectAndroidBind(req, res) {
    const { round, request } = req.body || {};
    res.set('Cache-Control', 'no-store');
    return bindRoundRequest(round, request) ? res.status(204).end() : res.status(404).json({ success: false, error: 'request_expired' });
}
function connectAndroidSignIn(loginUrl, workspaceOf = (req) => req.user.workspaceId) {
    return (req, res, next) => {
        // back from sign-in: the tag is bound to the account that came back (once; see above)
        if (req.user && typeof req.query.round === 'string') bindRoundSession(req.query.round, signInWho(req.user.id, workspaceOf(req)));
        if (req.user || req.authRejected) return next();
        const js = (v) => JSON.stringify(v).replace(/</g, '\\u003c');
        // Bound to this round trip (Codex review of 1.81): a new tag, kept with the request and in
        // the address sign-in comes back to; the panel takes the request only with that tag, so
        // another sign-in later in this tab does not
        const round = crypto.randomBytes(16).toString('base64url');
        rememberRound(round);
        const q = new URLSearchParams();
        for (const [k, v] of Object.entries(req.query || {})) if (typeof v === 'string' && k !== 'round') q.set(k, v);
        q.set('round', round);
        const back = { headers: req.headers, originalUrl: '/w/connect/android?' + q };
        res.status(200).set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': "frame-ancestors 'none'" }).type('html')
            .send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>abrdesk</title></head><body><p>Signing in…</p><script>`
                + `var m = /^#request=([A-Za-z0-9_-]{43})$/.exec(location.hash);`
                // the request is kept only once the gateway has bound the tag to it; otherwise
                // sign-in goes on as before (the person approves in the panel)
                + `var go = function () { location.replace(${js(loginUrl(back))}); };`
                + `if (!m) go(); else fetch('/w/connect/android/round', { method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ round: ${js(round)}, request: m[1] }) })`
                + `.then(function (r) { if (r.ok) try { sessionStorage.setItem(${js(APP_REQUEST_KEY)}, JSON.stringify({ request: m[1], direct: ${req.query.tap === '1' ? 'false' : 'true'}, at: Date.now(), round: ${js(round)} })); } catch (e) {} }, function () {}).then(go);`
                + `</script></body></html>`);
    };
}

module.exports = {
    deviceUnlink, connectAndroidOpen, connectAndroidSignIn, connectAndroidBind, isConnectAndroidPath, rememberRound, bindRoundRequest, bindRoundSession, signInWho, APP_REQUEST_KEY,
    homeConfig, assertNotHome, revokeHome, retryRevocations, overdueRevocations, sweepMembership, ussoMembership, ussoMemberRoles, BRAKE, createHomeApi, fingerprintOf, maskAccount, localAccount, textForComputer, liveStatus, systemOf, nameFromHost,
    branchFor, passThroughLine, HOME_CLOSE, UserRate, createHomeOpener, installHomeLine, homeSettings, wordOf, BROWSER_REQUEST_RE,
    createMediaOpener, keepHandler, createCaps, mediaLine, errorCode, linkCode,
};
