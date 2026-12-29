// VS Code of a computer at a web address of its own (security audit 2026-12-27, G1). What code-server
// answers is written by the computer, which its owner, whoever controls it and any program on it can
// change. Served on the panel's address (/d/{id}/code, as before), its scripts acted there with the
// visitor's sign-in: every computer, the wallet, the members. Here each computer has another origin:
//   https://<...>code-<24 hex of the computer's id><...>   (template with {id})
// By default under the boxes' address (BOX_URL_TEMPLATE, already routed to this gateway):
// https://box-code-<hex>.abrdesk.com. CODE_URL_TEMPLATE sets another. Without either VS Code is off.
//
// The way in: /d/{id}/code on the panel checks the visitor (server.js codeComputer) and sends them to
// /.abrdesk/open here with a ticket: one use, 60 s. It becomes this address's own cookie (__Host-,
// HttpOnly), good for this computer only and for 12 hours at most; whether the person may still open
// the computer is asked again on every request. No cookie or sign-in of the visitor goes to the
// computer (agent.js codeRequest), and the panel's sign-in counts for nothing here.
const crypto = require('crypto');
const http = require('http');

const COOKIE = '__Host-abrdesk-code';
const OPEN_PATH = '/.abrdesk/open';
const TICKET_MS = 60 * 1000;
const SESSION_MS = 12 * 60 * 60 * 1000;
const HOP = new Set(['connection', 'keep-alive', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade']);
const TEMPLATE_RE = /^https:\/\/((?:[a-z0-9-]*\{id\}[a-z0-9-]*)(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+(?::\d{1,5})?)$/;

const hashOf = (id) => crypto.createHash('sha256').update('vscode:' + id).digest('hex').slice(0, 24);
const tokenHash = (t) => crypto.createHash('sha256').update(String(t)).digest('hex');
const hostOf = (h) => String(h || '').trim().toLowerCase().replace(/:443$/, '');

// CODE_URL_TEMPLATE, else a place under the boxes' address, else null. Throws on a wrong setting.
function codeUrlTemplate({ codeTemplate = '', boxTemplate = null } = {}) {
    const own = String(codeTemplate || '').trim();
    if (own) {
        if (!TEMPLATE_RE.test(own)) throw new Error('CODE_URL_TEMPLATE must look like https://code-{id}.example.com');
        return own;
    }
    return boxTemplate ? boxTemplate.replace('{name}', 'code-{id}') : null;
}

function cookieOf(header) {
    for (const part of String(header || '').split(';')) {
        const i = part.indexOf('=');
        if (i > 0 && part.slice(0, i).trim() === COOKIE) return part.slice(i + 1).trim();
    }
    return null;
}

// The computer's answer: the hop's own words dropped, and no cookie for the parent domain
function answerHeaders(headers) {
    const out = {};
    for (const [k, v] of Object.entries(headers)) {
        if (v === undefined || HOP.has(k)) continue;
        if (k !== 'set-cookie') { out[k] = v; continue; }
        const kept = [].concat(v).filter((l) => !/;\s*domain\s*(=|;|$)/i.test(l) && !l.trim().startsWith(COOKIE));
        if (kept.length) out[k] = kept;
    }
    return out;
}

// files: AgentFiles; computerFor(user, id): the record when this person may open its VS Code now,
// else null; refresh(user): the person as they are now (web/membership.js)
function createCodeEdge({ template, store, files, computerFor, refresh = async () => {}, appUrl = null, now = Date.now }) {
    const [before, after] = template.replace('https://', '').split('{id}');
    const hostFor = (id) => before + hashOf(id) + after;
    const isHost = (h) => { const v = hostOf(h); return v.startsWith(before) && v.endsWith(after) && /^[0-9a-f]{24}$/.test(v.slice(before.length, v.length - after.length)); };

    const open_ = new Map();     // user id -> what they have open here: answers being sent, WebSockets (both ends)
    function track(userId, end) {
        if (!open_.has(userId)) open_.set(userId, new Set());
        const mine = open_.get(userId);
        mine.add(end);
        end.once('close', () => { mine.delete(end); if (!mine.size && open_.get(userId) === mine) open_.delete(userId); });
    }
    // The person signed out, or their access ended: their sessions here, and what is open now
    function end(userId) {
        store.endCodeSessions(userId);
        for (const s of [...(open_.get(userId) || [])]) s.destroy();
    }

    // -> the address that opens the computer for this person, once
    function openUrl(user, d, to) {
        const ticket = crypto.randomBytes(32).toString('base64url');
        const { id, workspaceId = null, roles = [], visitingAdmin = false } = user;
        store.addCodeSession({ hash: tokenHash(ticket), userId: id, desktopId: d.id, user: { id, workspaceId, roles, visitingAdmin }, ticket: true, expiresAt: now() + TICKET_MS }, now());
        return `https://${hostFor(d.id)}${OPEN_PATH}?${new URLSearchParams({ ticket, to })}`;
    }

    // -> { user, d } when the cookie is good for the computer of this address and still opens it
    async function visitor(req) {
        const token = cookieOf(req.headers.cookie);
        const s = token ? store.codeSession(tokenHash(token), now()) : null;
        if (!s || s.ticket || hostFor(s.desktop_id) !== hostOf(req.headers.host)) return null;
        await refresh(s.user);
        const d = computerFor(s.user, s.desktop_id);
        return d ? { user: s.user, d } : null;
    }

    const say = (res, status, text, headers = {}) => {
        res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer', ...headers });
        res.end(text + '\n');
    };
    const AGAIN = 'Open VS Code from the computer\'s page in the panel' + (appUrl ? ': ' + appUrl : '');

    function open(req, res, url) {
        const ticket = url.searchParams.get('ticket') || '';
        const s = store.takeCodeTicket(tokenHash(ticket), now());
        if (!s || hostFor(s.desktop_id) !== hostOf(req.headers.host)) return say(res, 403, 'This link was used or is too old. ' + AGAIN);
        const token = crypto.randomBytes(32).toString('base64url');
        store.addCodeSession({ hash: tokenHash(token), userId: s.user.id, desktopId: s.desktop_id, user: s.user, ticket: false, expiresAt: now() + SESSION_MS }, now());
        const to = url.searchParams.get('to') || '/';
        return say(res, 303, 'VS Code', {
            'set-cookie': `${COOKIE}=${token}; Path=/; Max-Age=${SESSION_MS / 1000}; HttpOnly; Secure; SameSite=Lax`,
            location: /^\/(?![/\\])[\x21-\x7e]*$/.test(to) ? to : '/',
        });
    }

    async function serve(req, res) {
        const url = new URL(req.url, 'http://x');
        if (url.pathname === OPEN_PATH) return req.method === 'GET' ? open(req, res, url) : say(res, 405, 'GET only');
        // Another address of the same site (a box page) gets the visitor's cookie sent along too: it
        // may link here, nothing else
        const site = req.headers['sec-fetch-site'], own = 'https://' + hostOf(req.headers.host);
        if ((site === 'same-site' && req.headers['sec-fetch-mode'] !== 'navigate')
            || (req.method !== 'GET' && req.method !== 'HEAD' && req.headers.origin !== undefined && req.headers.origin !== own)) return say(res, 403, 'Not from another page');
        const v = await visitor(req);
        if (!v) return say(res, 401, 'You are not signed in to this computer\'s VS Code, or may no longer open it. ' + AGAIN);
        track(v.user.id, res);
        const upstream = http.request({ ...files.codeRequest(v.d, req.url, req.headers), method: req.method }, (r) => {
            res.writeHead(r.statusCode, { ...answerHeaders(r.headers), 'x-content-type-options': 'nosniff', 'x-frame-options': 'SAMEORIGIN' });
            r.pipe(res);
        });
        upstream.on('error', (e) => {
            console.warn('vscode proxy:', e.message);
            if (!res.headersSent) say(res, 502, 'VS Code is not reachable'); else res.destroy();
        });
        res.on('close', () => { if (!res.writableFinished) upstream.destroy(); });
        req.pipe(upstream);
    }

    // -> true when the request was for a computer's VS Code address
    function handle(req, res) {
        if (!isHost(req.headers.host)) return false;
        res.removeHeader('X-Powered-By');
        serve(req, res).catch((e) => { console.error('vscode address:', e.message); if (!res.headersSent) say(res, 500, 'Something went wrong'); else res.destroy(); });
        return true;
    }

    function upgrade(req, socket, head) {
        if (!isHost(req.headers.host)) return false;
        const refuse = (status, word) => socket.end(`HTTP/1.1 ${status} ${word}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n`);
        socket.on('error', () => {});
        if (req.headers.origin !== 'https://' + hostOf(req.headers.host)) { refuse(403, 'Forbidden'); return true; }
        visitor(req).then((v) => {
            if (!v) return refuse(401, 'Unauthorized');
            const upstream = files.codeUpgrade(v.d, req.url, req, socket, head);
            for (const end of [socket, upstream]) track(v.user.id, end);
        }).catch((e) => { console.error('vscode address:', e.message); socket.destroy(); });
        return true;
    }

    return { http: handle, upgrade, openUrl, end, hostFor, isHost };
}

module.exports = { createCodeEdge, codeUrlTemplate, hashOf, COOKIE };
