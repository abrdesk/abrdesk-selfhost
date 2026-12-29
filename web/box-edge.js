// The edge of the AI coding boxes (docs/PLAN-ai-box.md A3). A box's web address,
// https://box-<name>.<domain> (BOX_URL_TEMPLATE), reaches its T3 Code (port 3773) this way:
//   Cloudflare -> Traefik (router "box", docker-compose.yml) -> this gateway -> the relay on
//   <the host>:4824 (BOX_PROXY_URL) -> box-proxy in udesk-system -> the box's Service :3773
// (deploy/k3s/system.yaml). The gateway is the one place that knows which name is which box
// and whether it is on, so the route is here; box-proxy only maps /<namespace>/<name>/... to
// that Service, and the workspace's network policy lets only box-proxy reach port 3773.
//
// The boxes share abrdesk.com with the panel for now (owner, 2026-11-15; a domain of their
// own comes after the first user). USSO keeps the sign-in cookies on .abrdesk.com (web/auth.js
// SIGN_IN_COOKIES), so a visitor's browser sends them to every box address, and a box runs code
// its customer controls. So, for a box address:
//   - no request ever reaches the panel, its API or its static files: this runs before all of
//     them, and every host that starts with "box-" ends here (ours or not);
//   - the box gets only T3 Code's own session: its cookie (t3_session_<12 hex>, and the older
//     t3_session) and its own access token (Authorization: Bearer|DPoP <payload>.<signature>).
//     Every other cookie and any other Authorization (a USSO token is a three-part JWT) is
//     dropped. Source: T3 Code apps/server/src/auth/utils.ts resolveSessionCookieName,
//     EnvironmentAuth.ts selectRequestCredential, SessionStore.ts (token = payload.signature);
//     checked on T3 Code 0.1.9 on 2026-11-15: the cookie t3_session_770d5c88cc0b, host-only,
//     and a two-part Bearer token from /oauth/token;
//   - the box may set only that cookie, and only for its own host (no Domain): it cannot set or
//     overwrite a cookie of the panel through the edge. A script on the box page can still set
//     a cookie for .abrdesk.com itself (document.cookie): only a domain of their own ends that.
// A box that is not on gets a clear page (or JSON for the T3 Code app), and nothing reaches it.
const http = require('http');
const net = require('net');
const crypto = require('crypto');
const D = require('./desktops');

const BOX_COOKIE_RE = /^t3_session(?:_[0-9a-f]{12})?$/;
const BOX_AUTH_RE = /^(?:Bearer|DPoP) [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
// Request headers never passed on: abrdesk's credentials (cookie and authorization are
// filtered, then set again below) and the hop's own words
const DROPPED = new Set(['cookie', 'authorization', 'proxy-authorization', 'connection', 'keep-alive', 'proxy-connection', 'te', 'trailer', 'upgrade', 'host', 'forwarded']);
const HOP = new Set(['connection', 'keep-alive', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade']);
const REQUEST_ID_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const MAX_HEAD = 64 * 1024;

const hostOf = (h) => String(h || '').trim().toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '');
const looksLikeBox = (h) => hostOf(h).startsWith(D.BOX_PREFIX);
// Is this Origin header a box's page (any box-* host, ours or not)? A bad or missing one is not.
function originIsBox(origin) {
    if (typeof origin !== 'string' || !origin || origin === 'null') return false;
    try { return looksLikeBox(new URL(origin).hostname); } catch (e) { return false; }
}

// The box name of a host under BOX_URL_TEMPLATE (https://box-{name}.<domain>, or staging's
// https://box-{name}-stg.<domain>), else null. A name never ends in "-stg" (validBoxName), so
// on production box-x-stg.<domain> is no box, and on staging box-x.<domain> is none either.
function boxNameOf(host, template) {
    if (!template) return null;
    const suffix = template.slice('https://box-{name}'.length);
    const h = hostOf(host);
    if (!h.startsWith(D.BOX_PREFIX) || !h.endsWith(suffix)) return null;
    const name = h.slice(D.BOX_PREFIX.length, h.length - suffix.length);
    try { return D.validBoxName(name); } catch (e) { return null; }
}

// The Cookie header the box gets: T3 Code's session only, else null
function keepBoxCookies(header) {
    const kept = String(header || '').split(';').map((s) => s.trim()).filter((p) => {
        const i = p.indexOf('=');
        return i > 0 && BOX_COOKIE_RE.test(p.slice(0, i));
    });
    return kept.length ? kept.join('; ') : null;
}

// The Authorization the box gets: T3 Code's own token only, else null
const keepBoxAuthorization = (v) => (typeof v === 'string' && BOX_AUTH_RE.test(v) ? v : null);

// May the box set this cookie? Its own session, for its own host only (no Domain attribute)
function boxSetCookieKept(line) {
    const parts = String(line || '').split(';').map((s) => s.trim());
    const i = parts[0].indexOf('=');
    if (i <= 0 || !BOX_COOKIE_RE.test(parts[0].slice(0, i))) return false;
    return !parts.slice(1).some((a) => /^domain\s*(=|$)/i.test(a));
}

// The kept session cookie goes only over HTTPS: Secure added when the box did not set it
// (T3 Code 0.1.9 sets none; seen on staging, 2026-11-16). Boxes are reached by https only.
function secureBoxCookie(line) {
    return line.split(';').slice(1).some((a) => /^\s*secure\s*$/i.test(a)) ? line : `${line}; Secure`;
}

// The headers the box gets. host: the box's address; the box checks a browser's Origin with it.
function headersForBox(headers, { host, requestId, upgrade = false }) {
    const out = {};
    for (const [k, v] of Object.entries(headers)) if (!DROPPED.has(k) && v !== undefined) out[k] = v;
    const cookie = keepBoxCookies(headers.cookie);
    const auth = keepBoxAuthorization(headers.authorization);
    if (cookie) out.cookie = cookie;
    if (auth) out.authorization = auth;
    out.host = host;
    out['x-forwarded-host'] = host;
    out['x-forwarded-proto'] = 'https';
    out['x-request-id'] = requestId;
    if (upgrade) { out.connection = 'Upgrade'; out.upgrade = headers.upgrade; }
    return out;
}

// The box's answer headers for the visitor: set-cookie filtered, the hop's own words dropped
function headersFromBox(headers, { keepUpgrade = false } = {}) {
    const out = {};
    for (const [k, v] of Object.entries(headers)) {
        if (v === undefined || (HOP.has(k) && !(keepUpgrade && (k === 'connection' || k === 'upgrade')))) continue;
        if (k === 'set-cookie') {
            const kept = [].concat(v).filter(boxSetCookieKept).map(secureBoxCookie);
            if (kept.length) out[k] = kept;
            continue;
        }
        out[k] = v;
    }
    return out;
}

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
// What a visitor sees when the box cannot answer. No owner, date or amount: anyone may know a
// box's address. English and Persian (the audience; docs/PLAN-ai-box.md 1).
const ANSWERS = {
    no_such_box: [404, 'No box at this address', 'There is no AI coding box at this address. Check the address on your box page in abrdesk.', 'در این نشانی جعبه‌ای نیست. نشانی را در صفحهٔ جعبه در میز ابری ببینید.'],
    box_creating: [503, 'This box is being made', 'It is usually ready in about 2 minutes. Reload this page then.', 'این جعبه در حال ساخت است. معمولاً حدود ۲ دقیقه طول می‌کشد.'],
    owner_left: [403, 'This box is closed', 'Its owner is no longer in the workspace. A workspace admin can see it in the abrdesk panel.', 'این جعبه بسته است، چون صاحب آن دیگر در این فضای کاری نیست. مدیر فضای کاری آن را در پنل میز ابری می‌بیند.'],
    box_off: [503, 'This box is turned off', 'Its owner can turn it on in the abrdesk panel.', 'این جعبه خاموش است. صاحب آن می‌تواند آن را در پنل میز ابری روشن کند.'],
    box_unpaid: [503, 'This box is off: its month is not paid', 'Its owner can top up the wallet in the abrdesk panel, then turn it on.', 'این جعبه خاموش است، چون ماهش پرداخت نشده. صاحب آن می‌تواند در پنل میز ابری کیف پول را شارژ کند و آن را روشن کند.'],
    box_error: [503, 'This box has a problem', 'Its owner can see what happened in the abrdesk panel, or ask support there.', 'این جعبه مشکلی دارد. صاحب آن می‌تواند در پنل میز ابری ببیند یا از پشتیبانی بپرسد.'],
    box_not_answering: [503, 'This box is not answering yet', 'It may be starting. Try again in a minute.', 'این جعبه هنوز پاسخ نمی‌دهد؛ شاید در حال روشن شدن است. یک دقیقهٔ دیگر دوباره امتحان کنید.'],
    box_unreachable: [502, 'The box cannot be reached right now', 'This is on our side. Try again in a minute; if it stays, contact support in the abrdesk panel.', 'این مشکل از سمت ماست. یک دقیقهٔ دیگر دوباره امتحان کنید؛ اگر ماند، به پشتیبانی بگویید.'],
    box_edge_not_set_up: [503, 'Box addresses are not set up yet', 'Try again later.', 'نشانی جعبه‌ها هنوز آماده نیست.'],
};
function answerBody(code, { html, appUrl }) {
    const [status, title, text, fa] = ANSWERS[code];
    if (!html) return { status, type: 'application/json', body: JSON.stringify({ success: false, error: code, message: title + '. ' + text }) };
    const panel = appUrl ? `<p><a href="${esc(appUrl)}">${esc(appUrl)}</a></p>` : '';
    const body = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${esc(title)}</title>`
        + '<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0B0F19;color:#e5e7eb;font:15px/1.7 Vazirmatn,-apple-system,sans-serif}'
        + 'main{max-width:440px;padding:28px;border:1px solid rgba(148,163,184,.16);border-radius:16px}h1{font-size:18px;margin:0 0 8px}a{color:#a5b4fc}[dir=rtl]{margin-top:16px}</style></head>'
        + `<body><main><h1>${esc(title)}</h1><p>${esc(text)}</p><p dir="rtl" lang="fa">${esc(fa)}</p>${panel}</main></body></html>`;
    return { status, type: 'text/html; charset=utf-8', body };
}
const wantsHtml = (req) => /text\/html/.test(String(req.headers.accept || ''));

// Why a box record cannot be reached now, or null when it is on
function offReason(d) {
    if (!d) return 'no_such_box';
    if (d.status === 'running') return null;
    if (d.status === 'creating') return 'box_creating';
    if (d.status === 'error') return 'box_error';
    return d.unpaid_since != null ? 'box_unpaid' : 'box_off';
}

// template: BOX_URL_TEMPLATE (validated, or null: boxes off); proxyUrl: BOX_PROXY_URL;
// findBox(name): the box record or null; kubeNames(d): its namespace and Service name.
// ownerLeft(d): its owner was removed from the workspace: their paired devices hold the box's own session,
// which the gateway cannot end, so the address closes for everyone (review 2026-12-27).
// waitMs: how long a connection to box-proxy may take to open, and an upgrade to be answered
// (box-proxy itself gives up on T3 Code after 5 s, so this is only for box-proxy not answering).
function createBoxEdge({ template, proxyUrl, findBox, kubeNames, ownerLeft = () => false, appUrl = null, metrics = null, log = console.log, connect = net.connect, waitMs = 30000 }) {
    const target = proxyUrl ? new URL(proxyUrl) : null;
    const counter = metrics ? metrics.counter('abrdesk_box_edge_total', 'Requests to box addresses by result (proxied, ws, or why not)', ['result']) : null;
    const count = (result) => { if (counter) counter.inc({ result }); };
    const requestIdOf = (req) => {
        const sent = String(req.headers['x-request-id'] || '');
        return REQUEST_ID_RE.test(sent) ? sent : 'box-' + crypto.randomBytes(8).toString('hex');
    };
    // One line for each request that did not reach a box, and each failure: never a path's
    // query, a cookie, a token or a body
    const note = (result, name, requestId, extra = {}) => {
        count(result);
        log(JSON.stringify({ event: 'box.edge', result, box: name, requestId, ...extra }));
    };

    // -> { name, d, reason } for a box host (reason null: on, go ahead)
    function resolve(req) {
        const name = boxNameOf(req.headers.host, template);
        if (!name) return { name: null, d: null, reason: 'no_such_box' };
        const d = findBox(name);
        const reason = d && ownerLeft(d) ? 'owner_left' : offReason(d);
        if (!reason && !target) return { name, d, reason: 'box_edge_not_set_up' };
        return { name, d, reason };
    }
    // What is open to a box now, by its workspace and owner: it ends when they leave (end)
    const open = new Map();
    function track(d, end) {
        const key = d.workspace_id + ' ' + d.owner_id;
        if (!open.has(key)) open.set(key, new Set());
        const mine = open.get(key);
        mine.add(end);
        end.once('close', () => { mine.delete(end); if (!mine.size && open.get(key) === mine) open.delete(key); });
    }
    const end = (ws, uid) => { for (const s of [...(open.get(ws + ' ' + uid) || [])]) s.destroy(); };
    const boxPath = (d, url) => {
        const n = kubeNames(d);
        return `/${n.ns}/${n.name}${url.startsWith('/') ? url : '/'}`;
    };

    function http_(req, res, next) {
        if (!looksLikeBox(req.headers.host)) return next();
        const requestId = requestIdOf(req);
        res.removeHeader('X-Powered-By');
        res.setHeader('x-request-id', requestId);
        const answer = (code, name, extra = {}) => {
            const a = answerBody(code, { html: wantsHtml(req), appUrl });
            res.writeHead(a.status, { 'content-type': a.type, 'cache-control': 'no-store', 'x-request-id': requestId });
            res.end(a.body);
            // A host that is no box of ours is only counted (anyone can send any Host)
            if (code !== 'no_such_box' || name) note(code, name, requestId, { method: req.method, status: a.status, ...extra });
            else count(code);
        };
        const { name, d, reason } = resolve(req);
        if (reason) { req.resume(); return answer(reason, name); }
        track(d, res);
        const upstream = http.request({
            hostname: target.hostname, port: Number(target.port) || 80, method: req.method,
            path: boxPath(d, req.url), headers: headersForBox(req.headers, { host: hostOf(req.headers.host), requestId }),
        }, (r) => {
            // box-proxy's own word when T3 Code does not answer (its error_page)
            if (r.headers['x-abrdesk-box'] === 'down') { r.resume(); return answer('box_not_answering', name); }
            count('proxied');
            res.writeHead(r.statusCode, { ...headersFromBox(r.headers), 'x-request-id': requestId });
            r.pipe(res);
        });
        upstream.on('error', (e) => {
            if (!res.headersSent) return answer('box_unreachable', name, { error: String(e.code || e.message).slice(0, 80) });
            res.destroy();
        });
        // Only the opening of the connection is timed: an answer may come after a long upload
        upstream.on('socket', (s) => {
            if (!s.connecting) return;
            const t = setTimeout(() => upstream.destroy(Object.assign(new Error('box-proxy did not open'), { code: 'ETIMEDOUT' })), waitMs);
            s.once('connect', () => clearTimeout(t));
            s.once('close', () => clearTimeout(t));
        });
        // The visitor left: stop the box's answer too (a long stream would run on)
        res.on('close', () => { if (!res.writableFinished) upstream.destroy(); });
        req.pipe(upstream);
    }

    // A WebSocket (or any upgrade) to a box address. -> true when it was a box host (handled).
    function upgrade(req, socket, head) {
        if (!looksLikeBox(req.headers.host)) return false;
        const requestId = requestIdOf(req);
        const refuse = (code, name) => {
            const [status, title] = ANSWERS[code];
            if (code !== 'no_such_box' || name) note(code, name, requestId, { ws: true, status }); else count(code);
            socket.end(`HTTP/1.1 ${status} ${title}\r\ncontent-type: text/plain\r\ncache-control: no-store\r\nx-request-id: ${requestId}\r\nconnection: close\r\n\r\n${title}\n`);
        };
        const { name, d, reason } = resolve(req);
        if (reason) { refuse(reason, name); return true; }
        track(d, socket);
        const headers = headersForBox(req.headers, { host: hostOf(req.headers.host), requestId, upgrade: true });
        const upstream = connect(Number(target.port) || 80, target.hostname, () => {
            let raw = `${req.method} ${boxPath(d, req.url)} HTTP/1.1\r\n`;
            for (const [k, v] of Object.entries(headers)) for (const one of [].concat(v)) raw += `${k}: ${one}\r\n`;
            upstream.write(raw + '\r\n');
            if (head && head.length) upstream.write(head);
        });
        // box-proxy must open and answer within waitMs, else the visitor is told and both close
        // answered: the box's head came (or the visitor was told why not); ending: our own answer
        // is on its way to the visitor, so the box's side closing must not cut it short
        let answered = false, ending = false;
        const tell = (code) => { answered = true; ending = true; clearTimeout(wait); upstream.destroy(); refuse(code, name); };
        const wait = setTimeout(() => { if (!answered) tell('box_not_answering'); }, waitMs);
        // The box's answer head is read here and its Set-Cookie lines filtered. Only a 101 makes
        // the connection a tunnel; any other answer is passed with its body, then both close, so
        // nothing more the visitor sends on it reaches the box unfiltered (review, 2026-11-15).
        let buf = Buffer.alloc(0);
        const onData = (chunk) => {
            buf = Buffer.concat([buf, chunk]);
            const end = buf.indexOf('\r\n\r\n');
            if (end < 0) { if (buf.length > MAX_HEAD) { answered = true; clearTimeout(wait); upstream.destroy(); socket.destroy(); } return; }
            if (answered) return;
            answered = true;
            clearTimeout(wait);
            upstream.removeListener('data', onData);
            const lines = buf.subarray(0, end).toString('latin1').split('\r\n');
            const status = lines.shift();
            const code = Number((/^HTTP\/1\.[01] (\d{3}) /.exec(status + ' ') || [])[1]);
            if (code === 502 && lines.some((l) => /^x-abrdesk-box:\s*down$/i.test(l))) return tell('box_not_answering');
            const field = (l) => l.slice(0, Math.max(0, l.indexOf(':'))).trim().toLowerCase();
            const kept = lines
                .filter((l) => (field(l) === 'set-cookie' ? boxSetCookieKept(l.slice(l.indexOf(':') + 1).trim()) : !['keep-alive', 'proxy-connection', 'te', 'trailer'].includes(field(l))))
                .map((l) => (field(l) === 'set-cookie' ? `${l.slice(0, l.indexOf(':'))}: ${secureBoxCookie(l.slice(l.indexOf(':') + 1).trim())}` : l));
            const rest = buf.subarray(end + 4);
            if (code !== 101) {
                count('ws_refused_by_box');
                const len = Number((kept.find((l) => field(l) === 'content-length') || '').split(':')[1]) || 0;
                const chunked = kept.some((l) => field(l) === 'transfer-encoding');
                const own = kept.filter((l) => !['connection', 'content-length', 'transfer-encoding', 'upgrade'].includes(field(l)));
                const bodyLen = chunked ? 0 : Math.min(len, MAX_HEAD);
                let body = rest.subarray(0, bodyLen);
                const finish = () => {
                    if (ending) return;
                    ending = true;
                    upstream.destroy();
                    socket.end([status, ...own, `content-length: ${body.length}`, 'connection: close'].join('\r\n') + '\r\n\r\n' + body.toString('latin1'), 'latin1');
                };
                if (body.length >= bodyLen) return finish();
                // the rest of the body, for a short while at most
                const more = setTimeout(finish, Math.min(waitMs, 2000));
                upstream.on('data', (c) => { body = Buffer.concat([body, c]).subarray(0, bodyLen); if (body.length >= bodyLen) { clearTimeout(more); finish(); } });
                upstream.on('end', () => { clearTimeout(more); finish(); });
                return;
            }
            count('ws');
            socket.write([status, ...kept].join('\r\n') + '\r\n\r\n');
            if (rest.length) socket.write(rest);
            upstream.pipe(socket);
            socket.pipe(upstream);
        };
        upstream.on('data', onData);
        upstream.on('error', (e) => {
            if (!answered && !socket.destroyed) {
                answered = true;
                ending = true;
                clearTimeout(wait);
                note('box_unreachable', name, requestId, { ws: true, error: String(e.code || e.message).slice(0, 80) });
                const [status, title] = ANSWERS.box_unreachable;
                return socket.end(`HTTP/1.1 ${status} ${title}\r\nx-request-id: ${requestId}\r\nconnection: close\r\n\r\n`);
            }
            if (!ending) socket.destroy();
        });
        // box-proxy closed: before any answer the visitor is told; in a tunnel the visitor's side goes too
        upstream.on('close', () => { if (ending) return; if (!answered) return tell('box_not_answering'); socket.destroy(); });
        socket.on('error', () => upstream.destroy());
        // the visitor left: nothing more to tell them
        socket.on('close', () => { answered = true; ending = true; clearTimeout(wait); upstream.destroy(); });
        return true;
    }

    return { http: http_, upgrade, end };
}

module.exports = { createBoxEdge, boxNameOf, looksLikeBox, originIsBox, keepBoxCookies, keepBoxAuthorization, boxSetCookieKept, secureBoxCookie, headersForBox, headersFromBox, offReason, BOX_COOKIE_RE };
