// The shared folder of a home computer (docs/home/F1-shared-folder.md): the panel lists, uploads,
// downloads and deletes the files of ~/AbrDesk on a computer the caller may use. Each operation
// is one files/1 stream: link opens it on the device (POST /internal/v1/files-streams), and the
// gateway speaks files/1 on a pass-through connection ("LINK1 <token> files <ticket>"). Only a
// plain name checked here (and again by the computer) ever reaches the computer: never a path.
'use strict';

const crypto = require('crypto');
const express = require('express');
const net = require('net');
const D = require('./desktops');
const R = require('./roles');
const { LinkError, REQUEST_ID_RE } = require('./link-client');

const MAX_NAME = 200;               // bytes of UTF-8 (F1 5.1)
const MAX_FILE = 4 * 1024 ** 3;     // the agent's limit too (F1 4.2)
const MAX_LINE = 1024 * 1024;       // an answer line (a list)
const DIAL_MS = 10000;
const IDLE_MS = 60000;              // no byte either way for this long: the transfer ends
const UPLOAD_RE = /^[A-Za-z0-9_-]{43}$/;    // an upload's id, as the computer makes it (F1 4.1)
// a file's rev, as the computer gives it in the list (F1 4.3): size, mtime in ns, file id and
// change time, in hex (at most 64 hex digits). A delete and a replace carry back the rev the person
// saw, so a file put at the name since (a sync, another tab) is never the one that goes. A rev of
// the older form (three fields, no change time) is refused here: fail closed (review 9).
const REV_RE = /^(0|[1-9a-f][0-9a-f]{0,15})\.(0|[1-9a-f][0-9a-f]{0,15})\.(0|[1-9a-f][0-9a-f]{0,15})\.(0|[1-9a-f][0-9a-f]{0,15})$/;
const LOG_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;  // a computer id asked for, written to the event only so

// The audit events carry a file's name only as this fingerprint (review 7): the same name gives
// the same one, so "who took my file" can still be answered from the name.
function fingerprint(name) {
    return crypto.createHash('sha256').update(String(name), 'utf8').digest('hex').slice(0, 16);
}

// --- the name rule (F1 5.1), the same as connector/internal/sharedfolder/name.go --------------
const REFUSED = /[\u0000-\u001f\u007f-\u009f\/\\:*?"<>|\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\u00ad\u200b-\u200d\u2060\ufeff]/u;
const DEVICE_NAMES = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i;

function validName(name) {
    if (typeof name !== 'string' || name.length === 0) return false;
    const bytes = Buffer.from(name, 'utf8');
    // a lone surrogate is not text: it would not come back the same
    if (bytes.length > MAX_NAME || bytes.toString('utf8') !== name) return false;
    if (name[0] === '.' || name.endsWith('.') || name.endsWith(' ')) return false;
    if (REFUSED.test(name)) return false;
    const dot = name.indexOf('.');
    return !DEVICE_NAMES.test(dot < 0 ? name : name.slice(0, dot));
}

// Content-Disposition for a valid name: an ASCII fallback, and the exact name (RFC 6266/5987).
function disposition(name) {
    const ascii = name.replace(/[^\x20-\x7e]/g, '_').replace(/["\\%;]/g, '_');
    const exact = encodeURIComponent(name).replace(/['()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
    return `attachment; filename="${ascii}"; filename*=UTF-8''${exact}`;
}

// What the computer's words mean to the panel: [status, word]
const AGENT_WORDS = {
    bad_name: [400, 'bad_name'], not_found: [404, 'not_found'], exists: [409, 'exists'],
    too_large: [413, 'too_large'], quota: [507, 'quota'], disk_full: [507, 'disk_full'],
    offset: [409, 'offset'], busy: [409, 'busy'], no_folder: [409, 'no_folder'], changed: [409, 'changed'],
};
// link's refusals: [status, word]
const LINK_WORDS = {
    unsupported: [409, 'files_unsupported'], files_off: [409, 'files_off'], no_session: [409, 'no_session'],
    offline: [409, 'offline'], paused: [409, 'paused'], revoked: [409, 'offline'], busy: [429, 'busy'],
    traffic_cap: [429, 'traffic_cap'], timeout: [504, 'timeout'],
};

class FilesError extends Error {
    constructor(status, word, extra = {}) { super(word); Object.assign(this, { status, word, extra }); }
}

// readLine reads one JSON object line from sock; the bytes after it stay in sock.
function readLine(sock, max = MAX_LINE) {
    return new Promise((resolve, reject) => {
        let buf = Buffer.alloc(0);
        const done = () => {
            sock.off('data', onData); sock.off('end', onEnd); sock.off('close', onEnd); sock.off('error', onEnd);
        };
        const onEnd = () => { done(); reject(new FilesError(502, 'computer_gone')); };
        function onData(d) {
            buf = buf.length ? Buffer.concat([buf, d]) : d;
            const i = buf.indexOf(10);
            if (i < 0) {
                if (buf.length > max) { done(); reject(new FilesError(502, 'bad_answer')); }
                return;
            }
            done();
            sock.pause();
            if (i + 1 < buf.length) sock.unshift(buf.subarray(i + 1));
            let v;
            try { v = JSON.parse(buf.subarray(0, i).toString('utf8')); } catch (e) { v = null; }
            if (!v || typeof v !== 'object' || Array.isArray(v) || typeof v.ok !== 'boolean') return reject(new FilesError(502, 'bad_answer'));
            if (!v.ok) {
                const w = typeof v.error === 'string' && Object.hasOwn(AGENT_WORDS, v.error) ? AGENT_WORDS[v.error] : [502, 'computer_error'];
                const extra = v.error === 'offset' && Number.isSafeInteger(v.size) && v.size >= 0 ? { size: v.size }
                    // exists, changed: the rev of the file there now (the panel offers to replace that one)
                    : (v.error === 'exists' || v.error === 'changed') && typeof v.rev === 'string' && REV_RE.test(v.rev) ? { rev: v.rev } : {};
                return reject(new FilesError(w[0], w[1], extra));
            }
            resolve(v);
        }
        sock.on('data', onData); sock.on('end', onEnd); sock.on('close', onEnd); sock.on('error', onEnd);
        sock.resume();
    });
}

// deps: store, link (link-client; null: home computers are off here), token (LINK_API_TOKEN),
// pass ({host, port}: link's pass-through), log(event), workspaceOf, roleOf, connect (net.connect),
// perMinute (operations per person), dialMs, idleMs, now.
function createFilesApi({ store, link, token, pass, log = () => {}, workspaceOf, roleOf, connect = (o) => net.connect(o), perMinute = 60, dialMs = DIAL_MS, idleMs = IDLE_MS, now = Date.now }) {
    const { UserRate } = require('./home');
    const rate = new UserRate({ limit: perMinute, windowMs: 60000, now });
    const router = express.Router();
    const fail = (res, status, error, extra = {}) => res.status(status).json({ success: false, error, ...extra });

    // Every route: a request id, the workspace, CSRF and the computer (guard), the route's own
    // checks, then the rate; each refusal is an audit event too (review 7), never with a name.
    // CSRF: a change needs X-Abrdesk-Files: 1 (a cross-site page cannot send it without a
    // preflight, which is never granted) and, when the browser sends one, an Origin of this host.
    function refuse(req, res, op, d, status, error, cause) {
        const ws = workspaceOf(req);
        const id = d ? d.id : req.params.id;
        log({
            event: 'home.files', workspace: ws || undefined, desktop: LOG_ID_RE.test(id || '') ? id : undefined,
            user: req.user && req.user.id, request_id: req.homeRequestId, op,
            ...(req.params.name !== undefined ? { name_fp: fingerprint(req.params.name) } : {}),
            result: 'refused', cause,
        });
        fail(res, status, error);
        return null;
    }

    function guard(req, res, op) {
        const h = req.get('x-request-id');
        req.homeRequestId = REQUEST_ID_RE.test(h || '') ? h : crypto.randomBytes(12).toString('base64url');
        res.set('x-request-id', req.homeRequestId);
        res.set('Cache-Control', 'no-store');
        const ws = workspaceOf(req);
        if (!ws) return refuse(req, res, op, null, 403, 'no workspace in this session', 'no_workspace');
        if (req.method !== 'GET' && req.method !== 'HEAD') {
            if (req.get('x-abrdesk-files') !== '1') return refuse(req, res, op, null, 403, 'cross-site request refused', 'cross_site');
            const origin = req.get('origin');
            if (origin) {
                let host = null;
                try { host = new URL(origin).host; } catch (e) { /* not a URL */ }
                if (host !== req.get('host')) return refuse(req, res, op, null, 403, 'cross-site request refused', 'cross_site');
            }
        }
        if (!link || !pass) return refuse(req, res, op, null, 503, 'home computers are not available here', 'unavailable');
        const me = { id: req.user.id, role: roleOf(req), ws };
        const d = store.getDesktop(req.params.id);
        if (!D.isHome(d) || d.workspace_id !== me.ws || !R.mayUse(d, me) || !d.link_device_id) return refuse(req, res, op, null, 404, 'no such computer', 'no_computer');
        return { d, me };
    }

    const ev = (req, g, op, more) => ({ event: 'home.files', workspace: g.me.ws, desktop: g.d.id, user: g.me.id, request_id: req.homeRequestId, op, ...more });

    // check: the route's own checks after the guard, -> null or [status, error, cause]
    function admit(req, res, op, check) {
        const g = guard(req, res, op);
        if (!g) return null;
        const no = check ? check() : null;
        if (no) return refuse(req, res, op, g.d, ...no);
        if (!rate.take(g.me.id)) return refuse(req, res, op, g.d, 429, 'too many requests; wait a minute', 'rate');
        return g;
    }

    // open: a stream to the computer's folder, with the request line sent. -> sock
    async function open(req, g, request) {
        let ticket;
        try {
            ({ ticket } = await link.openFilesStream(g.d.link_device_id, { requestId: req.homeRequestId }));
        } catch (e) {
            if (e instanceof LinkError && e.status === 409 && typeof e.code === 'string' && Object.hasOwn(LINK_WORDS, e.code)) throw new FilesError(...LINK_WORDS[e.code]);
            throw new FilesError(503, 'link_unavailable', { cause: e instanceof LinkError ? (e.code || 'link') : 'error' });
        }
        const sock = connect({ host: pass.host, port: pass.port });
        sock.setNoDelay(true);
        await new Promise((resolve, reject) => {
            const t = setTimeout(() => { sock.destroy(); reject(new FilesError(503, 'link_unavailable', { cause: 'pass_timeout' })); }, dialMs);
            sock.once('connect', () => { clearTimeout(t); resolve(); });
            sock.once('error', () => { clearTimeout(t); reject(new FilesError(503, 'link_unavailable', { cause: 'pass_refused' })); });
        });
        sock.on('error', () => {});
        // a transfer that stops moving ends (a computer that went to sleep, a browser that stalls)
        sock.setTimeout(idleMs, () => sock.destroy());
        sock.write(`LINK1 ${token} files ${ticket}\n` + JSON.stringify(request) + '\n');
        return sock;
    }

    // run: one operation with its event; an error is answered in words, never link's own text.
    async function run(req, res, op, fn, check) {
        const g = admit(req, res, op, check);
        if (!g) return;
        const t0 = now();
        let sock = null;
        const info = req.params.name !== undefined ? { name_fp: fingerprint(req.params.name) } : {};
        try {
            await fn(g, (s) => { sock = s; }, info);
            log(ev(req, g, op, { ...info, result: 'ok', ms: now() - t0 }));
        } catch (e) {
            const fe = e instanceof FilesError ? e : new FilesError(502, 'computer_gone');
            log(ev(req, g, op, { ...info, result: 'failed', cause: fe.extra.cause || fe.word, ms: now() - t0 }));
            try {
                if (!res.headersSent) {
                    fail(res, fe.status, fe.word, {
                        ...(fe.extra.size !== undefined ? { size: fe.extra.size } : {}),
                        ...(fe.extra.rev !== undefined ? { rev: fe.extra.rev } : {}),
                        ...(fe.extra.upload !== undefined ? { upload: fe.extra.upload } : {}),
                    });
                }
                else res.destroy();
            } catch (e2) {
                res.destroy();   // the answer itself failed: never an unhandled rejection in the gateway
            }
        } finally {
            if (sock) sock.destroy();
        }
    }

    const badName = (req) => (validName(req.params.name) ? null : [400, 'bad_name', 'bad_name']);
    // an upload's id in the query: absent (null), or one the computer could have made
    function uploadOf(req) {
        const u = req.query.upload;
        if (u === undefined) return null;
        return typeof u === 'string' && UPLOAD_RE.test(u) ? u : false;
    }
    // the rev of the file the person saw, in the query: absent (null), or one the computer gives
    function revOf(req) {
        const r = req.query.rev;
        if (r === undefined) return null;
        return typeof r === 'string' && REV_RE.test(r) ? r : false;
    }

    // GET /computers/:id/files: the list
    router.get('/computers/:id/files', (req, res) => run(req, res, 'list', async (g, hold) => {
        const sock = await open(req, g, { op: 'list' });
        hold(sock);
        const a = await readLine(sock);
        const files = Array.isArray(a.files) ? a.files.filter((f) => f && validName(f.name) && Number.isSafeInteger(f.size) && Number.isSafeInteger(f.mtime)) : [];
        const partial = Array.isArray(a.partial) ? a.partial.filter((f) => f && validName(f.name) && Number.isSafeInteger(f.size) && UPLOAD_RE.test(f.upload || '')) : [];
        const num = (v) => (Number.isSafeInteger(v) && v >= 0 ? v : null);
        res.json({
            success: true,
            files: files.map((f) => ({ name: f.name, size: f.size, mtime: f.mtime, ...(typeof f.rev === 'string' && REV_RE.test(f.rev) ? { rev: f.rev } : {}) })),
            partial: partial.map((f) => ({ name: f.name, size: f.size, upload: f.upload })),
            used: num(a.used), quota: num(a.quota), maxFile: num(a.max_file),
            ...(a.truncated === true ? { truncated: true } : {}), // more files than the answer carries
            // files a delete or a replace moved aside and could not put back (their name was taken
            // again meanwhile): kept in the folder's private place on the computer, never deleted
            ...(num(a.recovered) ? { recovered: a.recovered } : {}),
            // their original names, where the computer recorded them (review 10)
            ...(num(a.recovered) && Array.isArray(a.recovered_names)
                ? { recoveredNames: a.recovered_names.filter((n) => validName(n)).slice(0, 20) } : {}),
            // the computer read only part of its private place: there are at least that many (review 11)
            ...(num(a.recovered) && a.recovered_at_least === true ? { recoveredAtLeast: true } : {}),
        });
    }));

    // GET /computers/:id/files/:name: the file, as a download (Range bytes=N- resumes it)
    router.get('/computers/:id/files/:name', (req, res) => {
        const name = req.params.name;
        let offset = 0;
        const range = req.get('range');
        const m = range ? /^bytes=(\d{1,16})-$/.exec(range) : null;
        if (m) offset = Number(m[1]);
        return run(req, res, 'get', async (g, hold, info) => {
            Object.assign(info, { offset });
            const sock = await open(req, g, { op: 'get', name, offset });
            hold(sock);
            let a;
            try { a = await readLine(sock); } catch (e) {
                if (e instanceof FilesError && e.word === 'offset') throw new FilesError(416, 'bad_range');
                throw e;
            }
            if (!Number.isSafeInteger(a.size) || a.size < offset) throw new FilesError(502, 'bad_answer');
            info.size = a.size;
            const left = a.size - offset;
            res.status(range ? 206 : 200);
            res.set({
                'Content-Type': 'application/octet-stream',
                'Content-Disposition': disposition(name),
                'X-Content-Type-Options': 'nosniff',
                'Content-Security-Policy': "sandbox; default-src 'none'",
                'Content-Length': String(left),
                'Accept-Ranges': 'bytes',
            });
            if (range) res.set('Content-Range', `bytes ${offset}-${a.size - 1}/${a.size}`);
            let sent = 0;
            await new Promise((resolve, reject) => {
                sock.on('data', (b) => {
                    if (sent + b.length > left) { reject(new FilesError(502, 'bad_answer')); return; }
                    sent += b.length;
                    if (!res.write(b)) { sock.pause(); res.once('drain', () => sock.resume()); }
                });
                sock.on('close', () => (sent === left ? resolve() : reject(new FilesError(502, 'computer_gone'))));
                res.on('close', () => { if (sent !== left) reject(new FilesError(499, 'browser_gone')); });
                sock.resume();
            });
            info.bytes = sent;
            res.end();
        }, () => badName(req) || (range && !m ? [416, 'only a range of bytes=N- is served', 'bad_range'] : null));
    });

    // PUT /computers/:id/files/:name?offset=N[&replace=1&rev=R][&upload=ID]: the body is the file's
    // bytes from offset on, all the rest or a piece of it (a proxy in front of the panel caps one
    // request's body: Cloudflare, 100 MB); X-Abrdesk-Size is the whole file's size. The first
    // piece (no upload, offset 0) starts an upload and is given its id; every later one names it.
    // A piece is answered 200 {complete: false, offset, upload}; the last 201 {complete: true, size}.
    // A replace names, on its first piece, the rev of the file the person chose to replace (from the
    // exists answer): the computer replaces that file only (409 changed otherwise, part kept).
    router.put('/computers/:id/files/:name', (req, res) => {
        const name = req.params.name;
        const size = Number(req.get('x-abrdesk-size'));
        const offset = req.query.offset === undefined ? 0 : Number(req.query.offset);
        const length = Number(req.get('content-length'));
        const replace = req.query.replace === '1';
        const upload = uploadOf(req);
        const rev = revOf(req);
        const piece = length < size - offset;
        const check = () => {
            if (badName(req)) return badName(req);
            if (!req.is('application/octet-stream')) return [415, 'send the file as application/octet-stream', 'bad_type'];
            if (!Number.isSafeInteger(size) || size < 0 || !Number.isSafeInteger(offset) || offset < 0 || offset > size) return [400, 'bad size or offset', 'bad_offset'];
            if (size > MAX_FILE) return [413, 'too_large', 'too_large'];
            if (upload === false || (upload === null && offset !== 0)) return [400, 'a later piece names its upload', 'bad_upload'];
            if (rev === false || (rev && (upload || !replace)) || (replace && !upload && !rev)) return [400, 'a replace names the file it replaces (rev), on its first piece only', 'bad_rev'];
            if (!Number.isSafeInteger(length) || length > size - offset || (length === 0 && size !== offset)) return [411, 'Content-Length must be 1 to the bytes from offset to the end', 'bad_length'];
            return null;
        };
        return run(req, res, 'put', async (g, hold, info) => {
            Object.assign(info, { size, offset });
            const sock = await open(req, g, { op: 'put', name, size, offset, replace, ...(piece ? { length } : {}), ...(upload ? { upload } : {}), ...(rev ? { rev } : {}) });
            hold(sock);
            const go = await readLine(sock);          // go ahead, with the upload's id
            if (!UPLOAD_RE.test(go.upload || '') || (upload && go.upload !== upload)) throw new FilesError(502, 'bad_answer');
            // after the go ahead the upload exists and its part stays on the computer, so every
            // refusal from here on (changed, disk full, the computer gone, a bad answer) names it;
            // the panel can drop it by its id (review 9, review 10)
            try {
                await rest(go);
            } catch (e) {
                const fe = e instanceof FilesError ? e : new FilesError(502, 'computer_gone');
                fe.extra = { ...fe.extra, upload: go.upload };
                throw fe;
            }
            async function rest(go) {
                // the computer's last word: after all the bytes, or earlier when it refuses on the way
                // (disk full, the folder turned off), which then ends the upload with that word
                const answer = readLine(sock);
                answer.catch(() => {});
                let got = 0;
                const body = new Promise((resolve, reject) => {
                    req.on('data', (b) => {
                        got += b.length;
                        if (got > length) { reject(new FilesError(400, 'too many bytes')); return; }
                        if (!sock.write(b)) { req.pause(); sock.once('drain', () => req.resume()); }
                    });
                    req.on('end', () => (got === length ? resolve() : reject(new FilesError(400, 'body_short'))));
                    req.on('aborted', () => reject(new FilesError(499, 'browser_gone')));
                    req.on('error', () => reject(new FilesError(499, 'browser_gone')));
                });
                await Promise.race([body, answer.then(() => { if (got !== length) throw new FilesError(502, 'bad_answer'); })]);
                info.bytes = got;
                const done = await answer;
                if (piece) {
                    if (!Number.isSafeInteger(done.part) || done.part !== offset + length) throw new FilesError(502, 'bad_answer');
                    info.piece = true;
                    return res.status(200).json({ success: true, name, complete: false, offset: done.part, upload: go.upload });
                }
                res.status(201).json({ success: true, name, complete: true, size: Number.isSafeInteger(done.size) ? done.size : size, upload: go.upload });
            }
        }, check);
    });

    // DELETE /computers/:id/files/:name?rev=R | ?upload=ID: the file the person saw (its rev: a
    // file put at the name since is not deleted, 409 changed), or with ID only that unfinished
    // upload of it: one never touches the other (review 9). A file's delete with no rev is refused.
    router.delete('/computers/:id/files/:name', (req, res) => {
        const name = req.params.name;
        const upload = uploadOf(req);
        const rev = revOf(req);
        return run(req, res, 'delete', async (g, hold, info) => {
            if (upload) info.upload = true;
            const sock = await open(req, g, { op: 'delete', name, ...(upload ? { upload } : { rev }) });
            hold(sock);
            await readLine(sock);
            res.json({ success: true });
        }, () => badName(req) || (upload === false ? [400, 'not an upload id', 'bad_upload'] : null)
            || (rev === false || (upload && rev) || (!upload && !rev) ? [400, 'a delete names the file the person saw (rev), or an upload', 'bad_rev'] : null));
    });

    return router;
}

module.exports = { createFilesApi, validName, disposition, fingerprint, MAX_FILE, REV_RE };
