// udesk agent: a computer's own side of the Files panel, and on Windows its password.
// It runs next to the desktop in the computer's pod (orchestrator/kube-templates.js); only
// the files proxy in udesk-system reaches it (the workspace's network policy), and every
// call but /health needs the computer's token (an HMAC of the desktop secret, in the
// computer's Secret). docs/SPEC.md 9.2 D14.
//
//   GET  /files            the folder's files (not hidden ones), newest first
//   PUT  /files/{name}     upload (streamed to a hidden temp file, then renamed)
//   GET  /files/{name}     download
//   {name} is the file name's UTF-8 in base64url: plain ASCII, so no proxy on the way
//   re-encodes it (nginx did, 2026-10-30)
//   POST /clip {names}     Linux: ask the desktop's udesk-clipd to put those files on its
//                          clipboard (it deletes the request when done); {clipboard: bool}
//   /code/...              VS Code: code-server in the desktop container (same pod, so
//                          127.0.0.1:8443), pages and WebSockets, without the /code prefix.
//                          Nothing of the user's sign-in reaches it: no cookie, no token.
//   POST /browser/tabs     List Chrome tabs whose current https URL is within allowed_domains.
//   POST /browser/open     Open or navigate a tab strictly within allowed_domains (no raw CDP).
//   POST /browser/read     Read title + visible text of an allowed tab (no cookies/storage/JS).
//
// The folder is the desktop's Downloads (Linux) or Shared (Windows, \\host.lan\Data).
// Windows: with QGA_SOCKET set, the user's password is set through the QEMU guest agent
// at start and every few minutes, so a computer made from the shared base disk gets its
// own password (deploy/k3s/windows-base/README.md).
const http = require('http');
const fs = require('fs');
const path = require('path');
const net = require('net');
const crypto = require('crypto');
const { adbFolder, NotReady, TooBig, NotAFile } = require('./adb');

const SENSITIVE_PARAMS = new Set([
    'token', 'access_token', 'id_token', 'refresh_token', 'code', 'auth', 'key',
    'api_key', 'apikey', 'secret', 'password', 'passwd', 'session', 'sid', 'jwt',
    'oauth_token', 'oauth_verifier', 'signature', 'sig',
]);

function normalizeDomain(raw) {
    if (typeof raw !== 'string') return null;
    const d = raw.trim().toLowerCase().replace(/\.+$/, '');
    if (!d || d.length > 253 || !d.includes('.')) return null;
    if (!/^[a-z0-9.-]+$/.test(d) || d.includes('..')) return null;
    if (d === 'localhost' || d.endsWith('.localhost') || d.endsWith('.local') || d.endsWith('.internal')) return null;
    if (net.isIP(d)) return null;
    const labels = d.split('.');
    if (labels.some((l) => !l || l.length > 63 || l.startsWith('-') || l.endsWith('-'))) return null;
    return d;
}

function normalizeDomains(list) {
    if (!Array.isArray(list) || list.length === 0 || list.length > 20) return null;
    const out = [];
    for (const item of list) {
        const d = normalizeDomain(item);
        if (!d) return null;
        if (!out.includes(d)) out.push(d);
    }
    return out;
}

function urlAllowed(rawUrl, allowedDomains) {
    if (typeof rawUrl !== 'string' || !rawUrl || !Array.isArray(allowedDomains) || !allowedDomains.length) return false;
    let u;
    try { u = new URL(rawUrl); } catch { return false; }
    if (u.protocol !== 'https:') return false;
    if (u.port && u.port !== '443') return false;
    if (u.username || u.password) return false;
    const host = u.hostname.toLowerCase().replace(/\.+$/, '');
    if (!host || net.isIP(host)) return false;
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) return false;
    return allowedDomains.some((d) => host === d || host.endsWith('.' + d));
}

// Strip ALL query parameters and fragments so no OAuth codes, tokens, or secrets in URLs can leak.
function redactUrl(rawUrl) {
    try {
        const u = new URL(rawUrl);
        return `${u.origin}${u.pathname}`;
    } catch {
        return '';
    }
}

function isLocalCdpWs(wsUrl, cdpHost, cdpPort) {
    try {
        const u = new URL(wsUrl);
        return u.protocol === 'ws:' && (u.hostname === cdpHost || u.hostname === '127.0.0.1' || u.hostname === 'localhost') && Number(u.port) === Number(cdpPort);
    } catch {
        return false;
    }
}

function cdpHttp(cdpHost, cdpPort, method, urlPath, timeoutMs = 5000) {
    return new Promise((resolve, reject) => {
        const req = http.request({ host: cdpHost, port: cdpPort, method, path: urlPath, timeout: timeoutMs }, (res) => {
            let data = '';
            res.on('data', (c) => { data += c; if (data.length > 2e6) { req.destroy(); reject(new Error('cdp response too big')); } });
            res.on('end', () => {
                if (res.statusCode < 200 || res.statusCode >= 300) {
                    const safePath = urlPath.split('?')[0];
                    const err = new Error(`cdp ${method} ${safePath}: ${res.statusCode}`);
                    err.status = res.statusCode;
                    return reject(err);
                }
                try { resolve(JSON.parse(data || 'null')); } catch (e) { reject(e); }
            });
        });
        req.on('timeout', () => { req.destroy(new Error('cdp timeout')); });
        req.on('error', reject);
        req.end();
    });
}

// Run multiple CDP commands sequentially on a single WebSocket connection (e.g., isolated world read).
function cdpSession(wsUrl, fn, timeoutMs = 10000) {
    return new Promise((resolve, reject) => {
        const ws = new WebSocket(wsUrl);
        let nextId = crypto.randomInt(1, 500_000);
        const pending = new Map();
        let settled = false;
        const done = (err, val) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            for (const p of pending.values()) p.reject(err || new Error('cdp closed'));
            pending.clear();
            try { ws.close(); } catch {}
            err ? reject(err) : resolve(val);
        };
        const timer = setTimeout(() => done(new Error('cdp ws timeout')), timeoutMs);
        const send = (method, params = {}) => new Promise((res, rej) => {
            if (settled) return rej(new Error('cdp closed'));
            const id = nextId++;
            pending.set(id, { resolve: res, reject: rej });
            try { ws.send(JSON.stringify({ id, method, params })); } catch (e) { pending.delete(id); rej(e); }
        });
        ws.addEventListener('open', () => {
            Promise.resolve(fn(send)).then((v) => done(null, v), (e) => done(e));
        });
        ws.addEventListener('message', (ev) => {
            try {
                const msg = JSON.parse(String(ev.data || ''));
                const p = pending.get(msg.id);
                if (!p) return;
                pending.delete(msg.id);
                if (msg.error) p.reject(new Error(msg.error.message || 'cdp error'));
                else p.resolve(msg.result || {});
            } catch { /* ignore unrelated events */ }
        });
        ws.addEventListener('error', () => done(new Error('cdp ws error')));
        ws.addEventListener('close', () => done(new Error('cdp ws closed')));
    });
}

const READ_ISOLATED_EXPR = '({ title: String(document.title || "").slice(0, 300), text: String((document.body && document.body.innerText) || "").slice(0, 32768) })';

function safeName(name) {
    const base = path.basename(String(name || '')).replace(/^\.+/, '');
    return base && !base.includes('\0') ? base : null;
}

// The request's headers for code-server: no cookie (the user's sign-in stays out of the
// computer) and no token; the public host, so code-server's origin check sees the browser's
function codeHeaders(req) {
    const h = { ...req.headers };
    delete h.cookie;
    delete h.authorization;
    if (h['x-forwarded-host']) h.host = h['x-forwarded-host'];
    return h;
}
const codePath = (u) => u.slice('/code'.length) || '/';

// folder: another place for the files than dir (an Android computer: its guest over adb, adb.js);
// dir is then only the scratch folder an upload waits in
function createServer({ dir, token, folder = null, clipWaitMs = 2500, codePort = 8443, codeHost = '127.0.0.1', cdpPort = 9222, cdpHost = '127.0.0.1', openWaitMs = 600 }) {
    if (!token || token.length < 32) throw new Error('AGENT_TOKEN must be 32+ characters');
    const want = Buffer.from('Bearer ' + token);
    const authorized = (req) => {
        const got = Buffer.from(String(req.headers.authorization || ''));
        return got.length === want.length && crypto.timingSafeEqual(got, want);
    };
    const json = (res, status, body) => {
        res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        res.end(JSON.stringify(body));
    };
    const readJson = (req) => new Promise((resolve, reject) => {
        let s = '';
        req.on('data', (c) => { s += c; if (s.length > 1e6) reject(new Error('too big')); });
        req.on('end', () => { try { resolve(JSON.parse(s || '{}')); } catch (e) { reject(e); } });
        req.on('error', reject);
    });
    const listCdpTabs = async () => {
        const list = await cdpHttp(cdpHost, cdpPort, 'GET', '/json/list');
        return Array.isArray(list) ? list.filter((t) => t && t.type === 'page' && typeof t.id === 'string') : [];
    };
    const tabIdAllowed = (allowedTabs, id) => !Array.isArray(allowedTabs) || allowedTabs.length === 0 || allowedTabs.includes(id);

    const server = http.createServer(async (req, res) => {
        const url = new URL(req.url, 'http://agent');
        if (url.pathname === '/health') return json(res, 200, { ok: true });
        if (!authorized(req)) return json(res, 401, { error: 'unauthorized' });
        // VS Code only where there is one (an Android computer has none)
        if (!folder && (url.pathname === '/code' || url.pathname.startsWith('/code/'))) {
            const up = http.request({ host: codeHost, port: codePort, method: req.method, path: codePath(req.url), headers: codeHeaders(req) }, (r) => {
                res.writeHead(r.statusCode, r.headers);
                r.pipe(res);
            });
            up.on('error', (e) => {
                console.warn('agent: code-server:', e.message);
                if (!res.headersSent) json(res, 502, { error: 'VS Code is not running' }); else res.end();
            });
            return req.pipe(up);
        }
        try {
            if (folder) return await viaFolder(req, res, url);
            if (url.pathname === '/files' && req.method === 'GET') {
                const files = fs.readdirSync(dir, { withFileTypes: true })
                    .filter(e => e.isFile() && !e.name.startsWith('.'))
                    .map(e => { const st = fs.statSync(path.join(dir, e.name)); return { name: e.name, size: st.size, mtime: st.mtime }; })
                    .sort((a, b) => b.mtime - a.mtime);
                return json(res, 200, { files });
            }
            const m = /^\/files\/([^/]+)$/.exec(url.pathname);
            if (m) {
                const name = /^[A-Za-z0-9_-]+$/.test(m[1]) ? safeName(Buffer.from(m[1], 'base64url').toString('utf8')) : null;
                if (!name) return json(res, 400, { error: 'bad name' });
                const file = path.join(dir, name);
                if (req.method === 'PUT') {
                    const tmp = path.join(dir, `.udesk-up-${crypto.randomBytes(6).toString('hex')}`);
                    const out = fs.createWriteStream(tmp, { mode: 0o644 });
                    req.pipe(out);
                    out.on('finish', () => { fs.renameSync(tmp, file); json(res, 201, { name }); });
                    const fail = () => { fs.rmSync(tmp, { force: true }); if (!res.headersSent) json(res, 500, { error: 'upload failed' }); };
                    out.on('error', fail);
                    req.on('aborted', fail);
                    return;
                }
                if (req.method === 'GET') {
                    let st;
                    try { st = fs.statSync(file); } catch (e) { return json(res, 404, { error: 'not found' }); }
                    if (!st.isFile()) return json(res, 404, { error: 'not found' });
                    res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': st.size });
                    return fs.createReadStream(file).pipe(res);
                }
            }
            if (url.pathname === '/clip' && req.method === 'POST') {
                const names = ((await readJson(req)).names || []).map(safeName).filter(Boolean);
                if (!names.length) return json(res, 400, { error: 'no files' });
                const clipDir = path.join(dir, '.udesk-clip');
                const request = path.join(clipDir, 'request');
                fs.mkdirSync(clipDir, { recursive: true });
                fs.writeFileSync(request, names.join('\n') + '\n');
                for (let t = 0; t < clipWaitMs && fs.existsSync(request); t += 100) await new Promise(r => setTimeout(r, 100));
                const ready = !fs.existsSync(request);
                if (!ready) fs.rmSync(request, { force: true });
                return json(res, 200, { clipboard: ready });
            }
            if (url.pathname === '/browser/tabs' && req.method === 'POST') {
                const body = await readJson(req);
                const domains = normalizeDomains(body.allowed_domains);
                if (!domains) return json(res, 400, { error: 'invalid_domains' });
                const allowedTabs = Array.isArray(body.allowed_tabs) ? body.allowed_tabs.map(String) : null;
                let tabs;
                try { tabs = await listCdpTabs(); }
                catch (e) { console.warn('agent: cdp list:', e.message); return json(res, 502, { error: 'browser_not_running' }); }
                const out = tabs
                    .filter((t) => urlAllowed(t.url, domains) && tabIdAllowed(allowedTabs, t.id))
                    .map((t) => ({ id: t.id, url: redactUrl(t.url) }));
                return json(res, 200, { tabs: out });
            }
            if (url.pathname === '/browser/open' && req.method === 'POST') {
                const body = await readJson(req);
                const domains = normalizeDomains(body.allowed_domains);
                if (!domains) return json(res, 400, { error: 'invalid_domains' });
                const targetUrl = String(body.url || '').trim();
                if (!urlAllowed(targetUrl, domains)) return json(res, 403, { error: 'domain_not_allowed' });
                const allowedTabs = Array.isArray(body.allowed_tabs) ? body.allowed_tabs.map(String) : null;
                const reqTabId = body.tab_id ? String(body.tab_id).trim() : null;
                let tabId = null;
                let createdNew = false;
                try {
                    if (reqTabId) {
                        if (!tabIdAllowed(allowedTabs, reqTabId)) return json(res, 403, { error: 'tab_not_allowed' });
                        const tabs = await listCdpTabs();
                        const tab = tabs.find((t) => t.id === reqTabId);
                        if (!tab) return json(res, 404, { error: 'tab_not_found' });
                        if (!urlAllowed(tab.url, domains)) return json(res, 403, { error: 'tab_outside_scope' });
                        if (!isLocalCdpWs(tab.webSocketDebuggerUrl, cdpHost, cdpPort)) return json(res, 502, { error: 'browser_ws_unavailable' });
                        await cdpSession(tab.webSocketDebuggerUrl, async (send) => {
                            const tree = await send('Page.getFrameTree');
                            const liveUrl = tree && tree.frameTree && tree.frameTree.frame ? tree.frameTree.frame.url : '';
                            if (!urlAllowed(liveUrl, domains)) {
                                const err = new Error('tab_outside_scope');
                                err.code = 'TAB_OUTSIDE_SCOPE';
                                throw err;
                            }
                            await send('Page.navigate', { url: targetUrl });
                        });
                        tabId = tab.id;
                    } else {
                        if (allowedTabs && allowedTabs.length > 0) return json(res, 403, { error: 'new_tab_not_allowed' });
                        let created;
                        try {
                            created = await cdpHttp(cdpHost, cdpPort, 'PUT', '/json/new?' + encodeURIComponent(targetUrl));
                        } catch (e) {
                            if (e.status === 405) created = await cdpHttp(cdpHost, cdpPort, 'GET', '/json/new?' + encodeURIComponent(targetUrl));
                            else throw e;
                        }
                        if (!created || !created.id) return json(res, 502, { error: 'browser_open_failed' });
                        tabId = String(created.id);
                        createdNew = true;
                    }
                    if (openWaitMs > 0) await new Promise((r) => setTimeout(r, openWaitMs));
                    const after = (await listCdpTabs()).find((t) => t.id === tabId);
                    const finalUrl = after ? after.url : targetUrl;
                    if (!urlAllowed(finalUrl, domains)) {
                        if (createdNew) {
                            await cdpHttp(cdpHost, cdpPort, 'GET', '/json/close/' + encodeURIComponent(tabId))
                                .catch((ce) => console.warn('agent: cdp close out-of-scope tab:', ce.message));
                        } else if (after && isLocalCdpWs(after.webSocketDebuggerUrl, cdpHost, cdpPort)) {
                            await cdpSession(after.webSocketDebuggerUrl, (send) => send('Page.navigate', { url: 'about:blank' }))
                                .catch((ce) => console.warn('agent: cdp blank out-of-scope tab:', ce.message));
                        }
                        return json(res, 403, { error: 'redirect_outside_scope' });
                    }
                    return json(res, 200, { tab_id: tabId, url: redactUrl(finalUrl) });
                } catch (e) {
                    if (e && e.code === 'TAB_OUTSIDE_SCOPE') return json(res, 403, { error: 'tab_outside_scope' });
                    console.warn('agent: cdp open:', e.message);
                    return json(res, 502, { error: 'browser_not_running' });
                }
            }
            if (url.pathname === '/browser/read' && req.method === 'POST') {
                const body = await readJson(req);
                const domains = normalizeDomains(body.allowed_domains);
                if (!domains) return json(res, 400, { error: 'invalid_domains' });
                const reqTabId = String(body.tab_id || '').trim();
                if (!reqTabId) return json(res, 400, { error: 'missing_tab_id' });
                const allowedTabs = Array.isArray(body.allowed_tabs) ? body.allowed_tabs.map(String) : null;
                if (!tabIdAllowed(allowedTabs, reqTabId)) return json(res, 403, { error: 'tab_not_allowed' });
                let tabs;
                try { tabs = await listCdpTabs(); }
                catch (e) { console.warn('agent: cdp list:', e.message); return json(res, 502, { error: 'browser_not_running' }); }
                const tab = tabs.find((t) => t.id === reqTabId);
                if (!tab) return json(res, 404, { error: 'tab_not_found' });
                if (!urlAllowed(tab.url, domains)) return json(res, 403, { error: 'tab_outside_scope' });
                if (!isLocalCdpWs(tab.webSocketDebuggerUrl, cdpHost, cdpPort)) return json(res, 502, { error: 'browser_ws_unavailable' });
                let readOut;
                try {
                    readOut = await cdpSession(tab.webSocketDebuggerUrl, async (send) => {
                        const beforeTree = await send('Page.getFrameTree');
                        const frame = beforeTree && beforeTree.frameTree && beforeTree.frameTree.frame;
                        if (!frame || !frame.id || !urlAllowed(frame.url, domains)) {
                            const err = new Error('tab_outside_scope');
                            err.code = 'TAB_OUTSIDE_SCOPE';
                            throw err;
                        }
                        const world = await send('Page.createIsolatedWorld', {
                            frameId: frame.id,
                            worldName: 'abrdesk-read',
                            grantUniveralAccess: false,
                        });
                        const contextId = world && world.executionContextId;
                        if (!contextId) throw new Error('isolated_world_failed');
                        const evalRes = await send('Runtime.evaluate', {
                            contextId,
                            expression: READ_ISOLATED_EXPR,
                            returnByValue: true,
                            awaitPromise: false,
                        });
                        const afterTree = await send('Page.getFrameTree');
                        const afterUrl = afterTree && afterTree.frameTree && afterTree.frameTree.frame ? afterTree.frameTree.frame.url : '';
                        if (!urlAllowed(afterUrl, domains)) {
                            const err = new Error('tab_outside_scope');
                            err.code = 'TAB_OUTSIDE_SCOPE';
                            throw err;
                        }
                        const val = evalRes && evalRes.result && evalRes.result.value && typeof evalRes.result.value === 'object'
                            ? evalRes.result.value
                            : { title: '', text: '' };
                        return {
                            url: afterUrl,
                            title: String(val.title || '').slice(0, 300),
                            text: String(val.text || '').slice(0, 32768),
                        };
                    });
                } catch (e) {
                    if (e && e.code === 'TAB_OUTSIDE_SCOPE') return json(res, 403, { error: 'tab_outside_scope' });
                    console.warn('agent: cdp read:', e.message);
                    return json(res, 502, { error: 'browser_read_failed' });
                }
                return json(res, 200, {
                    tab_id: reqTabId,
                    url: redactUrl(readOut.url),
                    title: readOut.title,
                    text: readOut.text,
                });
            }
            json(res, 404, { error: 'not found' });
        } catch (e) {
            if (e instanceof NotReady) { if (!res.headersSent) json(res, 503, { error: 'not ready' }); return; }
            if (e instanceof TooBig) { if (!res.headersSent) json(res, 413, { error: 'too big' }); return; }
            if (e instanceof NotAFile) { if (!res.headersSent) json(res, 409, { error: 'a folder has that name' }); return; }
            console.error('agent:', req.method, url.pathname, e.message);
            if (!res.headersSent) json(res, 500, { error: 'failed' });
        }
    });

    // The same paths on another folder (an Android computer's guest): list, upload, download; the
    // clipboard request is answered "no" (no file clipboard there), the rest is not found
    async function viaFolder(req, res, url) {
        if (url.pathname === '/files' && req.method === 'GET') return json(res, 200, { files: await folder.list() });
        if (url.pathname === '/clip' && req.method === 'POST') return json(res, 200, { clipboard: false });
        const m = /^\/files\/([^/]+)$/.exec(url.pathname);
        if (!m) return json(res, 404, { error: 'not found' });
        const name = /^[A-Za-z0-9_-]+$/.test(m[1]) ? safeName(Buffer.from(m[1], 'base64url').toString('utf8')) : null;
        if (!name || !folder.plainName(name)) return json(res, 400, { error: 'bad name' });
        if (req.method === 'PUT') {
            await folder.put(req, name);
            return json(res, 201, { name });
        }
        if (req.method === 'GET') {
            // The asker may leave while the guest's copy is pulled: then the copy goes at once
            let gone = false;
            res.on('close', () => { gone = true; });
            const f = await folder.get(name);
            if (!f) return json(res, 404, { error: 'not found' });
            if (gone) return f.done();
            res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': f.size });
            const stream = f.open();
            stream.on('error', () => { res.destroy(); f.done(); });
            stream.on('close', f.done);
            res.on('close', () => { stream.destroy(); f.done(); });
            return stream.pipe(res);
        }
        return json(res, 404, { error: 'not found' });
    }

    // VS Code's WebSockets: the same token, then the raw connection both ways
    server.on('upgrade', (req, socket, head) => {
        const url = new URL(req.url, 'http://agent');
        const refuse = (status) => socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\n\r\n`);
        if (folder || !(url.pathname === '/code' || url.pathname.startsWith('/code/'))) return refuse('404 Not Found');
        if (!authorized(req)) return refuse('401 Unauthorized');
        const up = net.connect(codePort, codeHost, () => {
            let raw = `${req.method} ${codePath(req.url)} HTTP/1.1\r\n`;
            for (const [k, v] of Object.entries(codeHeaders(req))) raw += `${k}: ${v}\r\n`;
            up.write(raw + '\r\n');
            if (head && head.length) up.write(head);
            up.pipe(socket);
            socket.pipe(up);
        });
        up.on('error', () => socket.destroy());
        socket.on('error', () => up.destroy());
    });
    return server;
}

// One QEMU guest agent command over its socket (newline-delimited JSON); guest-sync first,
// so a half-read earlier reply never answers this one
function qga(socketPath, command, args, timeoutMs = 5000) {
    return new Promise((resolve, reject) => {
        const id = crypto.randomInt(1, 2 ** 31);
        const s = net.connect(socketPath);
        let buf = '';
        let synced = false;
        const done = (err, v) => { clearTimeout(timer); s.destroy(); err ? reject(err) : resolve(v); };
        const timer = setTimeout(() => done(new Error('guest agent timeout')), timeoutMs);
        s.on('connect', () => s.write(JSON.stringify({ execute: 'guest-sync', arguments: { id } }) + '\n'));
        s.on('data', (c) => {
            buf += c;
            let i;
            while ((i = buf.indexOf('\n')) >= 0) {
                const line = buf.slice(0, i).replace(/^\xff/, '').trim();
                buf = buf.slice(i + 1);
                if (!line) continue;
                let msg;
                try { msg = JSON.parse(line); } catch (e) { continue; }
                if (!synced) {
                    if (msg.return === id) { synced = true; s.write(JSON.stringify({ execute: command, arguments: args }) + '\n'); }
                    continue;
                }
                return msg.error ? done(new Error(msg.error.desc || 'guest agent error')) : done(null, msg.return);
            }
        });
        s.on('error', (e) => done(e));
    });
}

// Sets the Windows user's password now and then (idempotent); the VM may still be booting
function keepPassword({ socketPath, username, password, everyMs = 5 * 60 * 1000, retryMs = 15000 }) {
    let lastOk = 0;
    const tick = async () => {
        let wait = retryMs;
        try {
            await qga(socketPath, 'guest-set-user-password', { username, password: Buffer.from(password).toString('base64'), crypted: false });
            if (!lastOk) console.log(`agent: password of ${username} set through the guest agent`);
            lastOk = Date.now();
            wait = everyMs;
        } catch (e) {
            if (!lastOk || Date.now() - lastOk > everyMs * 2) console.log('agent: guest agent not ready yet:', e.message);
        }
        setTimeout(tick, wait).unref();
    };
    tick();
}

if (require.main === module) {
    const dir = process.env.FILES_DIR || '/files';
    const port = Number(process.env.PORT || 8090);
    // An Android computer (orchestrator/kube-templates.js android): its guest's folder over adb
    const folder = process.env.FILES_VIA === 'adb'
        ? adbFolder({ tmpDir: dir, remoteDir: process.env.ADB_DIR || '/sdcard/Download', port: Number(process.env.ADB_PORT || 5555) }) : null;
    createServer({ dir, token: process.env.AGENT_TOKEN || '', folder, cdpPort: Number(process.env.CDP_PORT || 9222) })
        .listen(port, () => console.log(folder ? `agent: files of the Android guest's ${process.env.ADB_DIR || '/sdcard/Download'} on :${port}` : `agent: files of ${dir} on :${port}`));
    if (process.env.QGA_SOCKET) {
        if (!process.env.USER_PASSWORD) { console.error('agent: QGA_SOCKET without USER_PASSWORD'); process.exit(1); }
        keepPassword({ socketPath: process.env.QGA_SOCKET, username: process.env.USER_NAME || 'udesk', password: process.env.USER_PASSWORD });
        // keepPassword's timers are unref'd; the HTTP server keeps the process alive
    }
}

module.exports = { createServer, safeName, qga, keepPassword, normalizeDomain, normalizeDomains, urlAllowed, redactUrl };
