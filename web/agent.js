// The gateway's way to a dashboard computer's files (docs/SPEC.md 9.2 D14): its agent
// (desktop/agent) in the computer's pod, through files-proxy in udesk-system, which the
// gateway reaches at FILES_URL (deploy/k3s/system.yaml: the relay on <the host>:4823).
// Each call carries the computer's own token (agentToken), so one computer's token never
// opens another's files.
const fs = require('fs');
const net = require('net');
const { Readable } = require('stream');
const { agentToken, kubeNames } = require('./desktops');

// A file name in the agent's paths: its UTF-8 in base64url (desktop/agent/server.js)
const fileKey = (name) => Buffer.from(String(name)).toString('base64url');

class AgentFiles {
    constructor({ url, secret, fetchImpl = fetch }) {
        if (!url) throw new Error('FILES_URL is not set');
        Object.assign(this, { url: url.replace(/\/+$/, ''), secret, fetchImpl });
    }

    base(d) {
        const n = kubeNames(d);
        return `${this.url}/${n.ns}/${n.name}`;
    }

    async call(d, method, p, { body, type, timeoutMs = 30000 } = {}) {
        const r = await this.fetchImpl(this.base(d) + p, {
            method, body, duplex: body ? 'half' : undefined,
            signal: AbortSignal.timeout(timeoutMs),
            headers: { authorization: 'Bearer ' + agentToken(this.secret, d.id), ...(type ? { 'content-type': type } : {}) },
        });
        if (!r.ok && r.status !== 404) {
            const e = new Error(`agent ${method} ${p.split('/').slice(0, 2).join('/')}: ${r.status}`);
            e.status = r.status;
            throw e;
        }
        return r;
    }

    // A request to the computer's VS Code (code-server, through files-proxy and the agent's
    // /code): where to send it and with which headers. The user's cookies and token never
    // go (they would reach the computer); the agent's own token does. rest: after /code.
    codeRequest(d, rest, headers) {
        const u = new URL(this.base(d) + '/code' + (rest && rest.startsWith('/') ? rest : '/' + (rest || '')));
        const h = { ...headers };
        delete h.cookie;
        delete h.authorization;
        delete h.host;
        h['x-forwarded-host'] = headers['x-forwarded-host'] || headers.host;
        h['x-forwarded-proto'] = headers['x-forwarded-proto'] || 'https';
        h.authorization = 'Bearer ' + agentToken(this.secret, d.id);
        return { hostname: u.hostname, port: Number(u.port) || 80, path: u.pathname + u.search, headers: h };
    }

    // A WebSocket of the computer's VS Code: the raw upgrade request to files-proxy, then
    // the connection both ways. The Host line is written here (a raw request has none of
    // its own; nginx answers 400 without it, found 2026-11-04).
    codeUpgrade(d, rest, req, socket, head, connect = net.connect) {
        const t = this.codeRequest(d, rest, req.headers);
        const upstream = connect(t.port, t.hostname, () => {
            let raw = `${req.method} ${t.path} HTTP/1.1\r\nhost: ${t.hostname}:${t.port}\r\n`;
            for (const [k, v] of Object.entries(t.headers)) raw += `${k}: ${v}\r\n`;
            upstream.write(raw + '\r\n');
            if (head && head.length) upstream.write(head);
            upstream.pipe(socket);
            socket.pipe(upstream);
        });
        upstream.on('error', () => socket.destroy());
        socket.on('error', () => upstream.destroy());
        return upstream;
    }

    async list(d) {
        return (await (await this.call(d, 'GET', '/files')).json()).files || [];
    }

    // A file already on the gateway's disk (multer's temp file) -> the computer's folder
    async put(d, name, filePath) {
        const r = await this.call(d, 'PUT', '/files/' + fileKey(name), {
            body: Readable.toWeb(fs.createReadStream(filePath)), type: 'application/octet-stream', timeoutMs: 30 * 60 * 1000,
        });
        if (r.status !== 201) throw new Error('agent upload failed: ' + r.status);
    }

    // -> a fetch Response (404 when there is no such file)
    get(d, name) {
        return this.call(d, 'GET', '/files/' + fileKey(name), { timeoutMs: 30 * 60 * 1000 });
    }

    async clip(d, names) {
        const r = await this.call(d, 'POST', '/clip', { body: JSON.stringify({ names }), type: 'application/json' });
        return r.ok ? !!(await r.json()).clipboard : false;
    }

    // Scoped browser bridge on the computer's agent sidecar (POST /browser/tabs|open|read).
    // Returns { status, body } without throwing on 4xx/502 so the caller can audit and forward.
    async browser(d, action, payload, { timeoutMs = 15000 } = {}) {
        if (!['tabs', 'open', 'read'].includes(action)) throw new Error('invalid browser action');
        const r = await this.fetchImpl(this.base(d) + '/browser/' + action, {
            method: 'POST',
            body: JSON.stringify(payload || {}),
            signal: AbortSignal.timeout(timeoutMs),
            headers: {
                authorization: 'Bearer ' + agentToken(this.secret, d.id),
                'content-type': 'application/json',
            },
        });
        let body = {};
        try { body = await r.json(); } catch { body = { error: 'bad_agent_response' }; }
        return { status: r.status, body };
    }
}

module.exports = { AgentFiles };
