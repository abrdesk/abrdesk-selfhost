// The orchestrator (docs/SPEC.md 8.3): the only service that builds desktops, on Docker or
// on k3s (ORCH_BACKEND, 9.2 D14). The gateway
// asks it, over the internal network with a shared token, to create, start, stop or remove
// a desktop from a fixed template. Nothing else: no listing of the host, no free-form
// containers. Not reachable from outside (no Traefik route).
//
// POST   /desktops            {id, kind, tier, proxy, workspace, vcpus?, ramGb?, diskGb?}  -> {state}
// POST   /desktops/:id/start [{kind, tier, proxy, workspace}] -> {state}  (with them: rebuilt from them)
// POST   /desktops/:id/stop -> {state}
// GET    /desktops/:id        -> {state, ready, user}  DELETE /desktops/:id?data=1 -> {state}
// Every {state} answer of a computer carries `user`: the user of the image it runs (PLASMA_USER
// when it was last built; `udesk` for one built before that setting, and for Windows)
// Calls by id take ?workspace= (k3s: the desktop's namespace; Docker ignores it)
// POST   /desktops/:id/recreate {kind, tier, proxy, workspace} -> {state}  (new proxy; files kept)
// POST   /desktops/:id/reinstall {kind, tier, proxy, workspace, keep: true|false} -> {state}  (keep: files stay and the
//        system changes kept on the disk (lasting root) are cleared; else the disk is reset)
// GET    /desktops/:id/health -> {phase, ready, notReadySeconds, restartCount, waitingReason,
//        lastTerminated, failed}  (k3s only; read only, for the gateway's alerts)
// GET    /desktops/:id/disk   -> {used, at, limit} bytes (k3s Linux computers; read only, for the disk alert)
// POST   /desktops/:id/pair {workspace, baseUrl, label} -> {pairUrl, expiresAt}  (k3s AI coding boxes:
//        a one-time T3 Code pairing link, made in the box's pod; never logged)
// A box (kind 'box') sends its name too: it is its hostname and must be one DNS label
const crypto = require('crypto');
const { Docker, resolversOf } = require('./docker');
const { Kube } = require('./kube');
const T = require('./templates');
const { validateNew, KIND_NAME, DEFAULT_OS_USER, validOsUser } = require('../web/desktops');
const { ANDROID_IMAGE } = require('./kube-templates');

function config(env = process.env) {
    const cfg = {
        token: env.ORCH_TOKEN || '',
        // Only during the move to a token per place (deploy/k3s/README.md, 3c): the shared token that
        // both places used before. Empty when the transition is over.
        previousToken: env.ORCH_TOKEN_PREVIOUS || '',
        desktopSecret: env.DESKTOP_SECRET || '',
        hostDataRoot: env.HOST_DATA_ROOT || '',
        dataRoot: env.DATA_ROOT || '/data/desktops',
        plasmaImage: env.PLASMA_IMAGE || 'udesk-plasma:dev',
        // The connector's rate control switch for cloud computers on the link screen (the env setting
        // of the connector's rc/min work); off unless set
        rcMin: env.ABRDESK_RC_MIN || null,
        // A Linux computer on its own screen (docs/cloud-own-screen.md): the own-screen image, the link server
        // its connector joins (ABRDESK_SERVER) and the host the approval expects (ABRDESK_EXPECT_HOST)
        plasmaOwnImage: env.PLASMA_OWN_SCREEN_IMAGE || '',
        connectServer: env.ABRDESK_SERVER || '',
        connectExpectHost: env.ABRDESK_EXPECT_HOST || '',
        // The user in that image (its RDP sign-in, its home folder /home/<user>): `abrdesk` in
        // desktop/plasma now, `udesk` in images built before 2026-11-16. Unset: udesk. Set it
        // with PLASMA_IMAGE, never one without the other (deploy/k3s/README.md 2a).
        plasmaUser: env.PLASMA_USER || DEFAULT_OS_USER,
        // The computers' time zone
        desktopTz: env.DESKTOP_TZ || '',
        egressImage: env.EGRESS_IMAGE || 'udesk-egress:dev',
        guacd: env.GUACD_CONTAINER || 'udesk-guacd',
        // The host's /run/abrdesk, shared with the firewall (self-host)
        firewallDir: env.FIREWALL_DIR || '',
        // docker (default) or k8s (docs/SPEC.md 9.2 D14)
        backend: env.ORCH_BACKEND || 'docker',
        windowsImage: env.WINDOWS_IMAGE || 'dockurr/windows:6.06',
        agentImage: env.AGENT_IMAGE || 'udesk-agent:dev',
        // The AI coding box (box/, docs/PLAN-ai-box.md): imported into k3s by deploy/release.sh
        boxImage: env.BOX_IMAGE || 'abrdesk-box:dev',
        // The read-only Windows base disk on the node (deploy/k3s/windows-base); unset: each
        // Windows computer installs itself (~20 min)
        windowsBase: env.WINDOWS_BASE || '',
        // Android (BlissOS 15): the qemux/qemu image pinned by digest, and its read-only base disk on the node
        // (deploy/k3s/android-base); unset: an Android computer is refused, it never installs or boots an ISO
        androidImage: env.ANDROID_IMAGE || ANDROID_IMAGE,
        androidBase: env.ANDROID_BASE || '',
        kube: { url: env.KUBE_API || '', tokenFile: env.KUBE_TOKEN_FILE || '', caFile: env.KUBE_CA_FILE || '' },
        // The cluster's pod range (Cilium cluster-pool on our server): a computer behind a proxy
        // keeps it off the tunnel, so its replies to guacd (another pod) stay direct
        podCidr: env.KUBE_POD_CIDR || '172.30.0.0/16',
        egressProxyPort: Number(env.EGRESS_PROXY_PORT) || null,
    };
    if (Buffer.byteLength(cfg.token) < 32) throw new Error('ORCH_TOKEN must be 32+ bytes');
    if (cfg.previousToken && Buffer.byteLength(cfg.previousToken) < 32) throw new Error('ORCH_TOKEN_PREVIOUS must be 32+ bytes');
    if (Buffer.byteLength(cfg.desktopSecret) < 32) throw new Error('DESKTOP_SECRET must be 32+ bytes');
    if (!validOsUser(cfg.plasmaUser)) throw new Error('PLASMA_USER must be a Linux user name (a-z, 0-9, "-"; a letter first; 32 at most)');
    if (!['docker', 'k8s'].includes(cfg.backend)) throw new Error('ORCH_BACKEND must be docker or k8s');
    if (cfg.backend === 'docker' && !cfg.hostDataRoot.startsWith('/')) throw new Error('HOST_DATA_ROOT must be an absolute host path');
    if (cfg.backend === 'k8s' && !(cfg.kube.url && cfg.kube.tokenFile)) throw new Error('ORCH_BACKEND=k8s needs KUBE_API and KUBE_TOKEN_FILE');
    return cfg;
}

// The request's bearer token must equal one of the accepted tokens (empty ones are not accepted)
function authorized(req, tokens) {
    const got = Buffer.from((req.headers.get('authorization') || '').replace(/^Bearer /, ''));
    return tokens.filter(Boolean).some((t) => {
        const want = Buffer.from(t);
        return got.length === want.length && crypto.timingSafeEqual(got, want);
    });
}

const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

// The workspace a desktop belongs to (k3s: its namespace); none in owner mode
function workspaceOf(body) {
    const w = body.workspace;
    if (w == null || w === '') return null;
    if (typeof w !== 'string' || w.length > 128) throw new Error('workspace must be a short string');
    return w;
}

// What this server really has free (/proc/meminfo; a container sees the host's), for the
// gateway's package-upgrade check: other services share the server, so the cluster's own
// count of free memory is not enough. Bytes; null when a line is missing.
function parseMeminfo(text) {
    const kb = (name) => { const m = new RegExp('^' + name + ':\\s+(\\d+) kB', 'm').exec(text); return m ? Number(m[1]) * 1024 : null; };
    return { memTotal: kb('MemTotal'), memAvailable: kb('MemAvailable') };
}

// One request at a time per desktop (a double click must not build it twice)
const busy = new Set();

// The record to build from a request's body. Only a box's name reaches the cluster (its
// hostname, checked as one DNS label by validateNew); a computer's name stays the gateway's.
const recordOf = (id, body) => ({
    id, workspace_id: workspaceOf(body), screen_path: body.screen_path === 'link' ? 'link' : 'guacd',
    ...validateNew({ name: body.kind === 'box' ? body.name : 'x', kind: body.kind, tier: body.tier, proxy: body.proxy, addons: body.addons ?? [], addonMemoryGb: body.addonMemoryGb ?? 0, vcpus: body.vcpus ?? null, ramGb: body.ramGb ?? null, diskGb: body.diskGb ?? null, version: body.version ?? null }),
});

// A pairing request: the box's https address (no path, query or fragment) and a device label
// that cannot be read as an option of the command
const PAIR_LABEL_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$/;
function pairRequest(body) {
    let u = null;
    try { u = new URL(String(body.baseUrl || '')); } catch (e) { u = null; }
    if (!u || u.protocol !== 'https:' || u.username || u.password || u.pathname !== '/' || u.search || u.hash || String(body.baseUrl).endsWith('/')) {
        throw new Error('pairing: baseUrl must be https://<host> and nothing more');
    }
    if (!PAIR_LABEL_RE.test(String(body.label || ''))) throw new Error('pairing: label must be 1-40 letters, digits, spaces, ".", "_" or "-"');
    return { baseUrl: body.baseUrl, label: body.label };
}

function handler(cfg, docker) {
    return async (req) => {
        if (!authorized(req, [cfg.token, cfg.previousToken])) return json(401, { error: 'unauthorized' });
        const url = new URL(req.url);
        // The gateway's request id (x-request-id), in this service's log lines of the request
        const rid = /^[A-Za-z0-9_-]{1,64}$/.test(req.headers.get('x-request-id') || '') ? req.headers.get('x-request-id') : null;
        if (url.pathname === '/capacity') {
            if (req.method !== 'GET') return json(405, { error: 'method not allowed' });
            let text = '';
            try { text = require('fs').readFileSync(cfg.meminfoPath || '/proc/meminfo', 'utf8'); } catch (e) { text = ''; }
            return json(200, parseMeminfo(text));
        }
        const m = /^\/desktops(?:\/([A-Za-z0-9_-]+))?(?:\/(start|stop|recreate|memory|health|disk|reinstall|pair|link-code))?$/.exec(url.pathname);
        if (!m) return json(404, { error: 'not found' });
        const [, id, action] = m;
        let key = id, acquired = false;
        try {
            if (req.method === 'POST' && !id) {
                const body = await req.json().catch(() => ({}));
                if (!T.ID_RE.test(String(body.id || ''))) return json(400, { error: 'bad id' });
                const d = recordOf(body.id, body);
                key = d.id;
                if (busy.has(key)) return json(409, { error: 'busy' });
                busy.add(key); acquired = true;
                return json(201, await docker.create(d, cfg));
            }
            if (!id || !T.ID_RE.test(id)) return json(400, { error: 'bad id' });
            const ws = workspaceOf({ workspace: url.searchParams.get('workspace') });
            if (req.method === 'GET' && !action) return json(200, await docker.status(id, ws));
            if (req.method === 'GET' && action === 'memory') return json(200, await docker.memory(id, ws));
            if (req.method === 'GET' && action === 'health') return json(200, await docker.health(id, ws));
            if (req.method === 'GET' && action === 'disk') return json(200, await docker.disk(id, ws));
            if (action === 'memory' || action === 'health' || action === 'disk') return json(405, { error: 'method not allowed' });
            if (busy.has(key)) return json(409, { error: 'busy' });
            busy.add(key); acquired = true;
            if (req.method === 'POST' && action === 'start') {
                // With the desktop's record: build it again from the current templates and
                // its current proxy, then run. A computer made before a template change (the
                // agent, 2026-10-30) or before shared lines existed (2026-10-30) gets them;
                // its files stay. Docker as k3s.
                const body = await req.json().catch(() => ({}));
                if (body.kind) {
                    const d = recordOf(id, body);
                    return json(200, await docker.recreate(d, cfg));
                }
                return json(200, await docker.start(id, ws));
            }
            // The one-time link code of a cloud computer (docs/cloud-own-screen.md, D2): POST {kind,..., code}
            // puts it in the computer's Secret; DELETE {kind,...} takes it out. Kubernetes only.
            if (action === 'link-code') {
                if (cfg.backend !== 'k8s') return json(501, { error: 'link code: kubernetes only' });
                const body = await req.json().catch(() => ({}));
                const d = recordOf(id, body);
                if (req.method === 'POST') {
                    if (typeof body.code !== 'string') return json(400, { error: 'bad link code' });
                    await docker.setLinkCode(d, cfg, body.code);
                    return json(200, { state: 'pending' });
                }
                if (req.method === 'DELETE') {
                    await docker.setLinkCode(d, cfg, null);
                    return json(200, { state: 'dropped' });
                }
                return json(405, { error: 'method not allowed' });
            }
            if (req.method === 'POST' && action === 'stop') return json(200, await docker.stop(id, ws));
            if (req.method === 'POST' && action === 'pair') {
                const body = await req.json().catch(() => ({}));
                const p = pairRequest(body);
                if (typeof docker.pair !== 'function') return json(400, { error: 'pairing: boxes are only on the cluster backend' });
                // The link is a password: never cached, never logged (errors carry no output of T3 Code)
                const out = await docker.pair(id, workspaceOf(body), p);
                return new Response(JSON.stringify(out), { status: 200, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
            }
            if (req.method === 'POST' && action === 'reinstall') {
                // Reinstall (owner 2026-11-13): keep true = the same files, false = the disk is reset
                const body = await req.json().catch(() => ({}));
                if (typeof body.keep !== 'boolean') return json(400, { error: 'keep must be true or false' });
                const d = recordOf(id, body);
                if (body.keep && (d.kind === 'windows' || d.kind === 'android')) return json(400, { error: `${KIND_NAME[d.kind]} keeps its files on its own disk: it can only be reset` });
                if (body.keep && cfg.backend !== 'k8s') return json(400, { error: 'keeping files is possible only on the cluster backend: here only a reset' });
                return json(200, await docker.reinstall(d, cfg, { keep: body.keep }));
            }
            if (req.method === 'POST' && action === 'recreate') {
                const body = await req.json().catch(() => ({}));
                const d = recordOf(id, body);
                return json(200, await docker.recreate(d, cfg));
            }
            if (req.method === 'DELETE' && !action) {
                return json(200, await docker.remove(id, { guacd: cfg.guacd, dataRoot: cfg.dataRoot, data: url.searchParams.get('data') === '1', workspace_id: ws }));
            }
            return json(405, { error: 'method not allowed' });
        } catch (e) {
            console.warn('orchestrator:', e.message, ...(rid ? ['requestId=' + rid] : []));
            return json(e.message.startsWith('box') || e.message.startsWith('pairing: baseUrl') || e.message.startsWith('pairing: label') || e.message.startsWith('kind') || e.message.startsWith('tier') || e.message.startsWith('proxy') || e.message.startsWith('Windows') || e.message.startsWith('Android') || e.message.startsWith('version') || e.message.startsWith('workspace') || e.message.startsWith('add-on') || e.message.startsWith('unknown add-on') || e.message.startsWith('addons') ? 400 : 500, { error: e.message });
        } finally {
            if (acquired) busy.delete(key);
        }
    };
}

if (require.main === module) {
    let cfg;
    try { cfg = config(); } catch (e) { console.error(e.message); process.exit(1); }
    const backend = cfg.backend === 'k8s' ? new Kube(cfg.kube) : new Docker();
    // No time limit on an answer (Bun's is 10 seconds): copying an older computer's files can take minutes
    const answer = handler(cfg, backend);
    Bun.serve({ port: Number(process.env.PORT || 4000), fetch: (req, server) => { server.timeout(req, 0); return answer(req); } });
    if (cfg.backend === 'docker') {
        // For the firewall (deploy/selfhost/firewall): the resolvers a computer may ask
        const fs = require('fs');
        if (cfg.firewallDir) fs.writeFileSync(cfg.firewallDir + '/dns', resolversOf(fs.readFileSync('/etc/resolv.conf', 'utf8')).join('\n') + '\n');
        const repair = () => backend.repair(cfg.guacd, busy).catch((e) => console.warn('orchestrator: repair:', e.message)).finally(() => setTimeout(repair, 10000));
        repair();
    }
    console.log('backend:', cfg.backend);
    console.log('udesk orchestrator listening on', process.env.PORT || 4000);
}

module.exports = { config, handler, parseMeminfo };
