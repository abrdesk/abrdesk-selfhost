// The k3s backend (docs/SPEC.md 9.2 D14): applies kube-templates.js objects through the
// Kubernetes API, with the same six calls as docker.js. It only ever touches objects
// labelled udesk.managed=orchestrator (and, for a desktop's own objects, its name), so it
// cannot be turned against the cluster's other workloads; the cluster enforces the same
// with a ValidatingAdmissionPolicy on the orchestrator's ServiceAccount.
const fs = require('fs');
const crypto = require('crypto');
const K = require('./kube-templates');
const { kubeNames, DEFAULT_OS_USER, validOsUser } = require('../web/desktops');

const MANAGER = 'udesk-orchestrator';
const API = {
    Namespace: ['/api/v1', 'namespaces', false],
    RoleBinding: ['/apis/rbac.authorization.k8s.io/v1', 'rolebindings', true],
    Secret: ['/api/v1', 'secrets', true],
    Service: ['/api/v1', 'services', true],
    PersistentVolumeClaim: ['/api/v1', 'persistentvolumeclaims', true],
    Deployment: ['/apis/apps/v1', 'deployments', true],
    CiliumNetworkPolicy: ['/apis/cilium.io/v2', 'ciliumnetworkpolicies', true],
};

function pathOf({ kind, metadata: { name, namespace } }) {
    const [base, plural, namespaced] = API[kind];
    return namespaced ? `${base}/namespaces/${namespace}/${plural}/${name}` : `${base}/${plural}/${name}`;
}

// The desktop's own objects, in the order they are removed
const OWN = ['Deployment', 'Service', 'Secret', 'PersistentVolumeClaim'];
// The pod's main container: a computer's desktop, or the AI coding box's T3 Code
const MAIN = ['desktop', 'box'];
const isMain = (c) => MAIN.includes(c.name);

// The AI coding box's pairing link (box/README.md "Pairing"): run in its container as these
// words, never through a shell. Only this command may be run in a pod (deploy/k3s/system.yaml,
// policy udesk-orchestrator-exec).
const PAIR_ARGV = ['t3', 'auth', 'pairing', 'create'];
const EXEC_TIMEOUT_MS = 30000;
const EXEC_MAX_BYTES = 64 * 1024;

// What a pod exec gave back (Kubernetes' channel protocol v4.channel.k8s.io: each WebSocket
// message is one channel byte and its data; 1 stdout, 2 stderr, 3 the final status as JSON).
// exitCode: 0 on Success, the code of a NonZeroExitCode, else null (no status: not a success).
function execResult(frames) {
    const parts = { 1: [], 2: [], 3: [] };
    for (const f of frames) {
        const b = f instanceof Uint8Array ? f : new Uint8Array(f);
        if (b.length && parts[b[0]]) parts[b[0]].push(Buffer.from(b.subarray(1)));
    }
    const text = (ch) => Buffer.concat(parts[ch]).toString('utf8');
    let exitCode = null;
    try {
        const st = JSON.parse(text(3) || 'null');
        if (st && st.status === 'Success') exitCode = 0;
        else if (st) {
            const c = ((st.details || {}).causes || []).find((x) => x.reason === 'ExitCode');
            exitCode = c && /^\d+$/.test(String(c.message)) ? Number(c.message) : 1;
        }
    } catch (e) { exitCode = null; }
    return { stdout: text(1), stderr: text(2), exitCode };
}

// A command in a pod's container, over the API server's WebSocket exec (no stdin, no terminal).
// The rights: get and create on pods/exec. What it prints is returned, never logged here.
function wsExec({ url, tokenFile, caFile }) {
    return (ns, pod, container, argv) => new Promise((resolve, reject) => {
        const q = new URLSearchParams({ container, stdout: 'true', stderr: 'true' });
        for (const a of argv) q.append('command', a);
        const ws = new WebSocket(`${url.replace(/\/+$/, '').replace(/^http/, 'ws')}/api/v1/namespaces/${ns}/pods/${pod}/exec?${q}`, {
            headers: { authorization: 'Bearer ' + fs.readFileSync(tokenFile, 'utf8').trim() },
            protocols: ['v4.channel.k8s.io'],
            tls: caFile ? { ca: fs.readFileSync(caFile, 'utf8') } : undefined,
        });
        ws.binaryType = 'arraybuffer';
        const frames = [];
        let size = 0, done = false;
        const end = (err) => {
            if (done) return;
            done = true; clearTimeout(timer);
            try { ws.close(); } catch (e) { /* closed already */ }
            if (err) reject(err); else resolve(execResult(frames));
        };
        const timer = setTimeout(() => end(new Error('exec timed out')), EXEC_TIMEOUT_MS);
        ws.onmessage = (e) => {
            if (typeof e.data === 'string') return;
            size += e.data.byteLength;
            if (size > EXEC_MAX_BYTES) return end(new Error('exec printed too much'));
            frames.push(new Uint8Array(e.data));
        };
        // The cause of a refused upgrade (403, 404) is not given to a WebSocket client
        ws.onerror = () => end(new Error('exec refused or cut off by the cluster'));
        ws.onclose = () => end(null);
    });
}

class Kube {
    // request(method, path, body, contentType) -> { status, json }; injectable for tests.
    // Real: the API server at `url`, the ServiceAccount token read from `tokenFile` on
    // every call (it rotates), the cluster CA from `caFile`.
    // goneWaitMs / pollMs: how long a reset waits for the old disk to go (pod shutdown), and how often it looks
    // exec(ns, pod, container, argv) -> { stdout, stderr, exitCode }; injectable for tests
    constructor({ url, tokenFile, caFile, request, exec, goneWaitMs = 180000, pollMs = 2000, sleep = (ms) => new Promise((r) => setTimeout(r, ms)) } = {}) {
        this.exec = exec || (url ? wsExec({ url, tokenFile, caFile }) : null);
        this.goneWaitMs = goneWaitMs;
        this.pollMs = pollMs;
        this.sleep = sleep;
        this.request = request || (async (method, p, body, type) => {
            const r = await fetch(url.replace(/\/+$/, '') + p, {
                method, signal: AbortSignal.timeout(30000),
                tls: caFile ? { ca: fs.readFileSync(caFile, 'utf8') } : undefined,
                headers: {
                    authorization: 'Bearer ' + fs.readFileSync(tokenFile, 'utf8').trim(),
                    accept: 'application/json',
                    ...(body ? { 'content-type': type || 'application/json' } : {}),
                },
                body: body ? JSON.stringify(body) : undefined,
            });
            const text = await r.text();
            let json = null;
            try { json = text ? JSON.parse(text) : null; } catch (e) { json = { message: text }; }
            return { status: r.status, json };
        });
    }

    async call(method, p, body, { ok = [], type } = {}) {
        const { status, json } = await this.request(method, p, body, type);
        if (status >= 400 && !ok.includes(status)) {
            const err = new Error(`k3s ${method} ${p.split('?')[0]}: ${status} ${(json && json.message) || ''}`.trim());
            err.status = status;
            throw err;
        }
        return { status, json };
    }

    // The object at `o`'s path, if any; throws when it exists but is not ours
    async existing(o, desktopName) {
        const { status, json } = await this.call('GET', pathOf(o), null, { ok: [404] });
        if (status === 404) return null;
        const l = (json.metadata && json.metadata.labels) || {};
        if (l['udesk.managed'] !== K.MANAGED || (desktopName && l['udesk.desktop'] !== desktopName)) {
            throw new Error(`${o.kind} ${o.metadata.name} is not managed by the orchestrator`);
        }
        return json;
    }

    // Create or update one object (server-side apply). Secrets are replaced whole, so a
    // removed proxy does not linger in them.
    async apply(o, desktopName) {
        const own = ['Namespace', 'RoleBinding', 'CiliumNetworkPolicy'].includes(o.kind) ? null : desktopName;
        const cur = await this.existing(o, own);
        if (o.kind === 'Secret') {
            if (cur) return this.call('PUT', pathOf(o), { ...o, metadata: { ...o.metadata, resourceVersion: cur.metadata.resourceVersion } });
            const [base, plural] = API.Secret;
            return this.call('POST', `${base}/namespaces/${o.metadata.namespace}/${plural}`, o);
        }
        return this.call('PATCH', `${pathOf(o)}?fieldManager=${MANAGER}&force=true`, o, { type: 'application/apply-patch+yaml' });
    }

    // Build (or update) and run; safe to retry. The mark of the last system reset (lasting
    // root, kube-templates.js SYSTEM_INIT) lives on the Deployment and goes into every apply
    // unchanged, so only a reinstall (a new mark) clears the system part of the disk.
    async create(d, cfg, { systemReset } = {}) {
        const n = kubeNames(d);
        // A new workspace: its namespace and the orchestrator's rights in it come first. Before
        // that, any read inside the namespace is refused (403), so nothing may be read yet.
        const first = K.manifests(d, cfg, { systemReset: '' }).filter((o) => o.kind === 'Namespace' || o.kind === 'RoleBinding');
        if (!(await this.existing(first.find((o) => o.kind === 'Namespace'), null))) {
            for (const o of first) await this.apply(o, n.name);
        }
        // A pending one-time link code stays in the Secret across a create or recreate (docs/cloud-own-screen.md, D2)
        const objects = K.manifests(d, cfg, { systemReset: systemReset || await this.systemReset(n), linkCode: await this.pendingLinkCode(n) });
        // A disk only grows: checked before anything is applied, so a refused size changes nothing
        await this.checkDiskGrows(objects.find((o) => o.kind === 'PersistentVolumeClaim'));
        for (const o of objects) await this.apply(o, n.name);
        return this.status(d.id, d.workspace_id);
    }

    // The one-time link code of a cloud computer's connector (docs/cloud-own-screen.md, D2): the
    // computer's Secret is applied with the code (code) or without it (null: the code is dropped).
    // Only the Secret changes; the code is not in the config hash, so the pod is not restarted.
    async setLinkCode(d, cfg, code) {
        const n = kubeNames(d);
        const objects = K.manifests(d, cfg, { systemReset: await this.systemReset(n), linkCode: code });
        return this.apply(objects.find((o) => o.kind === 'Secret'), n.name);
    }

    // The one-time link code the computer's Secret holds now (null: none). Read so that an apply
    // without a code (create, recreate, reinstall) puts the same code back; the Secret is replaced whole.
    async pendingLinkCode(n) {
        const cur = await this.existing({ kind: 'Secret', metadata: { name: n.name, namespace: n.ns } }, n.name);
        const v = cur && cur.data && cur.data[K.LINK_CODE_KEY];
        return v ? Buffer.from(v, 'base64').toString('utf8') : null;
    }

    // The mark the Deployment carries now; none (new computer, new disk, or not one of ours): ''
    async systemReset(n) {
        const cur = await this.existing({ kind: 'Deployment', metadata: { name: n.name, namespace: n.ns } }, n.name);
        const mark = cur && cur.metadata.annotations && cur.metadata.annotations[K.SYSTEM_RESET_NOTE];
        return typeof mark === 'string' && K.SYSTEM_RESET_RE.test(mark) ? mark : '';
    }

    // The claim's size is asked for again on every apply; a smaller one would cut off files
    // (the API server refuses it too, this says why in words)
    async checkDiskGrows(pvc) {
        const cur = await this.existing(pvc, pvc.metadata.name);
        if (!cur) return;
        const had = parseQuantity(cur.spec.resources.requests.storage);
        const want = parseQuantity(pvc.spec.resources.requests.storage);
        if (had != null && want != null && want < had) {
            throw new Error(`disk can only grow: it is ${had / 1024 ** 3} GB now, asked for ${want / 1024 ** 3} GB`);
        }
    }

    // Calls by id name the workspace too (the gateway sends it), so the orchestrator
    // never searches the cluster: it reads only inside its own namespaces
    deployment(id, workspace_id) {
        const n = kubeNames({ id, workspace_id });
        return { n, o: { kind: 'Deployment', metadata: { name: n.name, namespace: n.ns } } };
    }

    async scale(id, workspace_id, replicas) {
        const { n, o } = this.deployment(id, workspace_id);
        if (!(await this.existing(o, n.name))) throw new Error('no such desktop');
        await this.call('PATCH', pathOf(o), { spec: { replicas } }, { type: 'application/merge-patch+json' });
        return this.status(id, workspace_id);
    }

    start(id, workspace_id) { return this.scale(id, workspace_id, 1); }
    stop(id, workspace_id) { return this.scale(id, workspace_id, 0); }

    // Deployment, Service, Secret and (data: true) the disk with the files. The workspace
    // namespace stays: other computers may live there.
    async remove(id, { data = false, workspace_id = null } = {}) {
        const n = kubeNames({ id, workspace_id });
        for (const kind of OWN) {
            if (kind === 'PersistentVolumeClaim' && !data) continue;
            const o = { kind, metadata: { name: n.name, namespace: n.ns } };
            if (await this.existing(o, n.name)) await this.call('DELETE', pathOf(o), null, { ok: [404] });
        }
        return { state: 'removed' };
    }

    // New settings (another proxy): the same objects applied again; the Deployment's
    // Recreate strategy stops the old pod before the new one starts, the files stay
    recreate(d, cfg) { return this.create(d, cfg); }

    // Reinstall the system (owner 2026-11-13). keep: the same disk, applied again, so the
    // new pod starts from the templates and the current image; a new reset mark makes the
    // pod restart and clear the system changes kept on the disk (what apt installed), so the
    // system is the plain image again and the home folder stays. Not keep (reset): the disk
    // goes, and the new one is made only once the old one is gone (a disk in use by a pod
    // is deleted only after the pod is).
    async reinstall(d, cfg, { keep }) {
        if (keep) return this.create(d, cfg, { systemReset: crypto.randomBytes(8).toString('hex') });
        const n = kubeNames(d);
        await this.remove(d.id, { data: true, workspace_id: d.workspace_id });
        await this.waitGone({ kind: 'PersistentVolumeClaim', metadata: { name: n.name, namespace: n.ns } }, n.name);
        return this.create(d, cfg);
    }

    // Waits until the object is gone (404); a reset that never finishes fails and makes nothing
    async waitGone(o, desktopName) {
        const end = Date.now() + this.goneWaitMs;
        while (await this.existing(o, desktopName)) {
            if (Date.now() >= end) throw new Error('the old disk is still in use; try again in a minute');
            await this.sleep(this.pollMs);
        }
    }

    // Memory of the desktop container (owner 2026-11-02: Chrome crashed at the 4 GB
    // limit): used now (working set, from metrics-server; null when there is no running pod
    // or no metrics) and the limit from the Deployment, both in bytes. A failing metrics
    // service never fails the call: the notice it feeds is a help.
    async memory(id, workspace_id) {
        const { n, o } = this.deployment(id, workspace_id);
        const dep = await this.existing(o, n.name);
        if (!dep) throw new Error('no such desktop');
        const spec = ((((dep.spec || {}).template || {}).spec || {}).containers || []).find(isMain);
        const limit = parseQuantity(spec && spec.resources && spec.resources.limits && spec.resources.limits.memory);
        const sel = encodeURIComponent(`udesk.desktop=${n.name},udesk.role=desktop`);
        let used = null;
        try {
            const { status, json } = await this.request('GET', `/apis/metrics.k8s.io/v1beta1/namespaces/${n.ns}/pods?labelSelector=${sel}`);
            const c = status === 200 && json && json.items && json.items[0]
                && (json.items[0].containers || []).find(isMain);
            if (c) used = parseQuantity(c.usage && c.usage.memory);
        } catch (e) {
            used = null;
        }
        return { used, limit };
    }

    // Health of a computer's pods, for the gateway's alerts (read only). The newest live pod
    // is the one the Deployment runs now. Failed pods (evicted, rejected) stay in the cluster
    // for a long time, so the time of the newest failure says whether one is recent.
    // notReadySeconds: how long that pod has not been ready (0 when ready, null: no pod).
    async health(id, workspace_id, now = Date.now()) {
        const { n, o } = this.deployment(id, workspace_id);
        if (!(await this.existing(o, n.name))) throw new Error('no such desktop');
        const sel = encodeURIComponent(`udesk.desktop=${n.name},udesk.role=desktop`);
        const { json } = await this.call('GET', `/api/v1/namespaces/${n.ns}/pods?labelSelector=${sel}`);
        const pods = (json && json.items) || [];
        const phaseOf = (p) => (p.status || {}).phase;
        const created = (p) => Date.parse(p.metadata.creationTimestamp) || 0;
        const failed = pods.filter((p) => phaseOf(p) === 'Failed');
        const live = pods.filter((p) => phaseOf(p) !== 'Failed').sort((a, b) => created(b) - created(a));
        const p = live[0] || null;
        const st = (p && p.status) || {};
        const ready = ((st.conditions || []).find((c) => c.type === 'Ready')) || null;
        const isReady = !!ready && ready.status === 'True';
        const since = ready && Date.parse(ready.lastTransitionTime);
        const cs = (st.containerStatuses || []).find(isMain) || null;
        const term = cs && cs.lastState && cs.lastState.terminated;
        // A failure's time: its newest condition change, else its creation
        const failedAt = (f) => Math.max(created(f), ...((f.status.conditions || []).map((c) => Date.parse(c.lastTransitionTime) || 0)));
        const reasons = {};
        for (const f of failed) { const r = f.status.reason || 'Failed'; reasons[r] = (reasons[r] || 0) + 1; }
        const newest = failed.reduce((a, f) => (!a || failedAt(f) > failedAt(a) ? f : a), null);
        return {
            phase: phaseOf(p || {}) || null,
            ready: isReady,
            notReadySeconds: !p ? null : isReady ? 0 : since ? Math.max(0, Math.floor((now - since) / 1000)) : null,
            startedAt: st.startTime || null,
            restartCount: cs ? cs.restartCount : null,
            waitingReason: (cs && cs.state && cs.state.waiting && cs.state.waiting.reason) || null,
            lastTerminated: term ? { reason: term.reason || null, finishedAt: term.finishedAt || null } : null,
            failed: {
                count: failed.length,
                reasons,
                lastAt: newest ? new Date(failedAt(newest)).toISOString() : null,
                lastReason: newest ? newest.status.reason || 'Failed' : null,
            },
        };
    }

    // Disk use of a Linux computer, for the "disk nearly full" alert (card «سقف دیسک هر
    // کامپیوتر», 2026-11-14): the size is only asked of local-path, never enforced, so one
    // computer can fill the server's disk. The pod's `disk` container (kube-templates.js
    // DISK_WATCH) logs `abrdesk-disk: used=<bytes>` every few minutes; this reads its last
    // line with the kubelet's own time stamp (the customer cannot write that container's
    // log nor its time). limit: the disk's size from its claim. used/at: null when there is
    // no running pod or no reading yet; an unreadable log is an error. Read only.
    async disk(id, workspace_id) {
        const { n } = this.deployment(id, workspace_id);
        const pvc = { kind: 'PersistentVolumeClaim', metadata: { name: n.name, namespace: n.ns } };
        const claim = await this.existing(pvc, n.name);
        if (!claim) throw new Error('no such desktop');
        const limit = parseQuantity((((claim.spec || {}).resources || {}).requests || {}).storage);
        const sel = encodeURIComponent(`udesk.desktop=${n.name},udesk.role=desktop`);
        const { json } = await this.call('GET', `/api/v1/namespaces/${n.ns}/pods?labelSelector=${sel}`);
        const pod = ((json && json.items) || [])
            .filter((p) => (p.status || {}).phase === 'Running')
            .sort((a, b) => (Date.parse(b.metadata.creationTimestamp) || 0) - (Date.parse(a.metadata.creationTimestamp) || 0))[0];
        if (!pod) return { used: null, at: null, limit };
        // Not readable (no right, a pod made before the disk container): an error, so the
        // gateway counts it and the computer shows as not watched; never a silent "fine"
        const log = await this.call('GET', `/api/v1/namespaces/${n.ns}/pods/${pod.metadata.name}/log?container=disk&tailLines=5&timestamps=true`);
        // The log is plain text: the request helper gives it as { message: text }
        const text = log.json ? String(log.json.message || '') : '';
        const reading = parseDiskLog(text);
        return { ...reading, limit };
    }

    // A one-time pairing link of an AI coding box (docs/PLAN-ai-box.md, box/README.md): made by
    // T3 Code inside the box's newest ready pod, for baseUrl (the box's web address) and a device
    // label, valid 10 minutes. -> { pairUrl, expiresAt }. The link holds a token that is as good
    // as a password: it is returned, and no error or log line ever holds what T3 Code printed.
    // Only a box: a computer's pod is never exec'd into (its Deployment must have a box container).
    async pair(id, workspace_id, { baseUrl, label }) {
        const { n, o } = this.deployment(id, workspace_id);
        const dep = await this.existing(o, n.name);
        if (!dep) throw new Error('no such desktop');
        const spec = (((dep.spec || {}).template || {}).spec || {});
        if (!(spec.containers || []).some((c) => c.name === 'box')) throw new Error('pairing: not a box');
        if (!this.exec) throw new Error('pairing: no exec here');
        const sel = encodeURIComponent(`udesk.desktop=${n.name},udesk.role=desktop`);
        const { json } = await this.call('GET', `/api/v1/namespaces/${n.ns}/pods?labelSelector=${sel}`);
        const pod = ((json && json.items) || [])
            .filter((p) => (p.status || {}).phase === 'Running' && ((p.status || {}).containerStatuses || []).some((c) => c.name === 'box' && c.ready))
            .sort((a, b) => (Date.parse(b.metadata.creationTimestamp) || 0) - (Date.parse(a.metadata.creationTimestamp) || 0))[0];
        if (!pod) throw new Error('pairing: the box is not ready');
        const r = await this.exec(n.ns, pod.metadata.name, 'box', [...PAIR_ARGV, '--base-url', baseUrl, '--ttl', '10m', '--label', label, '--json']);
        if (r.exitCode !== 0) throw new Error(`pairing: T3 Code answered with exit ${r.exitCode}`);
        let out = null;
        try { out = JSON.parse(r.stdout); } catch (e) { out = null; }
        // The link must be the box's own address: pairUrl is <baseUrl>/pair#token=... (box/README.md)
        if (!out || typeof out.pairUrl !== 'string' || !out.pairUrl.startsWith(baseUrl.replace(/\/+$/, '') + '/')) {
            throw new Error('pairing: T3 Code gave no link for this address');
        }
        return { pairUrl: out.pairUrl, expiresAt: typeof out.expiresAt === 'string' ? out.expiresAt : null };
    }

    // state: running | stopped | missing; ready: a pod passed its readiness probe (RDP).
    // user: the computer's own user, as its Deployment was last applied (kube-templates.js
    // USER_NOTE): the gateway signs in over RDP with it. A computer applied before the mark
    // existed runs an image whose user is `udesk`. None for a box or a missing computer.
    async status(id, workspace_id) {
        const { n, o } = this.deployment(id, workspace_id);
        const dep = await this.existing(o, n.name);
        if (!dep) return { state: 'missing', ready: false };
        const user = userOfDeployment(dep);
        const who = { ...(user ? { user } : {}), ...androidFilesOf(dep) };
        if (!(dep.spec || {}).replicas) return { state: 'stopped', ready: false, ...who };
        return { state: 'running', ready: ((dep.status || {}).readyReplicas || 0) >= 1, ...who };
    }
}

// The user of a computer's Deployment: its mark; without one (applied before 2026-11-16, or
// a mark that is not a user name) `udesk`, the user of every image until then. A box: none.
function userOfDeployment(dep) {
    const spec = (((dep.spec || {}).template || {}).spec || {});
    if ((spec.containers || []).some((c) => c.name === 'box')) return null;
    const mark = ((dep.metadata || {}).annotations || {})[K.USER_NOTE];
    return validOsUser(mark) ? mark : DEFAULT_OS_USER;
}

// An Android computer's Deployment: can it take files from the browser (kube-templates.js
// FILES_NOTE, its agent over ADB)? One applied before 2026-12-12 cannot until it is applied again.
// Other kinds: nothing said.
function androidFilesOf(dep) {
    const labels = (((dep.spec || {}).template || {}).metadata || {}).labels || {};
    if (labels[K.KIND_LABEL] !== 'android') return {};
    return { androidFiles: ((dep.metadata || {}).annotations || {})[K.FILES_NOTE] === 'adb' };
}

// The newest `abrdesk-disk:` line of the disk container's log (with the kubelet's time
// stamps): { used, at } when it is a reading, else nulls
// Only the newest abrdesk-disk line counts: a failed run after a good one is no reading,
// never the older number shown as current (review 2026-11-15)
function parseDiskLog(text) {
    const last = String(text || '').split('\n').map((l) => l.trim()).filter((l) => / abrdesk-disk: /.test(l)).pop();
    const m = /^(\S+) abrdesk-disk: used=(\d+)$/.exec(last || '');
    return m && !Number.isNaN(Date.parse(m[1])) ? { used: Number(m[2]), at: new Date(Date.parse(m[1])).toISOString() } : { used: null, at: null };
}

// A Kubernetes quantity ("4Gi", "3275088Ki", "2G", "123456") in bytes; null if not one
const UNITS = { '': 1, Ki: 1024, Mi: 1024 ** 2, Gi: 1024 ** 3, Ti: 1024 ** 4, k: 1e3, M: 1e6, G: 1e9, T: 1e12 };
function parseQuantity(q) {
    const m = /^(\d+(?:\.\d+)?)(Ki|Mi|Gi|Ti|k|M|G|T)?$/.exec(String(q == null ? '' : q).trim());
    return m ? Math.round(Number(m[1]) * UNITS[m[2] || '']) : null;
}

module.exports = { Kube, pathOf, parseQuantity, parseDiskLog, execResult, wsExec, PAIR_ARGV, userOfDeployment };
