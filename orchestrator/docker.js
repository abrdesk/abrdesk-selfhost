// Sends plan() steps to the Docker Engine API (unix socket), and starts, stops and removes
// a desktop's resources. It only ever touches resources labelled udesk.managed=orchestrator
// for that desktop, so it cannot be turned against the other containers on the host.
const fs = require('fs');
const net = require('net');
const path = require('path');
const T = require('./templates');
const { DEFAULT_OS_USER, validOsUser } = require('../web/desktops');

const API = 'http://docker/v1.43';

// Why Docker left a computer down when it started them itself (a reboot): the firewall was not on
// yet, or the egress container whose network it shares was not up
const DOWN_AT_BOOT = new RegExp(T.FIREWALL_MARK + '|join network');
const marked = (c) => ((c.HostConfig && c.HostConfig.Mounts) || []).some((m) => m.Source === T.FIREWALL_MARK);

// A homeStep only links, copies the image's few files and changes owners
const HOME_STEP_MS = 10 * 60000;

// The DNS servers Docker asks from inside a computer's network (it writes them in every
// container's resolv.conf since version 26). One in host(...) is asked from the host itself.
function resolversOf(text) {
    const m = /^# ExtServers: \[(.*)\]$/m.exec(text);
    return m ? m[1].split(' ').filter((a) => net.isIPv4(a)) : [];
}

class Docker {
    // request(method, path, body) -> { status, json }; copy(from, to); injectable for tests
    constructor({ socket = '/var/run/docker.sock', request, copy } = {}) {
        // A folder of one container into another, by Docker itself, as a stream (it can take long)
        this.copy = copy || (async (from, to) => {
            const fail = async (r) => { throw new Error('copy: ' + ((await r.json().catch(() => null)) || {}).message); };
            const r = await fetch(API + from, { unix: socket, timeout: false });
            if (!r.ok) await fail(r);
            let end = Buffer.alloc(0);
            const body = r.body.pipeThrough(new TransformStream({
                transform(chunk, out) { end = Buffer.concat([end, chunk.subarray(-1024)]).subarray(-1024); out.enqueue(chunk); },
            }));
            const w = await fetch(API + to, { method: 'PUT', unix: socket, timeout: false, headers: { 'Content-Type': 'application/x-tar' }, body, duplex: 'half' });
            if (!w.ok) await fail(w);
            // A whole tar ends in 1024 zeros
            if (end.length < 1024 || end.some((b) => b)) throw new Error('copy: it broke off');
        });
        this.request = request || (async (method, p, body) => {
            const r = await fetch(API + p, {
                method, unix: socket,
                headers: body ? { 'Content-Type': 'application/json' } : {},
                body: body ? JSON.stringify(body) : undefined,
            });
            const text = await r.text();
            let json = null;
            try { json = text ? JSON.parse(text) : null; } catch (e) { json = { message: text }; }
            return { status: r.status, json };
        });
    }

    async call(method, p, body, ok = []) {
        const { status, json } = await this.request(method, p, body);
        if (status >= 400 && !ok.includes(status)) {
            if (json && String(json.message).includes(T.FIREWALL_MARK)) throw new Error('the firewall is not on, so no computer starts: see `docker compose logs firewall`');
            const err = new Error(`docker ${method} ${p.split('?')[0]}: ${status} ${(json && json.message) || ''}`.trim());
            err.status = status;
            throw err;
        }
        return { status, json };
    }

    // The desktop's own container, if it is ours
    async inspect(name, id) {
        const { status, json } = await this.call('GET', `/containers/${name}/json`, null, [404]);
        if (status === 404) return null;
        const l = (json.Config && json.Config.Labels) || {};
        if (l['udesk.managed'] !== 'orchestrator' || l['udesk.desktop'] !== id) throw new Error(`${name} is not managed by the orchestrator`);
        return json;
    }

    // Build and start (an existing piece is kept: create is safe to retry)
    async create(d, cfg) {
        if (d.kind === 'plasma' && !(await this.inspect(T.names(d.id).desktop, d.id))) await this.home(d.id, T.homeStep(d.id, cfg));
        for (const step of T.plan(d, cfg)) {
            if (step.op === 'network') await this.call('POST', '/networks/create', step.body, [409]);
            else if (step.op === 'container') {
                await this.call('POST', `/containers/create?name=${step.name}`, step.body, [409]);
                await this.inspect(step.name, d.id);
                await this.call('POST', `/containers/${step.name}/start`, null, [304]);
            } else if (step.op === 'connect') {
                // 403/409: already connected
                await this.call('POST', `/networks/${step.network}/connect`, { Container: step.container }, [403, 409]);
            }
        }
        return this.status(d.id);
    }

    // One run of a homeStep (templates.js): waits for its end, throws when it failed. fill: what to do
    // with the container before it starts
    async home(id, { name, body }, fill) {
        const drop = async () => { if (await this.inspect(name, id)) await this.call('DELETE', `/containers/${name}?force=true`, null, [404]); };
        await drop();
        await this.call('POST', `/containers/create?name=${name}`, body);
        try {
            if (fill) await fill(name);
            await this.call('POST', `/containers/${name}/start`, null, [304]);
            let state;
            for (const end = Date.now() + HOME_STEP_MS; (state = (await this.inspect(name, id)).State).Running;) {
                if (Date.now() > end) throw new Error("the computer's files could not be made ready in time");
                await new Promise((r) => setTimeout(r, 200));
            }
            if (state.ExitCode !== 0) {
                const { json } = await this.call('GET', `/containers/${name}/logs?stderr=1&tail=5`, null, [404, 500]);
                throw new Error(`the computer's files could not be made ready: ${String((json && json.message) || '').replace(/[^\x20-\x7e]+/g, ' ').trim().slice(0, 300) || 'exit ' + state.ExitCode}`);
            }
        } finally { await drop(); }
    }

    // A container made before the whole home folder was kept (templates.js MOVE_HOME): what is only
    // in it goes to the server's disk before the container is removed
    async moveHome(id, cfg) {
        const n = T.names(id), c = await this.inspect(n.desktop, id);
        if (!c) return;
        const mark = c.Config.Labels[T.USER_LABEL], user = validOsUser(mark) ? mark : DEFAULT_OS_USER;
        if (((c.HostConfig && c.HostConfig.Binds) || []).some((b) => b.split(':')[1] === `/home/${user}`)) return;
        await this.call('POST', `/containers/${n.desktop}/stop?t=10`, null, [304]);
        // One still at work from before a restart of this service must not see its files go
        const { name } = T.homeStep(id, cfg);
        if (await this.inspect(name, id)) await this.call('DELETE', `/containers/${name}?force=true`, null, [404]);
        const part = path.join(cfg.dataRoot, id, 'home.part');
        fs.rmSync(part, { recursive: true, force: true });
        fs.mkdirSync(part, { recursive: true });
        try {
            await this.home(id, T.homeStep(id, cfg, user), (to) =>
                this.copy(`/containers/${n.desktop}/archive?path=/home/${user}`, `/containers/${to}/archive?path=/files/home.part`));
        } catch (e) {
            // A half copy must not keep the server's disk full (the helper is gone by now)
            if (!(await this.inspect(name, id))) fs.rmSync(part, { recursive: true, force: true });
            throw e;
        }
    }

    async start(id) {
        const n = T.names(id);
        const desktop = await this.inspect(n.desktop, id);
        if (!desktop) throw new Error('no such desktop');
        if (!marked(desktop)) throw new Error('this computer was made by an older version, without the firewall: start it with its record');
        if (await this.inspect(n.egress, id)) await this.call('POST', `/containers/${n.egress}/start`, null, [304]);
        await this.call('POST', `/containers/${n.desktop}/start`, null, [304]);
        return this.status(id);
    }

    async stop(id) {
        const n = T.names(id);
        for (const name of [n.desktop, n.egress]) {
            if (await this.inspect(name, id)) await this.call('POST', `/containers/${name}/stop?t=10`, null, [304]);
        }
        return this.status(id);
    }

    // What Docker does not put back by itself; server.js calls this every few seconds:
    // - the computers it could not start after a reboot (DOWN_AT_BOOT; one its owner turned off
    //   has no such error)
    // - guacd's places in the computers' networks, lost when guacd is made again
    // busy: computers with a request under way (left alone, and held while this works on one)
    async repair(guacd, busy = new Set()) {
        const list = async (what, filters) => (await this.call('GET', `/${what}?filters=${encodeURIComponent(JSON.stringify(filters))}`)).json;
        const each = async (items, work) => {
            for (const { Labels: l } of items) {
                const id = l['udesk.desktop'];
                if (!T.ID_RE.test(String(id)) || busy.has(id)) continue;
                busy.add(id);
                try { await work(id); } catch (e) { console.warn('orchestrator: repair', id, e.message); } finally { busy.delete(id); }
            }
        };
        const ours = 'udesk.managed=orchestrator';
        await each(await list('containers/json', { label: [ours, 'udesk.role=desktop'], status: ['exited'] }), async (id) => {
            const c = await this.inspect(T.names(id).desktop, id);
            if (c && !c.State.Running && DOWN_AT_BOOT.test(c.State.Error || '')) await this.start(id);
        });
        const { status, json } = await this.call('GET', `/containers/${guacd}/json`, null, [404]);
        if (status === 404) return;
        const has = (json.NetworkSettings && json.NetworkSettings.Networks) || {};
        await each((await list('networks', { label: [ours] })).filter((n) => !has[n.Name]), async (id) => {
            await this.call('POST', `/networks/${T.names(id).network}/connect`, { Container: guacd }, [403, 404, 409]);
        });
    }

    // Containers, network, and (data: true) the desktop's files under dataRoot
    async remove(id, { guacd, dataRoot, data = false } = {}) {
        const n = T.names(id);
        for (const name of [n.desktop, n.egress, `udesk-h-${id}`]) {
            if (await this.inspect(name, id)) await this.call('DELETE', `/containers/${name}?force=true`, null, [404]);
        }
        if (guacd) await this.call('POST', `/networks/${n.network}/disconnect`, { Container: guacd, Force: true }, [403, 404, 409]);
        await this.call('DELETE', `/networks/${n.network}`, null, [404]);
        if (data && dataRoot) {
            const dir = path.join(dataRoot, id);
            if (path.dirname(dir) !== path.resolve(dataRoot)) throw new Error('bad data path');
            fs.rmSync(dir, { recursive: true, force: true });
        }
        return { state: 'removed' };
    }

    // Rebuild with new settings (another proxy): containers and network go, files stay
    async recreate(d, cfg) {
        if (d.kind === 'plasma') await this.moveHome(d.id, cfg);
        await this.remove(d.id, { guacd: cfg.guacd, data: false });
        return this.create(d, cfg);
    }

    // Reinstall the system (owner 2026-11-13): keep = rebuilt, files stay; reset = the data
    // folder goes too, then it is built empty (as a first create)
    async reinstall(d, cfg, { keep }) {
        // Every stop and start makes the system new and keeps the home folder, so "keep my files" has
        // nothing to add here
        if (keep) throw new Error('keeping files is possible only on the cluster backend: here only a reset');
        if (!cfg.dataRoot) throw new Error('no data folder set: a reset cannot be made');
        await this.remove(d.id, { guacd: cfg.guacd, dataRoot: cfg.dataRoot, data: true });
        return this.create(d, cfg);
    }

    // state: running | stopped | missing; ready: running and its health check passed
    // (containers without a health check are ready when running)
    // The memory notice is for k3s computers (kube.js); here nothing is measured
    async memory() { return { used: null, limit: null }; }
    // Disk use (kube.js disk): not measured here
    async disk() { return { used: null, at: null, limit: null }; }
    // Pod health (kube.js health): not measured here
    async health() { return { phase: null, ready: null, notReadySeconds: null, restartCount: null, waitingReason: null, lastTerminated: null, failed: null }; }

    async status(id) {
        const c = await this.inspect(T.names(id).desktop, id);
        if (!c) return { state: 'missing', ready: false };
        const running = !!(c.State && c.State.Running);
        const health = c.State && c.State.Health && c.State.Health.Status;
        // user: the computer's own user, from the container's label (templates.js USER_LABEL);
        // a container made before the label runs an image whose user is `udesk`
        const mark = ((c.Config && c.Config.Labels) || {})[T.USER_LABEL];
        return { state: running ? 'running' : 'stopped', ready: running && (!health || health === 'healthy'), user: validOsUser(mark) ? mark : DEFAULT_OS_USER };
    }
}

module.exports = { Docker, resolversOf };
