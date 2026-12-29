// An Android computer's folder for the Files panel (2026-12-12): the guest's Download folder, reached
// with `adb` inside the pod. qemux puts the VM on a bridge that only its pod has (dev "docker",
// 172.30.x.0/24, the guest at .2); the agent shares the pod's network, so it reaches the guest's
// adbd there. Behind a proxy qemux cannot make that bridge (the tunnel's routes cover every subnet it
// tries) and falls back to user-mode networking (passt): then the template has passt forward ADB on
// the pod's loopback only (127.0.0.1:5555). From outside the pod 5555 never reaches the guest
// (HOST_PORTS, PASST_OPTS in orchestrator/kube-templates.js), so this agent, behind the gateway's
// per-computer token, is the only way in. An upload is streamed to a hidden file of the pod's scratch folder, pushed, then
// removed; nothing is held in memory. adb is always run with an argument list, never a shell.
// adb's own server listens on a socket file of that scratch folder, never on a TCP port (5037), so
// nothing else in the pod or the guest can drive it (review, 2026-12-12). One transfer at a time, and
// no download bigger than maxBytes: the scratch folder is the node's disk.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');
const { pipeline } = require('stream/promises');

// The guest's address: the route of qemux's bridge in this network namespace (/proc/net/route,
// addresses in little-endian hex), its network + 2 (qemux's natGuestIP: <net>.2). null: no bridge yet
function guestFromRoutes(text, bridge = 'docker') {
    for (const line of String(text || '').split('\n').slice(1)) {
        const f = line.trim().split(/\s+/);
        if (f[0] !== bridge || !/^[0-9A-Fa-f]{8}$/.test(f[1] || '') || f[1] === '00000000') continue;
        const n = Buffer.from(f[1], 'hex').readUInt32LE(0) + 2;
        return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
    }
    return null;
}

// One run of adb: { code, out, err } (out and err cut at 1 MB); killed after timeoutMs
function runAdb(bin, args, { timeoutMs = 20000, env } = {}) {
    return new Promise((resolve) => {
        const p = spawn(bin, args, { env, stdio: ['ignore', 'pipe', 'pipe'] });
        let out = '', err = '';
        const cap = (s, c) => (s.length < 1e6 ? s + c : s);
        p.stdout.on('data', (c) => { out = cap(out, c); });
        p.stderr.on('data', (c) => { err = cap(err, c); });
        const timer = setTimeout(() => p.kill('SIGKILL'), timeoutMs);
        p.on('error', (e) => { clearTimeout(timer); resolve({ code: -1, out, err: e.message }); });
        p.on('close', (code) => { clearTimeout(timer); resolve({ code: code == null ? -1 : code, out, err }); });
    });
}

// A file name the guest gets as it is: no control characters (adb ls answers one per line)
const plainName = (name) => !!name && !/[\x00-\x1f\x7f]/.test(name);

class NotReady extends Error {}
class TooBig extends Error {}
class NotAFile extends Error {}
const TMP_PREFIX = '.udesk-up-';

function adbFolder({ remoteDir = '/sdcard/Download', port = 5555, tmpDir, adb = 'adb', serial = null, routes = '/proc/net/route', bridge = 'docker', run = runAdb, transferMs = 10 * 60 * 1000, maxBytes = 2 * 1024 ** 3 }) {
    if (!tmpDir) throw new Error('adb folder: a scratch folder is needed');
    // adb keeps its key, settings and log in the scratch folder, never the image; its server on a
    // socket file there (no TCP port); no mDNS
    const env = { ...process.env, HOME: tmpDir, TMPDIR: tmpDir, ADB_MDNS: '0', ADB_SERVER_SOCKET: `localfilesystem:${path.join(tmpDir, '.adb.sock')}` };
    // Copies a killed agent left behind
    for (const f of fs.readdirSync(tmpDir)) if (f.startsWith(TMP_PREFIX)) fs.rmSync(path.join(tmpDir, f), { force: true });
    // One transfer at a time (the next waits its turn): at most one copy in the scratch folder.
    // take() -> free(), which gives the turn to the next
    let turn = Promise.resolve();
    const take = () => {
        let free;
        const mine = new Promise((r) => { free = r; });
        const wait = turn;
        turn = turn.then(() => mine);
        return wait.then(() => free);
    };
    // The bridge's guest when there is one, else passt's forward on the pod's loopback
    const target = () => {
        if (serial) return serial;
        let text = '';
        try { text = fs.readFileSync(routes, 'utf8'); } catch (e) { text = ''; }
        return `${guestFromRoutes(text, bridge) || '127.0.0.1'}:${port}`;
    };
    // Connected (adb keeps the connection; asking again is cheap), else NotReady (still booting)
    const ready = async () => {
        const s = target();
        const r = await run(adb, ['connect', s], { env, timeoutMs: 10000 });
        if (r.code !== 0 || !/connected to/.test(r.out)) throw new NotReady('the Android computer does not answer yet');
        return s;
    };
    // adb on the guest; a guest adb still holds but that went away (restarted): dropped, "not ready"
    const on = async (s, args, opts = {}) => {
        const r = await run(adb, ['-s', s, ...args], { env, ...opts });
        // adb's own line about the device, never a file name in another error
        if (r.code !== 0 && /^(?:adb: )?(?:error: )?device (?:offline|unauthorized|'[^'\n]*' not found)\s*$/m.test(r.err)) {
            await run(adb, ['disconnect', s], { env, timeoutMs: 10000 });
            throw new NotReady('the Android computer does not answer yet');
        }
        return r;
    };
    // Every entry of the folder: [{ name, mode, size, mtime }]
    const entries = async (s) => {
        const r = await on(s, ['ls', remoteDir]);
        if (r.code !== 0) throw new Error('adb ls failed');
        const all = [];
        for (const line of r.out.split('\n')) {
            const m = /^([0-9a-f]{8}) ([0-9a-f]{8}) ([0-9a-f]{8}) (.+)$/.exec(line);
            if (m) all.push({ name: m[4], mode: parseInt(m[1], 16), size: parseInt(m[2], 16), mtime: new Date(parseInt(m[3], 16) * 1000) });
        }
        return all;
    };
    const regular = (e) => (e.mode & 0o170000) === 0o100000;
    const remote = (name) => `${remoteDir}/${name}`;
    const tmp = () => path.join(tmpDir, TMP_PREFIX + crypto.randomBytes(6).toString('hex'));

    return {
        plainName,
        // -> [{ name, size, mtime }], newest first, no hidden files, regular files only
        async list() {
            const all = await entries(await ready());
            return all.filter((e) => regular(e) && !e.name.startsWith('.'))
                .map(({ name, size, mtime }) => ({ name, size, mtime })).sort((a, b) => b.mtime - a.mtime);
        },
        // The upload (a readable stream) -> the guest's folder as `name`; NotAFile when a folder (or
        // anything but a file) has that name
        async put(body, name) {
            const free = await take();
            const file = tmp();
            try {
                const s = await ready();
                // pipeline closes the file on an abort too
                await pipeline(body, fs.createWriteStream(file, { mode: 0o600 }));
                if ((await entries(s)).some((e) => e.name === name && !regular(e))) throw new NotAFile(name);
                const r = await on(s, ['push', file, remote(name)], { timeoutMs: transferMs });
                if (r.code !== 0) throw new Error('adb push failed');
            } finally {
                fs.rmSync(file, { force: true });
                free();
            }
        },
        // -> { size, open, done } or null when there is no such file; open() reads the copy, done() removes it.
        // TooBig above maxBytes
        // The turn is kept until done(): the copy is the one in the scratch folder
        async get(name) {
            const free = await take();
            const file = tmp();
            let kept = false;
            try {
                const s = await ready();
                const f = (await entries(s)).find((e) => e.name === name && regular(e) && !e.name.startsWith('.'));
                if (!f) return null;
                if (f.size > maxBytes) throw new TooBig(name);
                const r = await on(s, ['pull', remote(name), file], { timeoutMs: transferMs });
                if (r.code !== 0) throw new Error('adb pull failed');
                const size = fs.statSync(file).size;
                kept = true;
                return { size, open: () => fs.createReadStream(file), done: () => { fs.rmSync(file, { force: true }); free(); } };
            } finally {
                if (!kept) { fs.rmSync(file, { force: true }); free(); }
            }
        },
    };
}

module.exports = { adbFolder, guestFromRoutes, runAdb, plainName, NotReady, TooBig, NotAFile };
