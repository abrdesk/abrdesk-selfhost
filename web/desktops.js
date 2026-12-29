// Desktops the dashboard manages (docs/SPEC.md 8.1): what may be created, how status may
// move, and what the page may see. Storage is in store.js; creating the containers is
// the orchestrator's (8.3). Pure functions, no I/O.

const crypto = require('crypto');
const A = require('./addons');

// Packages (docs/SPEC.md 9.2 D3): 4, 8 or 16 GB memory and 20, 40 or 50 GB disk (owner,
// 2026-11-07); other sizes through support, priced separately. Windows keeps its own 64 GB image.
const TIERS = {
    standard: { cpus: 2, memoryGb: 4, diskGb: 20 },
    pro: { cpus: 4, memoryGb: 8, diskGb: 40 },
    max: { cpus: 8, memoryGb: 16, diskGb: 50 },
};
// A package by its name, or null. Never an inherited property: "constructor" is no package, and
// its price would not be a number (security review 2026-12-27, M2)
const tierOf = (name) => (typeof name === 'string' && Object.hasOwn(TIERS, name) ? TIERS[name] : null);
// Limits of a custom configuration (docs/PLAN-open-source.md D9): whole numbers
const LIMITS = { vcpus: [1, 8], ramGb: [4, 16], diskGb: [20, 200] };

// A configuration inside the limits, else why not. Windows and Android need 8 GB or more.
function validateConfig(c, kind = 'plasma') {
    const { vcpus, ramGb, diskGb } = c || {};
    for (const [k, v] of [['vcpus', vcpus], ['ramGb', ramGb], ['diskGb', diskGb]]) {
        const [lo, hi] = LIMITS[k];
        if (!Number.isInteger(v) || v < lo || v > hi) throw new Error(`${k} must be a whole number from ${lo} to ${hi}`);
    }
    if (vcpus > ramGb) throw new Error('vcpus: at most one per GB of memory');
    if ((MIN_MEMORY_GB[kind] || 0) > ramGb) throw new Error(`${KIND_NAME[kind]} needs ${MIN_MEMORY_GB[kind]} GB or more`);
    return { vcpus, ramGb, diskGb };
}

// What a computer really gets: its own configuration when it has one (vcpus, ram_gb,
// disk_gb in the store; vcpus, ramGb, diskGb in a build request), else its package
function resourcesOf(d) {
    // The AI coding box has one size, whatever its record says (BOX_RESOURCES below)
    if (d.kind === BOX_KIND) return { ...BOX_RESOURCES };
    const v = d.vcpus, r = d.ram_gb ?? d.ramGb, k = d.disk_gb ?? d.diskGb;
    if (v != null && r != null && k != null) return { cpus: v, memoryGb: r, diskGb: k };
    const t = tierOf(d.tier);
    return t ? { cpus: t.cpus, memoryGb: t.memoryGb, diskGb: t.diskGb } : null;
}

// Where a failed configuration change goes back to: the old memory and cores; the disk
// never shrinks (the volume already grew and cannot go back). null = the package itself.
function configRollback({ prev, after, hadConfig, tier }) {
    const disk = Math.max(prev.diskGb, after.diskGb);
    const pkg = resourcesOf({ tier });
    const plain = !hadConfig && prev.cpus === pkg.cpus && prev.memoryGb === pkg.memoryGb && disk === pkg.diskGb;
    return plain ? null : { vcpus: prev.cpus, ramGb: prev.memoryGb, diskGb: disk };
}

// Containers the orchestrator can build. A person's own computer is kind 'home' (below):
// never in KINDS, so the cloud create path and the orchestrator (both check validateNew)
// refuse it.
const KINDS = ['plasma', 'windows', 'android', 'box'];

// The AI coding box (docs/PLAN-ai-box.md, task A2): T3 Code with Claude Code and Codex, no
// desktop. One size (2 cores, 4 GB, 20 GB), billed by the month only, never stopped for
// being idle. Its name is its web address: box-<name>.<domain> (BOX_URL_TEMPLATE), one DNS
// level under the domain, because the edge's certificate covers only *.<domain> (checked
// 2026-11-15: test.box.abrdesk.com failed TLS, box-test.abrdesk.com did not). So the name is
// one DNS label with "box-" in front: lowercase letters, digits and "-".
// Staging's boxes are on the same domain, as box-<name>-stg.abrdesk.com (owner, 2026-11-15:
// never on example.com, the shared domain where USSO keeps every project's sign-in cookies). So a
// host must name one box on one gateway only:
//   - no name ends in "-stg", on any gateway: box-x-stg.abrdesk.com is staging's box "x", never
//     production's box "x-stg" (Traefik sends it to staging; docker-compose.yml);
//   - the name leaves room for "box-" and "-stg" in one 63-character label (55 characters).
// It is also the pod's hostname. A name is the box's for its life (no rename).
const BOX_KIND = 'box';
const BOX_PREFIX = 'box-';
const BOX_STAGING_SUFFIX = '-stg';
const BOX_NAME_MAX = 63 - BOX_PREFIX.length - BOX_STAGING_SUFFIX.length;
const BOX_NAME_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;
const BOX_RESOURCES = { cpus: 2, memoryGb: 4, diskGb: 20 };
const isBox = (d) => !!d && d.kind === BOX_KIND;
function validBoxName(name) {
    const n = String(name ?? '');
    if (n.length < 1 || n.length > BOX_NAME_MAX || !BOX_NAME_RE.test(n)) {
        throw new Error(`box name: 1-${BOX_NAME_MAX} lowercase letters, digits and "-", not starting or ending with "-"`);
    }
    if (/^code-[0-9a-f]{24}$/.test(n)) throw new Error('box name: this form is kept for the addresses of VS Code');
    if (n.endsWith(BOX_STAGING_SUFFIX)) throw new Error(`box name: may not end in "${BOX_STAGING_SUFFIX}" (that ending marks staging's box addresses)`);
    return n;
}
// BOX_URL_TEMPLATE: https://box-{name}.<domain> (production) or https://box-{name}-stg.<domain>
// (staging), the box's address as T3 Code's pairing link names it. The first DNS label is
// exactly box-{name} or box-{name}-stg, and the domain is <label>.<tld> (as abrdesk.com), so every
// valid name gives a valid host one level under the domain, which Cloudflare's certificate
// covers: box-{name}.stg.abrdesk.com (two levels) is refused. null: not set or not of this form
// (then boxes are not offered: create and pairing say so).
const DNS_LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const BOX_TEMPLATE_RE = new RegExp(`^https://box-\\{name\\}(?:-stg)?\\.${DNS_LABEL}\\.[a-z]{2,63}$`);
function boxUrlTemplate(t) {
    const v = String(t || '').trim();
    return BOX_TEMPLATE_RE.test(v) ? v : null;
}
const boxUrl = (template, name) => template.replace('{name}', validBoxName(name));
// Staging's form, https://box-{name}-stg.<domain>: under production's domain, by design
const isStagingBoxTemplate = (template) => !!boxUrlTemplate(template) && template.startsWith('https://box-{name}' + BOX_STAGING_SUFFIX + '.');
// Does a box address share the panel's parent domain, where USSO keeps the sign-in cookie
// (web/auth.js clearedCookies: app.abrdesk.com -> .abrdesk.com)? Then a box, which is code the
// customer controls, would receive visitors' sign-in cookies unless the edge strips them.
function boxSharesCookieDomain(template, appUrl) {
    const parent = (u) => { try { const h = new URL(u).hostname.split('.'); return h.length >= 2 ? h.slice(-2).join('.') : null; } catch (e) { return null; } };
    const a = parent(String(template || '').replace('{name}', 'x')), b = parent(appUrl);
    return !!a && a === b;
}

// A person's own computer, reached through link (docs/PLAN-home-computer.md 4.6). No tier,
// size, price or proxy; never seen by billing, capacity or the orchestrator (I11). Only the
// person who added it may see or open it (H3), at most 2 per workspace (H4). Its stored
// status is HOME_STATUS, outside STATUSES, so no status move applies; the live status comes
// from link (G2).
const HOME_KIND = 'home';
const HOME_STATUS = 'linked';
const HOME_PER_WORKSPACE = 5; // H4; link/limits.js DEVICES_PER_WORKSPACE says the same
const HOME_OS = ['windows', 'linux', 'macos', 'android'];
const HOME_PROTOCOLS = ['vnc'];
// link's device id (docs/home/PROTOCOL.md 2.1), checked by pattern only
const DEVICE_ID_RE = /^d_[A-Za-z0-9_-]{21}[AQgw]$/;
const isHome = (d) => !!d && d.kind === HOME_KIND;
// A cloud computer's screen (docs/cloud-own-screen.md): 'guacd' (the image tiles, the default and
// the fallback) or 'link' (the connector's own screen through link, the screen/1 viewer)
const SCREEN_PATHS = ['guacd', 'link'];
// The link screen is used only for a Linux cloud computer that link knows (a device, linked by
// the gateway's enrolment). Anything else keeps the guacd path. Home computers are not cloud ones.
const screenLinkOf = (d) => !!d && d.kind === 'plasma' && d.screen_path === 'link' && typeof d.link_device_id === 'string' && DEVICE_ID_RE.test(d.link_device_id);

function validateHome({ name, linkDeviceId, homeOs, homeProtocol = 'vnc' } = {}) {
    const n = validName(name);
    if (!DEVICE_ID_RE.test(String(linkDeviceId || ''))) throw new Error('bad link device id');
    if (!HOME_OS.includes(homeOs)) throw new Error(`system must be one of ${HOME_OS.join(', ')}`);
    if (!HOME_PROTOCOLS.includes(homeProtocol)) throw new Error(`protocol must be one of ${HOME_PROTOCOLS.join(', ')}`);
    return { name: n, linkDeviceId, homeOs, homeProtocol };
}
// Windows with the customer's own license (card 73, owner 2026-11-14): we sell the
// computer, not Windows. Microsoft's rules for an outsourced host that is not a Listed Provider:
// an Enterprise E3/E5 subscription may run on shared servers; VDA or a perpetual license only on
// hardware given to that customer alone. 'other': any other type, which we cannot run.
// No activation key is taken here (keeping one is a secret: the owner's decision).
const WINDOWS_LICENSE_TYPES = ['e3', 'e5', 'vda', 'perpetual', 'other'];
const WINDOWS_SHARED_OK = ['e3', 'e5'];
const WINDOWS_DEDICATED_ONLY = ['vda', 'perpetual'];
// {type, owned}: the declaration as sent by the panel, checked; a key is refused, never kept
function validateWindowsLicense(b = {}) {
    if (b.key != null || b.productKey != null) throw new Error('an activation key is not taken here; activate Windows yourself inside the computer');
    const type = String(b.type || '').toLowerCase();
    if (!WINDOWS_LICENSE_TYPES.includes(type)) throw new Error(`license type must be one of ${WINDOWS_LICENSE_TYPES.join(', ')}`);
    if (typeof b.owned !== 'boolean') throw new Error('owned must be true or false: do you own this license?');
    return { type, owned: b.owned };
}
// Why this declared license cannot run Windows on this hardware ('shared' or 'dedicated'), or null
function windowsLicenseError(lic, hardware = 'shared') {
    if (!lic) return 'Windows needs your own license: declare it first';
    if (!lic.owned) return 'Windows needs your own license: confirm the license is yours';
    if (WINDOWS_SHARED_OK.includes(lic.type)) return null;
    if (WINDOWS_DEDICATED_ONLY.includes(lic.type)) return hardware === 'dedicated' ? null : 'Windows with this license needs dedicated hardware, which is not offered yet';
    return 'Windows with this license cannot run here';
}

// Windows and Android need 8 GB or more (docs/SPEC.md 2.2)
const MIN_MEMORY_GB = { windows: 8, android: 8 };
const KIND_NAME = { windows: 'Windows', android: 'Android' };
// The version of a kind, in one place: Windows 10 or 11 (the dockur image's VERSION), Android 15
// (BlissOS). A Windows computer with no version (made before versions existed) is 11.
const VERSIONS = { windows: ['10', '11'], android: ['15'] };
const DEFAULT_VERSION = { windows: '11', android: '15' };
// The Windows names of the version (kept for the callers that use them)
const WINDOWS_VERSIONS = VERSIONS.windows;
const WINDOWS_DEFAULT_VERSION = DEFAULT_VERSION.windows;

// Where a computer's screen is: guacd speaks RDP to Windows and Linux, VNC to Android (the VM's
// own VNC server, deploy-side: kube-templates.js android)
function screenOf(d) {
    return d.kind === 'android' ? { protocol: 'vnc', port: 5900 } : { protocol: 'rdp', port: 3389 };
}

const STATUSES = ['creating', 'running', 'stopped', 'error'];
const MOVES = {
    // stopped: its first payment did not go through on our side (kept, not built), or a stop during its build
    creating: ['running', 'error', 'stopped'],
    running: ['stopped', 'error'],
    stopped: ['running', 'error'],
    error: ['running', 'stopped'],
};
const canMove = (from, to) => (MOVES[from] || []).includes(to);

// socks5://user:pass@host:port or http://... (what desktop/egress accepts)
const PROXY_RE = /^(socks5h?|http):\/\/(?:[^@\s/]+@)?([^@\s/:]+):(\d{1,5})\/?$/;

function validName(name) {
    const n = String(name || '').trim();
    if (!n || n.length > 60) throw new Error('name: 1-60 characters');
    return n;
}

// A residential IP's country: ISO 3166 alpha-2 (US, DE, ...)
function validCountry(c) {
    const v = String(c || '').trim().toUpperCase();
    if (!/^[A-Z]{2}$/.test(v)) throw new Error('country: two letters, like US or DE');
    return v;
}

function validProxy(proxy) {
    const p = String(proxy || '').trim();
    const m = PROXY_RE.exec(p);
    if (!m || +m[3] < 1 || +m[3] > 65535) throw new Error('proxy must be socks5://user:pass@host:port or http://...');
    return { url: p, host: `${m[2]}:${m[3]}` };
}

// How a computer is billed (docs/SPEC.md 9.2 D15): prepaid by the month, or by the hour
const BILLINGS = ['monthly', 'hourly'];

function validateNew({ name, kind = 'plasma', tier = 'standard', proxy = null, vcpus = null, ramGb = null, diskGb = null, billing = 'monthly', addons = [], addonMemoryGb = 0, version = null } = {}) {
    if (!BILLINGS.includes(billing)) throw new Error(`billing must be one of ${BILLINGS.join(', ')}`);
    if (!KINDS.includes(kind)) throw new Error(`kind must be one of ${KINDS.join(', ')}`);
    const n = kind === BOX_KIND ? validBoxName(name) : validName(name);
    if (!tierOf(tier)) throw new Error(`tier must be one of ${Object.keys(TIERS).join(', ')}`);
    const sizes = [vcpus, ramGb, diskGb].filter((v) => v != null).length;
    if (kind === BOX_KIND) {
        // Never stopped for being idle: an hourly computer is (web/hourly.js IDLE_MS)
        if (billing !== 'monthly') throw new Error('box: billed by the month only');
        if (tier !== 'standard' || sizes !== 0) throw new Error('box: one size only (2 cores, 4 GB, 20 GB)');
        if (!Array.isArray(addons) || addons.length || addonMemoryGb !== 0) throw new Error('box: no add-ons');
    }
    if (sizes !== 0 && sizes !== 3) throw new Error('vcpus, ramGb and diskGb go together: give all three, or none');
    const custom = sizes === 3;
    const cfg = custom ? validateConfig({ vcpus, ramGb, diskGb }, kind) : null;
    if (!custom && tierOf(tier).memoryGb < (MIN_MEMORY_GB[kind] || 0)) throw new Error(`${KIND_NAME[kind]} needs ${MIN_MEMORY_GB[kind]} GB or more (tier pro or above)`);
    const p = proxy && String(proxy).trim() ? validProxy(proxy).url : null;
    // With an own size the package means nothing: stored as standard, so a later package reset cannot hand out a bigger one
    // Add-ons the computer has from the start (the orchestrator's list; the gateway's switch sets them later)
    if (!Array.isArray(addons)) throw new Error('addons must be a list');
    for (const id of addons) {
        A.requireAddon(id);
        if (!A.addonFits(id, kind)) throw new Error(`add-on ${id} is not for ${kind} computers`);
    }
    // Memory the paid add-ons take on top of the package (the orchestrator's limit; 0..8 GB)
    if (!Number.isInteger(addonMemoryGb) || addonMemoryGb < 0 || addonMemoryGb > 8) throw new Error('addonMemoryGb must be a whole number from 0 to 8');
    // Windows 10 or 11 for Windows, 15 for Android (none given: the default)
    if (version != null && !VERSIONS[kind]) throw new Error('version is only for Windows and Android computers');
    if (version != null && !VERSIONS[kind].includes(String(version))) throw new Error(`version must be one of ${VERSIONS[kind].join(', ')}`);
    const kindVersion = VERSIONS[kind] ? { version: version == null ? DEFAULT_VERSION[kind] : String(version) } : {};
    return { name: n, kind, tier: custom ? 'standard' : tier, proxy: p, billing, addons, addonMemoryGb, ...kindVersion, ...(cfg || {}) };
}

// For the page: never the proxy itself. An IP from the stock shows its country; a proxy
// set by hand shows only that there is one (country null). Without its own IP, the
// country of the shared line it goes out from (owner, 2026-11-01: the page said the
// server's country while the computer went out from London); null before it is built.
function publicView(d) {
    return {
        id: d.id, name: d.name, kind: d.kind, tier: d.tier, status: d.status, createdAt: d.created_at,
        resources: resourcesOf(d),   // what it really has: its own configuration, else its package
        ...(VERSIONS[d.kind] ? { version: d.version || DEFAULT_VERSION[d.kind] } : {}),   // Windows 10 or 11, Android 15
        ip: d.proxy ? { country: d.ip_country || null } : null,
        shared: !d.proxy && d.shared_line ? { country: d.shared_country || null } : null,
    };
}

// A desktop's sign-in password: derived, never stored, so the gateway (which connects)
// and the orchestrator (which sets it) agree without passing it around
function desktopPassword(secret, id) {
    if (!secret || Buffer.byteLength(secret) < 32) throw new Error('desktop secret must be 32+ bytes');
    return crypto.createHmac('sha256', secret).update('desktop-password:' + id).digest('base64url').slice(0, 24);
}

// The token of a computer's agent (desktop/agent: its Files panel side), derived like the
// password: the orchestrator puts it in the computer's Secret, the gateway computes it
function agentToken(secret, id) {
    if (!secret || Buffer.byteLength(secret) < 32) throw new Error('desktop secret must be 32+ bytes');
    return crypto.createHmac('sha256', secret).update('agent-token:' + id).digest('base64url');
}

// The user of a Linux computer (its RDP sign-in and its home folder /home/<user>). It is the
// image's (desktop/plasma: `abrdesk`; images built before 2026-11-16: `udesk`), so the
// orchestrator is told it beside the image (PLASMA_USER), marks each computer with it and
// answers it in the computer's state; the gateway keeps it per computer (desktops.os_user).
// A computer with no mark or no stored user was built before the rename: `udesk`. Windows is
// always `udesk`: its user is in the shared base disk (deploy/k3s/windows-base).
const DEFAULT_OS_USER = 'udesk';
const OS_USER_RE = /^[a-z][a-z0-9-]{0,31}$/;
const validOsUser = (v) => typeof v === 'string' && OS_USER_RE.test(v);
// The user of a stored computer (a desktops row): what the orchestrator last said, else `udesk`
const osUserOf = (d) => (d && d.kind === 'plasma' && validOsUser(d.os_user) ? d.os_user : DEFAULT_OS_USER);

// Docker names of a desktop's resources (the orchestrator builds them, the gateway connects)
const ID_RE = /^[A-Za-z0-9_-]{16,32}$/;
function names(id) {
    if (!ID_RE.test(String(id || ''))) throw new Error('bad desktop id');
    return { network: `udesk-dnet-${id}`, desktop: `udesk-d-${id}`, egress: `udesk-e-${id}` };
}

// k3s names (docs/SPEC.md 9.2 D14): a namespace per workspace, a DNS-safe name per desktop
// (ids may hold capitals and "_", which Kubernetes names may not)
const shortHash = (s) => crypto.createHash('sha256').update(String(s)).digest('hex').slice(0, 16);
function kubeNames(d) {
    names(d.id);
    const ns = 'uws-' + shortHash(d.workspace_id || 'owner');
    const name = 'd-' + shortHash(d.id);
    return { ns, name, host: `${name}.${ns}.svc.cluster.local` };
}

// Where guacd reaches the desktop's RDP. Docker: behind a proxy (its own line or a shared
// one) the egress owns the network. k3s: the desktop's Service (the egress shares the
// pod's network).
function rdpHost(d, backend = 'docker') {
    if (backend === 'k8s') return kubeNames(d).host;
    const n = names(d.id);
    return d.proxy || d.shared_line ? n.egress : n.desktop;
}

// What to do when a build ends (2026-11-01: a computer stopped during its build came back
// on). cur: the record now (null: deleted); stopWanted: a stop was asked during the build.
// 'stop': turn it off now; 'running': mark it running; 'keep': leave it as it is.
function afterBuild(cur) {
    if (!cur) return 'keep';
    if (cur.stopWanted || cur.status === 'stopped') return 'stop';
    if (cur.status === 'creating') return 'running';
    return 'keep';
}

// The computer's memory is nearly full (used / limit >= 90%): Chrome tabs and programs
// get killed at the limit, so the screen and the dashboard warn first
const MEMORY_HIGH = 0.9;
function memoryHigh(used, limit) {
    return typeof used === 'number' && typeof limit === 'number' && limit > 0 && used / limit >= MEMORY_HIGH;
}

// A bigger package for a computer (owner 2026-11-03): only up, only to a known package.
// null = fine, else why not.
function upgradeError(from, to) {
    if (!tierOf(to)) return 'unknown package';
    if (to === from) return 'already on this package';
    if (tierOf(to).memoryGb <= (tierOf(from) || { memoryGb: 0 }).memoryGb) return 'a smaller package is not offered; only bigger';
    return null;
}

// Room on the server for a computer's extra memory: what the server really has free
// (MemAvailable; other services share this server, so the cluster's own count is not
// enough), keeping a reserve for everything else
const SERVER_RESERVE_BYTES = 4 * 1024 ** 3;
function fitsOnServer(extraBytes, availableBytes) {
    return typeof availableBytes === 'number' && availableBytes - extraBytes >= SERVER_RESERVE_BYTES;
}

module.exports = { VERSIONS, DEFAULT_VERSION, KIND_NAME, screenOf, WINDOWS_VERSIONS, WINDOWS_DEFAULT_VERSION, BOX_KIND, BOX_PREFIX, BOX_STAGING_SUFFIX, BOX_NAME_MAX, BOX_RESOURCES, isBox, validBoxName, boxUrlTemplate, boxUrl, isStagingBoxTemplate, boxSharesCookieDomain, WINDOWS_LICENSE_TYPES, validateWindowsLicense, windowsLicenseError, BILLINGS, HOME_KIND, HOME_STATUS, HOME_PER_WORKSPACE, HOME_OS, DEVICE_ID_RE, isHome, SCREEN_PATHS, screenLinkOf, validateHome, configRollback, LIMITS, validateConfig, resourcesOf, upgradeError, fitsOnServer, SERVER_RESERVE_BYTES, memoryHigh, afterBuild, TIERS, tierOf, KINDS, STATUSES, MIN_MEMORY_GB, canMove, validName, validCountry, validProxy, validateNew, publicView, desktopPassword, agentToken, names, kubeNames, rdpHost, ID_RE, DEFAULT_OS_USER, OS_USER_RE, validOsUser, osUserOf };
