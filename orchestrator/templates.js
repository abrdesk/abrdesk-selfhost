// What the orchestrator builds for a desktop (docs/SPEC.md 8.3): fixed templates only.
// A desktop record in, Docker Engine API requests out; no image, mount, port or flag can
// come from the request. Pure functions: docker.js sends what plan() returns.
const crypto = require('crypto');
const { TIERS, resourcesOf, desktopPassword, names, rdpHost, ID_RE, DEFAULT_OS_USER, validOsUser } = require('../web/desktops');
const { HOME_INIT, REAL_DIRS } = require('./kube-templates');

const labels = (id, role) => ({ 'udesk.desktop': id, 'udesk.role': role, 'udesk.managed': 'orchestrator' });

// The Linux computer's user is the image's (kube-templates.js: `abrdesk` in desktop/plasma now,
// `udesk` in images built before 2026-11-16), so it comes with the image from configuration
// (cfg.plasmaUser, PLASMA_USER; unset: udesk). The container carries it as a label
// (USER_LABEL): docker.js answers it in the computer's state, for the gateway's RDP sign-in.
const USER_LABEL = 'udesk.user';
function plasmaUser(cfg) {
    const u = cfg.plasmaUser === undefined ? DEFAULT_OS_USER : cfg.plasmaUser;
    if (!validOsUser(u)) throw new Error('PLASMA_USER must be a Linux user name (a-z, 0-9, "-"; a letter first; 32 at most)');
    return u;
}

// The firewall (deploy/selfhost/firewall): its rules are for every bridge named abrd-*, and this
// file says that they are on. It is in the host's memory (/run), so a reboot clears it; Docker
// refuses to start a container whose bind source is missing. So no computer runs before the
// rules are on, whoever starts it (docker.js repair starts them then).
const FIREWALL_MARK = '/run/abrdesk/firewall-on';
const bridgeName = (id) => 'abrd-' + crypto.createHash('sha256').update(id).digest('hex').slice(0, 10);     // 15 at most

// The computer's system-call filter: Docker's own (seccomp-docker-default.json, unchanged from
// github.com/moby/profiles seccomp/v0.3.0, Apache-2.0) and one rule more. Chrome's sandbox makes a
// user namespace of its own (clone, unshare); Codex's sandbox (bubblewrap) also mounts inside
// one. Docker's filter refuses these to a container without SYS_ADMIN, and this one has none:
// root in the computer still cannot mount (the kernel's own check), only inside such a namespace.
const SECCOMP = require('./seccomp-docker-default.json');
const DESKTOP_SECCOMP = 'seccomp=' + JSON.stringify({
    ...SECCOMP,
    syscalls: [...SECCOMP.syscalls, { names: ['clone', 'unshare', 'mount', 'umount2', 'pivot_root'], action: 'SCMP_ACT_ALLOW', comment: 'the sandboxes of Chrome and Codex' }],
});

// Per-template container settings
const TEMPLATES = {
    plasma(d, cfg, n) {
        const tier = resourcesOf(d);
        const dir = `${cfg.hostDataRoot}/${d.id}`;
        const user = plasmaUser(cfg);
        const home = `/home/${user}`;
        return {
            Image: cfg.plasmaImage,
            Env: ['TZ=' + (cfg.desktopTz || 'Asia/Tehran'), 'UDESK_PASSWORD=' + desktopPassword(cfg.desktopSecret, d.id), 'UDESK_VSCODE=' + ((d.addons || []).includes('vscode') ? 'on' : 'off')],
            Labels: { ...labels(d.id, 'desktop'), [USER_LABEL]: user },
            ...(d.proxy ? {} : { Hostname: `${user}-desktop` }),
            // Ready = RDP answers inside the container; the dashboard shows "ready" only then
            Healthcheck: { Test: ['CMD', 'bash', '-c', 'exec 3<>/dev/tcp/127.0.0.1/3389'], Interval: 3e9, Timeout: 2e9, Retries: 2, StartPeriod: 5e9 },
            HostConfig: {
                NetworkMode: d.proxy ? `container:${n.egress}` : n.network,
                NanoCpus: tier.cpus * 1e9,
                // The paid add-on's memory (VS Code, 1 GB) is part of the limit
                Memory: (tier.memoryGb + (d.addonMemoryGb || 0)) * 2 ** 30,
                // No swap: a desktop never pushes the shared host into swap (2026-10-25)
                MemorySwap: (tier.memoryGb + (d.addonMemoryGb || 0)) * 2 ** 30,
                ShmSize: 2 * 2 ** 30,
                PidsLimit: 4096,
                // No raw packets (they go around the egress container's firewall), no device files
                CapDrop: ['NET_RAW', 'MKNOD'],
                SecurityOpt: [DESKTOP_SECCOMP],
                RestartPolicy: { Name: 'unless-stopped' },
                Mounts: [{ Type: 'bind', Source: FIREWALL_MARK, Target: '/run/abrdesk-firewall', ReadOnly: true }],
                // The whole home folder is on the server's disk, as on k3s; homeStep fills it
                Binds: [`${dir}/home:${home}`],
            },
        };
    },
};

// Before 2026-12-28 only four folders of the home were on the server's disk; the rest was in the
// container and went with it. Before such a container is removed, docker.js moveHome has Docker copy
// its home folder to home.part/<user> (OLD), and this puts it in place. The customer is root in their
// computer: only the image of now runs here, never anything of theirs (review 2026-12-28).
// - any error stops it, and the container then stays; it can be run again after a stop at any line
// - the four folders, and a home/ that is there already (an earlier try; an older version that ran for
//   a while), are laid into the copy as links: no half-written file, no space; the newer of two wins
// - only when the copy is whole does it get its name, and only then do the older ones go
const MOVE_HOME = [
    'set -e',
    'cd "$FILES"',
    REAL_DIRS,
    'if [ ! -e home ] && [ -d home.old ]; then mv -T home.old home; fi',
    'rm -rf home.old',
    'if [ ! -d "$OLD" ] || [ -L "$OLD" ]; then echo "the computer has no home folder" >&2; exit 1; fi',
    'real_dirs "$OLD"',
    'lay() { mkdir -p "$2"; cp -alf --update "$1/." "$2/"; }',
    'for pair in chrome:.config/google-chrome downloads:Downloads workspace:workspace code-server:.local/share/code-server; do',
    '  if [ -d "${pair%%:*}" ]; then lay "${pair%%:*}" "$OLD/${pair#*:}"; fi',
    'done',
    'if [ -d home ]; then lay home "$OLD"; fi',
    'sync -f .',        // the container goes seconds later: a power cut must not find the copy only in memory
    'if [ -d home ]; then mv -T home home.old; fi',
    'mv -T "$OLD" home',
    'rm -rf home.old home.part chrome downloads workspace code-server',
].join('\n');

// A short-lived container that works on a computer's folder as root, before the computer runs:
// no network, and only the rights its file work needs (as the start container on k3s)
function homeStep(id, cfg, oldUser = null) {
    names(id);          // a bad id throws
    return {
        name: `udesk-h-${id}`,
        body: {
            Image: cfg.plasmaImage, User: '0:0', WorkingDir: '/', Cmd: [],
            // home/ is what the computer gets as its home folder: never a link
            Entrypoint: ['sh', '-c', oldUser ? MOVE_HOME : 'if [ -L "$FILES/home" ]; then rm -f "$FILES/home"; fi\n' + HOME_INIT],
            Env: ['FILES=/files', `SKEL=/home/${plasmaUser(cfg)}`, ...(oldUser ? [`OLD=home.part/${oldUser}`] : [])],
            Labels: labels(id, 'home'), Healthcheck: { Test: ['NONE'] },
            HostConfig: {
                NetworkMode: 'none', Binds: [`${cfg.hostDataRoot}/${id}:/files`], RestartPolicy: { Name: 'no' },
                CapDrop: ['ALL'], CapAdd: ['CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID'], SecurityOpt: ['no-new-privileges'],
                Memory: 512 * 2 ** 20, MemorySwap: 512 * 2 ** 20, PidsLimit: 64,
            },
        },
    };
}

// The steps that build a desktop, in order. Its own bridge network: desktops never share
// one, so they cannot reach each other; guacd is connected to each.
function plan(d, cfg) {
    if (!TEMPLATES[d.kind]) throw new Error(`kind ${d.kind} has no template yet`);
    if (!TIERS[d.tier]) throw new Error(`unknown tier ${d.tier}`);
    const n = names(d.id);
    const steps = [{
        op: 'network', name: n.network,
        body: {
            Name: n.network, Driver: 'bridge', EnableIPv6: false, Labels: labels(d.id, 'network'),
            Options: { 'com.docker.network.bridge.enable_icc': 'true', 'com.docker.network.bridge.name': bridgeName(d.id) },
        },
    }];
    if (d.proxy) {
        steps.push({
            op: 'container', name: n.egress,
            body: {
                Image: cfg.egressImage, Env: ['PROXY_URL=' + d.proxy], Labels: labels(d.id, 'egress'), Hostname: `${plasmaUser(cfg)}-desktop`,
                HostConfig: {
                    NetworkMode: n.network, CapAdd: ['NET_ADMIN'], RestartPolicy: { Name: 'unless-stopped' },
                    Memory: 256 * 2 ** 20, MemorySwap: 256 * 2 ** 20, NanoCpus: 1e9,
                    Devices: [{ PathOnHost: '/dev/net/tun', PathInContainer: '/dev/net/tun', CgroupPermissions: 'rwm' }],
                },
            },
        });
    }
    steps.push({ op: 'container', name: n.desktop, body: TEMPLATES[d.kind](d, cfg, n) });
    steps.push({ op: 'connect', network: n.network, container: cfg.guacd });
    return steps;
}

module.exports = { homeStep, MOVE_HOME, names, desktopPassword, rdpHost, plan, ID_RE, USER_LABEL, FIREWALL_MARK };
