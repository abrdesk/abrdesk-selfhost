// What the orchestrator runs on k3s for a desktop (docs/SPEC.md 9.2 D14): fixed templates
// only, as templates.js for Docker. A desktop record in, Kubernetes objects out; no image,
// mount, port or flag can come from the request. Pure functions: kube.js applies them.
//
// A workspace = a namespace; a desktop = Secret + PVC + Service + Deployment (1 replica
// running, 0 stopped). Behind a proxy the egress is a sidecar in the same pod. No pod is
// privileged: /dev/kvm and /dev/net/tun come from the device plugin (squat.ai/*).
const crypto = require('crypto');
const { TIERS, MIN_MEMORY_GB, KIND_NAME, DEFAULT_VERSION, resourcesOf, validateConfig, desktopPassword, agentToken, kubeNames, isBox, validBoxName, DEFAULT_OS_USER, validOsUser } = require('../web/desktops');

const MANAGED = 'orchestrator';
// Where the orchestrator, guacd and the proxies run: ours, or the namespace of a self-host's Helm
// release (deploy/helm/abrdesk)
const SYSTEM_NAMESPACE = process.env.SYSTEM_NAMESPACE || 'udesk-system';
const GUACD = { namespace: SYSTEM_NAMESPACE, app: 'guacd' };
const FILES_PROXY = { namespace: SYSTEM_NAMESPACE, app: 'files-proxy' };
// A box's web address (docs/PLAN-ai-box.md A3): the gateway -> its relay -> box-proxy -> port
// 3773 (deploy/k3s/system.yaml; web/box-edge.js). box-proxy is the only way in to a box.
const BOX_PROXY = { namespace: SYSTEM_NAMESPACE, app: 'box-proxy' };
// The mark on a box's pod: the workspace policy leaves those pods to the boxes policy
const KIND_LABEL = 'udesk.kind';
const AGENT_PORT = 8090;
// The ports we open in a computer for ourselves, closed to the workspace's other computers
// (networkPolicies): VNC screens (5900 and its siblings), the Windows VM's console (8006; no
// password), the Files agent, VS Code (8443; no password)
const OUR_PORTS = [{ port: '5900', endPort: 5999 }, { port: '8006' }, { port: String(AGENT_PORT) }, { port: '8443' }];
// The node's disk each container may fill outside the computer's own disk (its written layer: /tmp,
// /root; its logs; the pod's emptyDirs count in the sum). The home folder and the system changes are
// on the claim and do not count. A pod over its limit is ended by the kubelet and started again.
// The requests are written out: without them Kubernetes would hold the whole limit for each pod.
const NODE_DISK = { computer: { limit: '10Gi', request: '256Mi' }, small: { limit: '256Mi', request: '16Mi' } };
const WINDOWS_DISK_GB = 64;
// BlissOS 15 (Android 15, FOSS): qemux/qemu 7.50 by its digest, the image the base disk was made
// with (deploy/k3s/android-base): the disk and firmware files follow this QEMU. Never latest.
const ANDROID_IMAGE = 'qemux/qemu:7.50@sha256:e7f6fda52503a546fd649670ba46e4bc23dc6dcef275bc3fac48877fbbc430df';
const ANDROID_DISK_GB = 32;
// The Linux computer's user (uid and gid 1000 in every Plasma image). Its name is the image's:
// `abrdesk` in desktop/plasma now, `udesk` in images built before 2026-11-16. The image is
// chosen by configuration (cfg.plasmaImage), apart from this code, so the name is too
// (cfg.plasmaUser, PLASMA_USER; unset: udesk, the image in use when it became a setting).
// Change the two together (deploy/k3s/README.md 2a). The home folder, the folder the image's
// defaults are copied from and the hostname come from it; every apply renders the image and
// the user together, so a computer never has one without the other. The Deployment carries
// the name (USER_NOTE): the gateway signs in over RDP with what the computer really runs
// (kube.js status), which stays the old name until the computer is applied again.
// Windows: the user is in the shared base disk (deploy/k3s/windows-base); renaming it needs a
// new base disk, so it stays `udesk`.
const USER_NOTE = 'udesk.user';                 // the Deployment's annotation that holds the name
// An Android computer's Deployment says it can take files from the browser ('adb': its agent pushes
// them over ADB inside the pod). One applied before 2026-12-12 has no agent and no mark: the gateway
// then offers no Files panel and says how to get it (turn the computer off and on once).
const FILES_NOTE = 'udesk.files';
// ADB in the guest (BlissOS: adbd listens on 5555 with no key, as there is no USB). Never forwarded
// to the guest from outside the pod (HOST_PORTS); only the agent reaches it, on the pod's own bridge.
const ADB_PORT = 5555;
const WINDOWS_USER = DEFAULT_OS_USER;
function plasmaUser(cfg) {
    const u = cfg.plasmaUser === undefined ? DEFAULT_OS_USER : cfg.plasmaUser;
    // It goes into paths and a shell script: only a plain Linux user name
    if (!validOsUser(u)) throw new Error('PLASMA_USER must be a Linux user name (a-z, 0-9, "-"; a letter first; 32 at most)');
    return u;
}
// The user a computer of this kind signs in as; none for a box (no desktop, no RDP)
const userOf = (d, cfg) => (d.kind === 'plasma' ? plasmaUser(cfg) : d.kind === 'windows' ? WINDOWS_USER : null);

// Labels carry the desktop's k3s name (an id may start with "-" or "_", which a label
// value may not); the id itself is an annotation
const labels = (n, role) => ({ 'udesk.managed': MANAGED, 'udesk.desktop': n.name, 'udesk.role': role });
const meta = (d, n, role) => ({ name: n.name, namespace: n.ns, labels: labels(n, role), annotations: { 'udesk.id': d.id } });
const fromSecret = (name, n, key) => ({ name, valueFrom: { secretKeyRef: { name: n.name, key } } });
const configHash = (o) => crypto.createHash('sha256').update(JSON.stringify(o)).digest('hex').slice(0, 16);
// Chrome's Memory Saver on, saving the most (owner 2026-11-02: tabs crashed at the
// computer's memory limit). A "recommended" policy: a user may turn it off in Chrome's
// settings. Given at start from the computer's Secret, so no image rebuild is needed.
const CHROME_POLICY = JSON.stringify({ HighEfficiencyModeEnabled: true, MemorySaverModeSavings: 2 });
// 'on' when the computer has the VS Code add-on (its record's addons), else 'off'
const vscodeOn = (d) => ((d.addons || []).includes('vscode') ? 'on' : 'off');
const ready = { tcpSocket: { port: 3389 }, periodSeconds: 3, timeoutSeconds: 2, failureThreshold: 2 };

// The computer's agent (desktop/agent): its folder for the Files panel at /files; on
// Windows also the guest agent socket, to set the computer's own password
function agent(cfg, n, { subPath, root = false, extraEnv = [], extraMounts = [], mount, securityContext }) {
    return {
        name: 'agent', image: cfg.agentImage, imagePullPolicy: 'IfNotPresent',
        env: [{ name: 'FILES_DIR', value: '/files' }, fromSecret('AGENT_TOKEN', n, 'agent-token'), ...extraEnv],
        ports: [{ name: 'agent', containerPort: AGENT_PORT }],
        resources: { limits: { cpu: '500m', memory: '128Mi' }, requests: { cpu: '10m', memory: '32Mi' } },
        securityContext: securityContext || (root ? { runAsUser: 0 } : { runAsUser: 1000, runAsGroup: 1000, allowPrivilegeEscalation: false }),
        volumeMounts: [mount || { name: 'files', mountPath: '/files', subPath }, ...extraMounts],
    };
}

// The start scripts below are root; the home folder is the customer's, and so is the system
// folder once the customer is root in the computer. Rule for all of them (security review,
// 2026-11-13): root never follows a link the customer can make. A link that takes root's
// chown to the system changes on the same disk makes the customer root.
//
// real_dirs <home>: where the image's own start (entrypoint.sh, as root: mkdir, chown,
// x11vnc's password file) and these scripts need a real folder, anything else (a link, a
// file) is moved aside to <name>.abrdesk-moved; nothing is deleted but a link that cannot
// be moved. Parents first, so each path is checked through real folders only. No customer
// process runs while a start script does.
const HOME_DIRS = ['.config', '.config/google-chrome', '.local', '.local/share', '.local/share/code-server', 'workspace', 'Downloads', '.vnc'];
const REAL_DIRS = [
    'real_dirs() {',
    `  for p in ${HOME_DIRS.join(' ')}; do`,
    '    if [ -L "$1/$p" ] || { [ -e "$1/$p" ] && [ ! -d "$1/$p" ]; }; then',
    '      mv -Tf "$1/$p" "$1/$p.abrdesk-moved" 2>/dev/null || mv -Tf "$1/$p" "$1/$p.abrdesk-moved.$$" 2>/dev/null || rm -rf "$1/$p"',
    '      echo "abrdesk-home: $p was not a folder: moved to $p.abrdesk-moved" >&2',
    '    fi',
    '  done',
    '  if [ -L "$1/.vnc/passwd" ] || { [ -e "$1/.vnc/passwd" ] && [ ! -f "$1/.vnc/passwd" ]; }; then rm -rf "$1/.vnc/passwd"; fi',
    '}',
].join('\n');

// The Linux computer's home folder, before the desktop starts (run as root; FILES: the disk,
// SKEL: the image's own home folder, /home/<its user>). Safe to run on every start:
// - an older disk kept four folders at the top: each moves to its place in home/, unless
//   that place already exists (then both stay; nothing is lost)
// - the image's home is copied in without overwriting (a new disk; new image defaults).
//   cp does not write through a link in the way; it then says so and the start goes on
// - nothing the customer can put in the home folder stops the start
const HOME_INIT = [
    'set -e',
    'cd "$FILES"',
    'mkdir -p home',
    REAL_DIRS,
    'real_dirs home',
    'for pair in chrome:.config/google-chrome downloads:Downloads workspace:workspace code-server:.local/share/code-server; do',
    '  src="${pair%%:*}"; dst="home/${pair#*:}"',
    '  if [ -d "$src" ] && [ ! -L "$src" ] && [ ! -e "$dst" ]; then mkdir -p "$(dirname "$dst")"; mv -T "$src" "$dst"; fi',
    'done',
    'cp -an "$SKEL/." home/ || echo "abrdesk-home: some of the image\'s defaults were not copied (a link or a file is in their place)" >&2',
    'for d in Downloads workspace .config .config/google-chrome .local .local/share .local/share/code-server; do',
    '  mkdir -p "home/$d" && chown -h 1000:1000 "home/$d" || echo "abrdesk-home: $d could not be made" >&2',
    'done',
    'chown -h 1000:1000 home',
].join('\n');

// Root that lasts (docs/PLAN-open-source.md 5.7, K11; card 14): what the customer changes in
// the system (apt install, settings in /etc) stays after a restart. The system folders are
// the image's, with the customer's changes laid over them (overlayfs) from the computer's own
// disk: system/upper/<folder>. Only changes are stored, so a new image's files still arrive;
// "reinstall, keep my files" clears them and the plain image is back.
// - SYSTEM_INIT (start container, root, no customer process yet) makes or clears the folders.
// - SYSTEM_MOUNT and SYSTEM_LAY (the desktop container, before the image's own entrypoint)
//   lay them over.
// Nothing in the image changes: an older image works the same.
const SYSTEM_DIRS = ['usr', 'etc', 'var', 'opt'];
const SYSTEM_PATH = '/mnt/abrdesk-system';
// Raise by one when a new image must not get the old system changes laid over it (say, a
// change of how they are stored). A new Debian release does it by itself (its code name).
const SYSTEM_EPOCH = 1;
const SYSTEM_RESET_RE = /^[A-Za-z0-9]{1,32}$/;
const SYSTEM_RESET_NOTE = 'udesk.system-reset';       // the Deployment's annotation that holds the mark
const REAL = 'real() { [ -d "$1" ] && [ ! -L "$1" ]; }';   // a folder, and not a link to one

// FILES: the disk; SYSTEM_RESET: the mark of the last "reinstall, keep my files" (empty:
// never); IMAGE_ROOT: only tests set it. Cleared when the mark is new, or when the image's
// base system is another one (then the names of the packages that went are left in the home
// folder: nothing goes without a word). An image whose system cannot be read clears nothing.
// - The marks are in .abrdesk/ at the top of the disk: the computer mounts only home/ and
//   system/, so root in it cannot reach them.
// - system/ is the customer's once the customer is root: whatever is there of the wrong kind
//   (a link, a file where a folder must be) is removed, never followed; the work folders
//   are made new at every start (a spoiled one makes overlayfs come up read-only).
// - Clearing is a rename first, so it is whole or not at all; a reset always ends with
//   new, real, empty folders.
// - If anything here fails, the start goes on without work folders: SYSTEM_LAY then leaves
//   the computer on the plain image and the log says OFF. A mark is written only when it
//   changes (a full disk does not stop a start).
const SYSTEM_INIT = [
    'cd "$FILES"',
    // The provisioner makes the top folder writable by all; the agent may come to see it
    // (a restarted agent follows a customer's Downloads link to "..", kubelet allows it)
    'chmod 0755 . || echo "abrdesk-system: the top folder of the disk could not be made 0755" >&2',
    'set +e',
    '( set -e',
    'R="${IMAGE_ROOT:-}"',
    REAL,
    'real .abrdesk || rm -rf .abrdesk; real system || rm -rf system',
    'mkdir -p .abrdesk system',
    'rm -rf system/gone system/work',
    'real system/upper || rm -rf system/upper',
    `for d in ${SYSTEM_DIRS.join(' ')}; do real "system/upper/$d" || rm -rf "system/upper/$d"; done`,
    'for m in base reset; do if [ -L ".abrdesk/$m" ] || [ ! -f ".abrdesk/$m" ]; then rm -rf ".abrdesk/$m"; fi; done',
    'code="$( (. "$R/etc/os-release" && echo "$VERSION_CODENAME") 2>/dev/null || true)"',
    'old="$(cat .abrdesk/base 2>/dev/null || true)"',
    'base="${code:+$code-$SYSTEM_EPOCH}"; base="${base:-$old}"',
    'why=',
    'if [ -n "$SYSTEM_RESET" ] && [ "$(cat .abrdesk/reset 2>/dev/null || true)" != "$SYSTEM_RESET" ]; then why=reset',
    'elif [ -n "$old" ] && [ "$old" != "$base" ]; then why=base; fi',
    'if [ -n "$why" ]; then',
    '  if [ "$why" = base ] && [ -f system/upper/var/lib/dpkg/status ]; then',
    // the list is made beside the marks, and put in the home folder as a new file (what was there under its name goes; never written through)
    '    ( names() { sed -n "s/^Package: //p" "$1" | sort -u; }',
    '      names system/upper/var/lib/dpkg/status > .abrdesk/had; names "$R/var/lib/dpkg/status" > .abrdesk/has',
    '      comm -23 .abrdesk/had .abrdesk/has > .abrdesk/went',
    '      if [ -s .abrdesk/went ] && real home; then',
    '        rm -rf home/abrdesk-removed-software.txt && cp .abrdesk/went home/abrdesk-removed-software.txt && chown -h 1000:1000 home/abrdesk-removed-software.txt',
    '      fi ) || true',
    '    rm -f .abrdesk/had .abrdesk/has .abrdesk/went',
    '  fi',
    '  if [ -e system/upper ]; then mv -T system/upper system/gone; fi',
    '  rm -rf system/gone',
    '  echo "abrdesk-system: cleared ($why)"',
    'fi',
    `for d in ${SYSTEM_DIRS.join(' ')}; do mkdir -p "system/upper/$d" "system/work/$d"; done`,
    'mark() { [ "$(cat ".abrdesk/$1" 2>/dev/null || true)" = "$2" ] && [ -f ".abrdesk/$1" ] || { printf %s "$2" > ".abrdesk/$1.new" && mv -f ".abrdesk/$1.new" ".abrdesk/$1"; }; }',
    'mark base "$base"; mark reset "$SYSTEM_RESET"',
    ')',
    'rc=$?; set -e',
    '[ "$rc" = 0 ] || { rm -rf system/work; echo "abrdesk-system: the start script failed: this run will be the plain image" >&2; }',
].join('\n');

// Laying the disk over the system needs the right to mount (SYS_ADMIN); the customer, who is
// root in the computer, must never hold it, and no file the customer can change may run
// while it is held. So the start is in two parts:
// - SYSTEM_MOUNT (the container's first process, still the plain image): moves aside what
//   in the home folder would take the image's root start through a link (real_dirs), starts
//   SYSTEM_LAY beside itself, then gives up SYS_ADMIN for good (bounding set: no process of
//   the computer can get it back over the pod's namespaces, not through sudo either; a user
//   namespace of its own still has every right inside it, see deploy/k3s/README.md 4a), waits for SYSTEM_LAY to end,
//   and only then runs the image's own start ("$@"). The wait is a pipe that both sides
//   open before SYS_ADMIN is given up and whose name is removed at once: later there is no
//   file name that a mount could cover. It ends when SYSTEM_LAY and its helper are gone.
// - SYSTEM_LAY (in a mount namespace of its own, where the system folders stay the image's,
//   so every tool it runs is the image's): waits until the first process has given up
//   SYS_ADMIN, then mounts into the computer's namespace (`mount -N`). Per folder: the
//   image's folder is held aside, the disk's changes are laid over it, and what the cluster
//   had mounted inside (DNS, hosts, Chrome's policy) is put back on top. It refuses, and
//   never follows: a link or a file where a folder of the disk must be; a mount that comes
//   up read-only (a spoiled work folder); a link on the way to a place where the cluster
//   mounts. All four or none: if one fails, the ones done are taken off and the computer
//   starts as the plain image (the changes stay on the disk; the pod's log says OFF).
// The mount options keep overlayfs to what stays valid when the image under it changes
// (kernel docs: index, metacopy, redirect_dir and xino off). In a user namespace the marks
// are user.* attributes (the tests; also `hostUsers: false` later: then raise SYSTEM_EPOCH).
// $1 image root ('' but in tests), $2 the system folder of the disk, $3 the first process.
const SYSTEM_LAY = [
    'R="$1"; S="$2"; P="$3"; N="/proc/$P/ns/mnt"; V="/proc/$P/root"; L="$R/run/abrdesk/lower"; laid=; n=0',
    // bit 21 of the bounding set is SYS_ADMIN
    'until b="$(sed -n "s/^CapBnd:[[:space:]]*//p" "/proc/$P/status")" && [ -n "$b" ] && [ "$(( 0x$b >> 21 & 1 ))" = 0 ]; do',
    '  n=$((n + 1)); [ "$n" -lt 200 ] || { echo "abrdesk-system: the first process still holds SYS_ADMIN" >&2; exit 1; }; sleep 0.05',
    'done',
    REAL,
    // $1 a real folder, $2 a path under it: no part of the path is a link
    'nolink() { cur="$1"; IFS=/; for c in $2; do cur="$cur/$c"; if [ -L "$cur" ]; then unset IFS; return 1; fi; done; unset IFS; }',
    'lay() {',
    '  real "$S/upper" && real "$S/work" || { echo "abrdesk-system: no system folder on the disk" >&2; return 1; }',
    '  o=index=off,metacopy=off,redirect_dir=off,xino=off',
    '  read -r m1 m2 m3 < /proc/self/uid_map; [ "$m1 $m2 $m3" = "0 0 4294967295" ] || o="$o,userxattr"',
    `  for d in ${SYSTEM_DIRS.join(' ')}; do`,
    '    real "$S/upper/$d" && real "$S/work/$d" || { echo "abrdesk-system: $d on the disk is not a folder" >&2; return 1; }',
    '    mkdir -p "$L/$d" && mount -i -N "$N" --rbind "$R/$d" "$L/$d" && mount -i -N "$N" --make-rprivate "$L/$d" || return 1',
    '    inside="$(cut -d" " -f5 "/proc/$P/mountinfo" | grep -F "$L/$d/" | while read -r mp; do case "$mp" in "$L/$d"/*) echo "$mp";; esac; done)"',
    '    mount -i -N "$N" -t overlay "abrdesk-$d" -o "lowerdir=$L/$d,upperdir=$S/upper/$d,workdir=$S/work/$d,$o" "$R/$d" || return 1',
    '    laid="$d $laid"',
    '    grep -qF " - overlay abrdesk-$d rw," "/proc/$P/mountinfo" || { echo "abrdesk-system: $d came up read-only (its work folder on the disk is spoiled)" >&2; return 1; }',
    '    for mp in $inside; do',
    '      to="$R/$d${mp#"$L/$d"}"',
    '      nolink "$V$R/$d" "${mp#"$L/$d/"}" || { echo "abrdesk-system: a link is on the way to $to, where the cluster mounts" >&2; return 1; }',
    '      if [ ! -e "$V$to" ]; then if [ -d "$V$mp" ]; then mkdir -p "$V$to"; else mkdir -p "$V${to%/*}" && : > "$V$to"; fi; fi',
    '      mount -i -N "$N" --bind "$mp" "$to" || return 1',
    '    done',
    '  done',
    '}',
    // Nothing of the computer runs yet, so a password-file lock kept from a stop in
    // mid-change is stale (it would stop the image's own start, which sets the password)
    'if lay; then ok=0; rm -f "$V$R/etc/passwd.lock" "$V$R/etc/shadow.lock" "$V$R/etc/group.lock" "$V$R/etc/gshadow.lock"; echo "abrdesk-system: on"',
    'else ok=1; for d in $laid; do umount -i -N "$N" -l "$R/$d"; done; fi',
    // the image's folders held aside are not left in the computer: nothing can change them under the mounts
    `for d in ${SYSTEM_DIRS.join(' ')}; do umount -i -N "$N" -l "$L/$d" 2>/dev/null; done`,
    'exit $ok',
].join('\n');

// $1: SYSTEM_LAY; the rest: what to run as the computer (the image's entrypoint)
const SYSTEM_OFF = 'abrdesk-system: OFF (this run is the plain image: changes to the system will not be kept; those already on the disk are untouched)';
// user: the image's user (plasmaUser), whose home folder the image's root start works in
const systemMount = (user) => [
    `lay="$1"; shift; R="\${IMAGE_ROOT:-}"; S="\${SYSTEM_DIR:-${SYSTEM_PATH}}"; F="$R/run/abrdesk/wait.$$"`,
    REAL_DIRS,
    `real_dirs "$R/home/${plasmaUser({ plasmaUser: user })}"`,
    'if mkdir -p "$R/run/abrdesk" && rm -rf "$F" && mkfifo "$F"; then',
    // the helper and SYSTEM_LAY hold the pipe's writing end (4); this process its reading end (3)
    `  { exec 4> "$F"; unshare -m sh -c "$lay" sh "$R" "$S" "$$" || echo "${SYSTEM_OFF}" >&2; } &`,
    '  exec 3< "$F"; rm -f "$F"',
    `else echo "${SYSTEM_OFF}" >&2; exec 3< /dev/null; fi`,
    // from here on: no SYS_ADMIN, and only shell built-ins until SYSTEM_LAY has ended
    'exec setpriv --bounding-set -sys_admin --inh-caps -sys_admin sh -c \'read r <&3; exec 3<&-; exec "$@"\' sh "$@"',
].join('\n');
const SYSTEM_MOUNT = systemMount(DEFAULT_OS_USER);

// What the Linux computer's container is given: the container runtime's usual set, written
// out (so a runtime default can never widen it) without MKNOD (no device files), plus
// SYS_ADMIN, which only the first moments of the start hold (SYSTEM_MOUNT above): root in the
// computer has the rest. sudo: SETUID, SETGID, AUDIT_WRITE. apt and dpkg: CHOWN,
// DAC_OVERRIDE, FOWNER, FSETID, SETFCAP, SYS_CHROOT, KILL. SETPCAP: giving up SYS_ADMIN.
// Chrome's sandbox needs none of them (it uses a user namespace, which the absent seccomp
// filter allows; checked on the image without SYS_ADMIN, 2026-11-13).
// No NET_RAW (security review 2026-11-13): a packet socket goes around the egress sidecar's
// firewall, the kill switch of a computer behind a proxy. ping works without it through
// PING_SYSCTL (the kernel's own ICMP sockets, open to every group of the pod).
const DESKTOP_CAPS = ['CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID', 'KILL', 'SETGID', 'SETUID', 'SETPCAP', 'SETFCAP', 'NET_BIND_SERVICE', 'SYS_CHROOT', 'AUDIT_WRITE', 'SYS_ADMIN'];
const PING_SYSCTL = { name: 'net.ipv4.ping_group_range', value: '0 2147483647' };     // one of Kubernetes' safe sysctls

// Kubernetes expands "$(NAME)" in a container's command and turns "$$" into "$" before the
// shell sees it. The scripts here are shell, written to run as they read: every "$" is
// doubled so Kubernetes gives back exactly the script. Without this, "$$" (the shell's own
// process number) reached SYSTEM_MOUNT as "$" and every computer started OFF (our server, 2026-11-14).
const withNodeDisk = (c) => {
    const d = ['desktop', 'box'].includes(c.name) ? NODE_DISK.computer : NODE_DISK.small;
    return { ...c, resources: {
        limits: { ...c.resources.limits, 'ephemeral-storage': d.limit },
        requests: { ...c.resources.requests, 'ephemeral-storage': d.request },
    } };
};
const literalCommand = (c) => (c.command ? { ...c, command: c.command.map((s) => s.replaceAll('$', '$$$$')) } : c);

// The disk's use, for the "disk nearly full" alert (kube.js disk): every 5 minutes, the
// bytes the whole disk takes (home and system changes), as one log line. Root that only
// reads: DAC_OVERRIDE (to see into the customer's closed folders) on a read-only mount and
// a read-only image; never DAC_READ_SEARCH (open_by_handle_at reaches the host's files).
// No customer process runs in this container; du never follows a link (-P) nor leaves
// the disk (-x). The lowest CPU and disk priority, so a disk of many small files slows nobody.
const DISK_WATCH_SECONDS = 300;
const DISK_WATCH = [
    // du's own memory and time are capped, so a huge tree ends in "no reading" (the alert
    // AbrdeskComputerDiskUnwatched), never in a killed container that takes the pod's
    // readiness (and the customer's RDP) with it
    // PID 1 of the container: TERM has no default action there, so a stop would wait the
    // pod's whole grace period without this trap (review 2026-11-15). Between scans the stop
    // is at once; during a scan the shell runs the trap when du ends (the pod's grace period
    // then ends it at the latest; the container only reads)
    "trap 'kill $! 2>/dev/null; exit 0' TERM INT",
    'io=; command -v ionice >/dev/null 2>&1 && io="ionice -c3"',
    'while :; do',
    // du that fails (a folder it could not read, its time or memory cap) may still print a
    // total of what it read: that part is never given as the whole disk
    '  if out=$( (ulimit -v 98304; timeout 240 nice -n 19 $io du -sxPB1 /files 2>/dev/null) ); then u=$(printf "%s" "$out" | cut -f1); else u=; fi',
    '  case "$u" in ""|*[!0-9]*) echo "abrdesk-disk: no reading" ;; *) echo "abrdesk-disk: used=$u" ;; esac',
    // in the background and waited on, so the trap runs at once
    `  sleep ${DISK_WATCH_SECONDS} & wait $!`,
    'done',
].join('\n');
function diskWatch(cfg, image = cfg.plasmaImage) {
    return {
        name: 'disk', image, imagePullPolicy: 'IfNotPresent',
        command: ['sh', '-c', DISK_WATCH],
        securityContext: {
            runAsUser: 0, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true,
            capabilities: { drop: ['ALL'], add: ['DAC_OVERRIDE'] },
            seccompProfile: { type: 'RuntimeDefault' },
        },
        volumeMounts: [{ name: 'files', mountPath: '/files', readOnly: true }],
        resources: { limits: { cpu: '200m', memory: '128Mi' }, requests: { cpu: '5m', memory: '16Mi' } },
    };
}

// The AI coding box (docs/PLAN-ai-box.md A2; the image: box/README.md). T3 Code on port 3773,
// its whole state in the home folder /home/box, which is the disk's home/ (as a computer's).
const BOX_PORT = 3773;
const BOX_HEALTH = { httpGet: { path: '/.well-known/t3/environment', port: BOX_PORT } };
// The start container (root, no customer process yet): a new claim is root-owned, so home/ is
// made the box user's. The customer never sees the top of the disk (only home/), but whatever
// is in home/'s place that is not a real folder is removed, never followed.
const BOX_HOME_INIT = [
    'set -e',
    'cd "$FILES"',
    'chmod 0755 . || echo "abrdesk-box: the top folder of the disk could not be made 0755" >&2',
    'if [ -L home ] || { [ -e home ] && [ ! -d home ]; }; then rm -rf home; echo "abrdesk-box: home was not a folder: removed" >&2; fi',
    'mkdir -p home',
    'chown -h 1000:1000 home',
].join('\n');

// The pod's containers per kind: { containers, volumes, initContainers, extra pod fields }
// A Linux computer on its own screen (docs/cloud-own-screen.md): the own-screen image, whose start is
// own-entrypoint.sh (the connector under its supervisor, then the image's start). Its settings come
// from the orchestrator's config (the link server, the host the approval expects) and the desktop
// user (the script's, not a fixed name). Its disk folder /etc/abrdesk-connect is the computer's own
// disk (D3: the connector's key survives a restart). The one-time code is a Secret key the pod mounts
// read-only, mode 0400, optional (kube.js keeps it across applies; left out of the config hash).
const LINK_START = '/usr/local/bin/own-entrypoint.sh';
function ownScreen(cfg, n, user) {
    if (!cfg.plasmaOwnImage) throw new Error('the link screen needs PLASMA_OWN_SCREEN_IMAGE');
    if (!cfg.connectServer || !cfg.connectExpectHost) throw new Error('the link screen needs ABRDESK_SERVER and ABRDESK_EXPECT_HOST');
    return {
        image: cfg.plasmaOwnImage,
        start: LINK_START,
        env: [
            { name: 'ABRDESK_SCREEN_PATH', value: 'link' },
            { name: 'ABRDESK_SERVER', value: String(cfg.connectServer) },
            { name: 'ABRDESK_EXPECT_HOST', value: String(cfg.connectExpectHost) },
            { name: 'ABRDESK_DESKTOP_USER', value: user },
            ...(cfg.rcMin ? [{ name: 'ABRDESK_RC_MIN', value: String(cfg.rcMin) }] : []),
        ],
        mounts: [
            { name: 'files', mountPath: '/etc/abrdesk-connect', subPath: 'abrdesk-connect' },
            { name: 'link-code', mountPath: '/run/abrdesk-link', readOnly: true },
        ],
        volumes: [{ name: 'link-code', secret: { secretName: n.name, optional: true, defaultMode: 0o400, items: [{ key: 'link-code', path: 'link-code', mode: 0o400 }] } }],
    };
}

const TEMPLATES = {
    // No desktop, no guacd, no RDP or VNC, no Files agent: T3 Code and the disk watch. The disk
    // watch stays (the same "disk nearly full" alert as a Linux computer: the size of a claim
    // is not enforced, so one box could fill the server's disk); it runs from the box image,
    // so a node needs no desktop image for a box.
    box(d, cfg, n, tier) {
        return {
            init: [{
                name: 'files', image: cfg.boxImage, imagePullPolicy: 'IfNotPresent',
                command: ['sh', '-c', BOX_HOME_INIT],
                env: [{ name: 'FILES', value: '/files' }],
                securityContext: {
                    runAsUser: 0, allowPrivilegeEscalation: false,
                    capabilities: { drop: ['ALL'], add: ['CHOWN', 'DAC_OVERRIDE'] },
                    seccompProfile: { type: 'RuntimeDefault' },
                },
                volumeMounts: [{ name: 'files', mountPath: '/files' }],
                resources: { limits: { cpu: '500m', memory: '64Mi' } },
            }],
            containers: [{
                // The image's own start (tini, box-start): no command here
                name: 'box', image: cfg.boxImage, imagePullPolicy: 'IfNotPresent',
                ports: [{ name: 'http', containerPort: BOX_PORT }],
                // T3 Code answers in about 2 s; up to 60 s are allowed for a slow start
                startupProbe: { ...BOX_HEALTH, periodSeconds: 2, timeoutSeconds: 2, failureThreshold: 30 },
                readinessProbe: { ...BOX_HEALTH, periodSeconds: 5, timeoutSeconds: 2, failureThreshold: 3 },
                livenessProbe: { ...BOX_HEALTH, periodSeconds: 20, timeoutSeconds: 5, failureThreshold: 3 },
                // 4 GB and 2 cores at most; 2 GB and half a core held (docs/PLAN-ai-box.md 5.2)
                resources: {
                    limits: { cpu: String(tier.cpus), memory: `${tier.memoryGb}Gi` },
                    requests: { cpu: '500m', memory: `${tier.memoryGb / 2}Gi` },
                },
                // Checked under Docker with every capability dropped (box/README.md)
                securityContext: {
                    runAsUser: 1000, runAsGroup: 1000, runAsNonRoot: true, allowPrivilegeEscalation: false,
                    capabilities: { drop: ['ALL'] }, seccompProfile: { type: 'RuntimeDefault' },
                },
                volumeMounts: [{ name: 'files', mountPath: '/home/box', subPath: 'home' }],
            }, diskWatch(cfg, cfg.boxImage)],
            volumes: [],
            // T3 Code shows the hostname as the environment's name in its apps
            pod: { hostname: validBoxName(d.name), terminationGracePeriodSeconds: 30 },
            diskGb: tier.diskGb,
            service: [{ name: 'http', port: BOX_PORT, targetPort: BOX_PORT }],
        };
    },

    plasma(d, cfg, n, tier, { systemReset = '' } = {}) {
        const user = plasmaUser(cfg);
        const home = `/home/${user}`;
        // A computer on the link screen runs the own-screen image and its start (docs/cloud-own-screen.md);
        // on guacd nothing here changes
        const own = d.screen_path === 'link' ? ownScreen(cfg, n, user) : null;
        const image = own ? own.image : cfg.plasmaImage;
        return {
            // The whole home folder is the disk's home/ (owner, 2026-11-01). HOME_INIT moves
            // an older disk's four folders in and adds the image's home without overwriting.
            init: [{
                name: 'files', image, imagePullPolicy: 'IfNotPresent',
                command: ['sh', '-c', HOME_INIT + '\n' + SYSTEM_INIT],
                env: [
                    { name: 'FILES', value: '/files' }, { name: 'SKEL', value: home },
                    { name: 'SYSTEM_EPOCH', value: String(SYSTEM_EPOCH) }, { name: 'SYSTEM_RESET', value: systemReset },
                ],
                // Root that reads what the customer left on the disk: only what its file work
                // needs (cp -a, chown, chmod, mv, rm), and the runtime's system-call filter
                securityContext: {
                    runAsUser: 0,
                    capabilities: { drop: ['ALL'], add: ['CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID'] },
                    seccompProfile: { type: 'RuntimeDefault' },
                },
                volumeMounts: [{ name: 'files', mountPath: '/files' }],
                resources: { limits: { cpu: '500m', memory: '128Mi' } },
            }],
            containers: [{
                name: 'desktop', image, imagePullPolicy: 'IfNotPresent',
                // The customer's system changes first, then the image's own start (on the link screen:
                // the own-screen wrapper, which ends in the image's start)
                command: ['sh', '-c', systemMount(user), 'sh', SYSTEM_LAY, own ? own.start : '/entrypoint.sh'],
                // VS Code (code-server) runs only when the computer has the add-on (docs/PLAN-open-source.md 5.2)
                env: [{ name: 'TZ', value: cfg.desktopTz || 'Asia/Tehran' }, fromSecret('UDESK_PASSWORD', n, 'password'), { name: 'UDESK_VSCODE', value: vscodeOn(d) }, ...(own ? own.env : [])],
                ports: [{ name: 'rdp', containerPort: 3389 }],
                readinessProbe: ready,
                resources: {
                    // The paid add-on's memory (VS Code, 1 GB) rides on the limit; requests stay the package's
                    limits: { cpu: String(tier.cpus), memory: `${tier.memoryGb + (d.addonMemoryGb || 0)}Gi` },
                    requests: { cpu: String(tier.cpus / 2), memory: `${tier.memoryGb}Gi` },
                },
                // No seccomp filter: Chrome's sandbox makes its own user namespace. The
                // capabilities: DESKTOP_CAPS above (SYS_ADMIN is given up before the desktop starts)
                securityContext: { capabilities: { drop: ['ALL'], add: DESKTOP_CAPS }, seccompProfile: { type: 'Unconfined' } },
                volumeMounts: [
                    { name: 'files', mountPath: home, subPath: 'home' },
                    { name: 'files', mountPath: SYSTEM_PATH, subPath: 'system' },
                    { name: 'shm', mountPath: '/dev/shm' },
                    { name: 'chrome-policy', mountPath: '/etc/opt/chrome/policies/recommended', readOnly: true },
                    ...(own ? own.mounts : []),
                ],
            }, agent(cfg, n, { subPath: 'home/Downloads' }), diskWatch(cfg)],
            volumes: [
                { name: 'shm', emptyDir: { medium: 'Memory', sizeLimit: '2Gi' } },
                { name: 'chrome-policy', secret: { secretName: n.name, items: [{ key: 'chrome-policy', path: 'abrdesk-memory.json' }] } },
                ...(own ? own.volumes : []),
            ],
            pod: { hostname: `${user}-desktop`, terminationGracePeriodSeconds: 30, securityContext: { sysctls: [PING_SYSCTL] } },
            diskGb: tier.diskGb,
        };
    },

    // dockurr/windows: QEMU inside the container, with KVM. The VM gets the package; the
    // pod 1 GB more for QEMU itself (as in docker-compose.yml: 8G VM, 9g container).
    // Made from the shared base disk when cfg.windowsBase is set (deploy/k3s/windows-base) and the
    // computer is Windows 11 (the base is 11 only; Windows 10 installs from the image): a thin
    // qcow2 disk on top of it, no install; the agent sets the computer's own
    // password through the guest agent. Its "Shared" folder (\\host.lan\Data, /shared) is
    // the Files panel's folder.
    windows(d, cfg, n, tier) {
        const version = d.version || DEFAULT_VERSION.windows;
        const winBase = version === '11' ? cfg.windowsBase : '';
        const base = winBase ? [{ name: 'base', mountPath: '/base', readOnly: true }] : [];
        const seed = 'mkdir -p /files/storage /files/shared && chown 1000:1000 /files/shared'
            + (winBase ? ' && cd /files/storage && if [ ! -e data.img ] && [ ! -e data.qcow2 ]; then'
                + ` qemu-img create -q -f qcow2 -F raw -b /base/data.img data.qcow2 ${WINDOWS_DISK_GB}G`
                // the base is read-only; its small files are the computer's own (UEFI vars)
                + ' && cp /base/windows.rom /base/windows.vars /base/windows.ver /base/windows.base /base/windows.boot . && chmod 0644 windows.*; fi' : '');
        return {
            init: [{
                name: 'files', image: cfg.windowsImage, imagePullPolicy: 'IfNotPresent',
                command: ['sh', '-c', seed],
                securityContext: { runAsUser: 0 },
                volumeMounts: [{ name: 'files', mountPath: '/files' }, ...base],
                resources: { limits: { cpu: '1', memory: '256Mi' } },
            }],
            containers: [{
                name: 'desktop', image: cfg.windowsImage, imagePullPolicy: 'IfNotPresent',
                env: [
                    { name: 'VERSION', value: version },
                    { name: 'RAM_SIZE', value: `${tier.memoryGb}G` },
                    { name: 'CPU_CORES', value: String(tier.cpus) },
                    { name: 'DISK_SIZE', value: `${WINDOWS_DISK_GB}G` },
                    { name: 'USERNAME', value: WINDOWS_USER },
                    fromSecret('PASSWORD', n, 'password'),
                    { name: 'QGA', value: '/run/qga/qga.sock' },
                    // dockur forwards the pod's ports into the VM; the agent's stays here
                    { name: 'HOST_PORTS', value: String(AGENT_PORT) },
                ],
                ports: [{ name: 'rdp', containerPort: 3389 }],
                readinessProbe: { ...ready, periodSeconds: 10 },
                resources: {
                    limits: { cpu: String(tier.cpus), memory: `${tier.memoryGb + 1}Gi`, 'squat.ai/kvm': '1', 'squat.ai/tun': '1' },
                    requests: { cpu: String(tier.cpus / 2), memory: `${tier.memoryGb + 1}Gi` },
                },
                securityContext: { capabilities: { add: ['NET_ADMIN'] } },
                volumeMounts: [
                    { name: 'files', mountPath: '/storage', subPath: 'storage' },
                    { name: 'files', mountPath: '/shared', subPath: 'shared' },
                    { name: 'qga', mountPath: '/run/qga' },
                    ...base,
                ],
            }, agent(cfg, n, {
                subPath: 'shared', root: true,             // the guest agent socket is root's
                extraEnv: [{ name: 'QGA_SOCKET', value: '/run/qga/qga.sock' }, { name: 'USER_NAME', value: WINDOWS_USER }, fromSecret('USER_PASSWORD', n, 'password')],
                extraMounts: [{ name: 'qga', mountPath: '/run/qga' }],
            })],
            volumes: [
                { name: 'qga', emptyDir: {} },
                ...(winBase ? [{ name: 'base', hostPath: { path: winBase, type: 'Directory' } }] : []),
            ],
            pod: { terminationGracePeriodSeconds: 120 },       // Windows shuts down cleanly
            diskGb: WINDOWS_DISK_GB,
        };
    },

    // BlissOS 15 (Android 15, FOSS) in qemux/qemu: the Windows VM's way. The base disk is installed
    // once (deploy/k3s/android-base, read-only, a host path); a computer is a thin qcow2 on top of it,
    // with its own copy of the firmware (the boot entries live there). BOOT is empty: with no disk the
    // image would download an ISO, and no ISO is ever mounted. The screen is VNC on 5900 with the
    // computer's own password (the one guacd sends) as a QEMU secret. The disk is 32 GB, fixed, as Windows.
    android(d, cfg, n, tier) {
        if (!cfg.androidBase) throw new Error('Android needs its base disk (ANDROID_BASE, deploy/k3s/android-base): not set up on this node');
        // All or nothing: the overlay is made under a temporary name and named data.qcow2 last, so a
        // copy that fails (a missing firmware file) leaves no disk: the start fails, and the next one
        // tries again. A disk without its firmware would otherwise be kept and never boot.
        const seed = 'mkdir -p /files/storage && cd /files/storage'
            + ' && if [ ! -e data.img ] && [ ! -e data.qcow2 ]; then'
            + ` rm -f data.qcow2.tmp && qemu-img create -q -f qcow2 -F raw -b /base/data.img data.qcow2.tmp ${ANDROID_DISK_GB}G`
            + ' && cp /base/uefi.rom /base/uefi.vars . && chmod 0644 uefi.* && mv data.qcow2.tmp data.qcow2'
            + ' || { echo "android: the base disk could not be copied (is the base folder complete?)" >&2; exit 1; }; fi';
        return {
            init: [{
                name: 'files', image: cfg.androidImage, imagePullPolicy: 'IfNotPresent',
                command: ['sh', '-c', seed],
                // Root that only copies and makes files: no capability at all (checked with docker --cap-drop ALL)
                securityContext: { runAsUser: 0, allowPrivilegeEscalation: false, capabilities: { drop: ['ALL'] }, seccompProfile: { type: 'RuntimeDefault' } },
                volumeMounts: [{ name: 'files', mountPath: '/files' }, { name: 'base', mountPath: '/base', readOnly: true }],
                resources: { limits: { cpu: '1', memory: '256Mi' } },
            }],
            containers: [{
                name: 'desktop', image: cfg.androidImage, imagePullPolicy: 'IfNotPresent',
                env: [
                    // No ISO: an empty BOOT (the image would download one for a missing disk)
                    { name: 'BOOT', value: '' },
                    { name: 'RAM_SIZE', value: `${tier.memoryGb}G` },
                    { name: 'CPU_CORES', value: String(tier.cpus) },
                    { name: 'DISK_SIZE', value: `${ANDROID_DISK_GB}G` },
                    // VNC on :0 (port 5900), no web socket; its password is the QEMU secret vncpw, given
                    // by the Secret and expanded by Kubernetes (the value guacd sends: desktopPassword)
                    { name: 'DISPLAY', value: 'vnc=:0,password-secret=vncpw' },
                    // qemux NATs every inbound port to the Android guest except these: the screen and the
                    // agent stay here, and ADB is never forwarded (found 2026-12-12: the base's adbd answers
                    // on 5555 with no key, so the NAT gave every computer of the workspace a shell in it)
                    { name: 'HOST_PORTS', value: `5900,${AGENT_PORT},${ADB_PORT}` },
                    // Behind a proxy qemux cannot make its bridge (the tunnel's routes cover every subnet
                    // it tries) and uses passt: there only the agent may reach ADB, on the pod's loopback
                    { name: 'PASST_OPTS', value: `-t 127.0.0.1/${ADB_PORT}` },
                    fromSecret('VNC_PASSWORD', n, 'password'),
                    { name: 'ARGUMENTS', value: '-object secret,id=vncpw,data=$(VNC_PASSWORD)' },
                ],
                ports: [{ name: 'vnc', containerPort: 5900 }],
                readinessProbe: { tcpSocket: { port: 5900 }, periodSeconds: 10, timeoutSeconds: 2, failureThreshold: 2 },
                resources: {
                    // The VM gets the package; the pod 1 GB more for QEMU itself (as Windows)
                    limits: { cpu: String(tier.cpus), memory: `${tier.memoryGb + 1}Gi`, 'squat.ai/kvm': '1', 'squat.ai/tun': '1' },
                    requests: { cpu: String(tier.cpus / 2), memory: `${tier.memoryGb + 1}Gi` },
                },
                securityContext: { capabilities: { add: ['NET_ADMIN'] } },
                volumeMounts: [{ name: 'files', mountPath: '/storage', subPath: 'storage' }, { name: 'base', mountPath: '/base', readOnly: true }],
            }, agent(cfg, n, {
                // Files from the browser: an upload waits in the pod's scratch folder, then `adb push`
                // puts it in the guest's Download folder (desktop/agent/adb.js). The guest is the VM's
                // address on qemux's bridge, which only this pod has; the agent needs no capability.
                mount: { name: 'transfer', mountPath: '/files' },
                securityContext: { runAsUser: 1000, runAsGroup: 1000, runAsNonRoot: true, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: ['ALL'] } },
                extraEnv: [{ name: 'FILES_VIA', value: 'adb' }, { name: 'ADB_DIR', value: '/sdcard/Download' }, { name: 'ADB_PORT', value: String(ADB_PORT) }],
            })],
            volumes: [{ name: 'base', hostPath: { path: cfg.androidBase, type: 'Directory' } }, { name: 'transfer', emptyDir: { sizeLimit: '3Gi' } }],
            pod: { terminationGracePeriodSeconds: 120 },       // a clean shutdown of the system
            diskGb: ANDROID_DISK_GB,
            service: [{ name: 'vnc', port: 5900, targetPort: 5900 }, { name: 'agent', port: AGENT_PORT, targetPort: AGENT_PORT }],
            note: { [FILES_NOTE]: 'adb' },
        };
    },
};

// The egress sidecar (sing-box tun + kill switch): a native sidecar, so it is up before
// the desktop and every packet of the pod leaves through the proxy
function egress(cfg, n) {
    return {
        name: 'egress', image: cfg.egressImage, imagePullPolicy: 'IfNotPresent', restartPolicy: 'Always',
        env: [fromSecret('PROXY_URL', n, 'proxy'), { name: 'INTERNAL_NET', value: cfg.podCidr }],
        resources: { limits: { cpu: '1', memory: '256Mi', 'squat.ai/tun': '1' }, requests: { cpu: '50m', memory: '64Mi' } },
        securityContext: { capabilities: { add: ['NET_ADMIN'] } },
        // The desktop starts only after this: everything out is closed (IPv4 and IPv6) and the tunnel is
        // there. Plain commands, not a script of the image: an older egress image has them too.
        startupProbe: {
            exec: { command: ['sh', '-c', 'iptables -w -S OUTPUT | grep -qx -- "-P OUTPUT DROP" && { ! grep -q . /proc/net/if_inet6 2>/dev/null || ip6tables -w -S OUTPUT | grep -qx -- "-P OUTPUT DROP"; } && ip link show tun0 >/dev/null 2>&1'] },
            periodSeconds: 1, timeoutSeconds: 3, failureThreshold: 60,
        },
    };
}

// Out, for every pod of a workspace: its own namespace (not for a box), DNS, the egress proxy's
// one port on the host, and the internet without private ranges (never other namespaces, the host
// or the cluster)
function egressRules(cfg, { sameNamespace = true } = {}) {
    return [
        ...(sameNamespace ? [{ toEndpoints: [{}] }] : []),
        {
            toEndpoints: [{ matchLabels: { 'k8s:io.kubernetes.pod.namespace': 'kube-system', 'k8s-app': 'kube-dns' } }],
            toPorts: [{ ports: [{ port: '53', protocol: 'ANY' }] }],
        },
        // The egress proxy on the host (deploy/egress-proxy): its one port only
        ...(cfg.egressProxyPort ? [{ toEntities: ['host'], toPorts: [{ ports: [{ port: String(cfg.egressProxyPort), protocol: 'TCP' }] }] }] : []),
        {
            toCIDRSet: [{
                cidr: '0.0.0.0/0',
                except: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10', '127.0.0.0/8'],
            }],
        },
    ];
}

// Two per workspace, the same for every desktop of it (each desktop's apply brings both, so the
// namespace never has one without the other: a pod no ingress policy selects is open to all).
// "workspace", every pod but boxes: computers of a workspace see each other, except the ports we
// opened there ourselves (OUR_PORTS; a deny wins over every allow, and it names only the
// workspace's own pods, so guacd and the files proxy keep their way in); from outside, RDP only
// from guacd, the agent only from the files proxy.
// "boxes", box pods only (A3): T3 Code's port only from box-proxy, nothing else in. Out: DNS, the
// egress proxy and the internet, not the workspace's computers. A box is reachable from the
// internet (through T3 Code), so it is no neighbour of the computers: they do not let it in either
// (review, 2026-11-15).
// Android pods only (their own policy, in the apply of an Android computer): guacd reaches their
// VNC screen on 5900. The workspace policy gives every pod of the namespace its egress; this one
// adds no egress of its own. The apply carries it before the Deployment, so the pod is never up without it.
function androidPolicy(ns) {
    return {
        apiVersion: 'cilium.io/v2', kind: 'CiliumNetworkPolicy',
        metadata: { name: 'android', namespace: ns, labels: { 'udesk.managed': MANAGED } },
        spec: {
            endpointSelector: { matchLabels: { [KIND_LABEL]: 'android' } },
            ingress: [{
                fromEndpoints: [{ matchLabels: { 'k8s:io.kubernetes.pod.namespace': GUACD.namespace, app: GUACD.app } }],
                toPorts: [{ ports: [{ port: '5900', protocol: 'TCP' }] }],
            }],
            // The guest's ADB (no key on the base disk) from nowhere, whatever qemux does with the
            // port: a deny wins over every allow, the workspace's included (2026-12-12). The agent
            // reaches it inside the pod, which no policy sees.
            ingressDeny: [{ fromEntities: ['all'], toPorts: [{ ports: [{ port: String(ADB_PORT), protocol: 'TCP' }] }] }],
        },
    };
}

function networkPolicies(ns, cfg = {}) {
    const meta = (name) => ({ name, namespace: ns, labels: { 'udesk.managed': MANAGED } });
    const notBox = { matchExpressions: [{ key: KIND_LABEL, operator: 'NotIn', values: ['box'] }] };
    return [{
        apiVersion: 'cilium.io/v2', kind: 'CiliumNetworkPolicy',
        metadata: meta('workspace'),
        spec: {
            endpointSelector: notBox,
            ingress: [
                { fromEndpoints: [notBox] },
                {
                    fromEndpoints: [{ matchLabels: { 'k8s:io.kubernetes.pod.namespace': GUACD.namespace, app: GUACD.app } }],
                    toPorts: [{ ports: [{ port: '3389', protocol: 'TCP' }] }],
                },
                {
                    fromEndpoints: [{ matchLabels: { 'k8s:io.kubernetes.pod.namespace': FILES_PROXY.namespace, app: FILES_PROXY.app } }],
                    toPorts: [{ ports: [{ port: String(AGENT_PORT), protocol: 'TCP' }] }],
                },
            ],
            ingressDeny: [{ fromEndpoints: [notBox], toPorts: [{ ports: OUR_PORTS.map((p) => ({ ...p, protocol: 'TCP' })) }] }],
            egress: egressRules(cfg),
        },
    }, {
        apiVersion: 'cilium.io/v2', kind: 'CiliumNetworkPolicy',
        metadata: meta('boxes'),
        spec: {
            endpointSelector: { matchLabels: { [KIND_LABEL]: 'box' } },
            ingress: [{
                fromEndpoints: [{ matchLabels: { 'k8s:io.kubernetes.pod.namespace': BOX_PROXY.namespace, app: BOX_PROXY.app } }],
                toPorts: [{ ports: [{ port: String(BOX_PORT), protocol: 'TCP' }] }],
            }],
            egress: egressRules(cfg, { sameNamespace: false }),
        },
    }];
}

// The objects for a desktop, in the order they are applied. systemReset: the mark of the
// computer's last "reinstall, keep my files" (kube.js keeps it on the Deployment and passes
// it on every apply; a new one makes the pod restart and its start script clear system/)
// linkCode: the one-time code of a cloud computer's connector (docs/cloud-own-screen.md, D2). Given
// only while the code is pending: its Secret key is then there, and the pod mounts it (0400).
const LINK_CODE_RE = /^[0-9A-HJKMNP-TV-Z]{3}-[0-9A-HJKMNP-TV-Z]{3}-[0-9A-HJKMNP-TV-Z]{3}$/;   // the shown form link gives (link/codes.js)
const LINK_CODE_KEY = 'link-code';
function manifests(d, cfg, { systemReset = '', linkCode = null } = {}) {
    if (linkCode != null && !LINK_CODE_RE.test(String(linkCode))) throw new Error('bad link code');
    if (systemReset && !SYSTEM_RESET_RE.test(systemReset)) throw new Error('bad system reset mark');
    if (!TEMPLATES[d.kind]) throw new Error(`kind ${d.kind} has no template yet`);
    if (!TIERS[d.tier]) throw new Error(`unknown tier ${d.tier}`);
    const tier = resourcesOf(d);
    if (isBox(d)) {
        validBoxName(d.name);
        if (d.vcpus != null || d.ram_gb != null || d.disk_gb != null || d.ramGb != null || d.diskGb != null) throw new Error('box: one size only');
    } else if (d.vcpus != null || d.ram_gb != null || d.disk_gb != null || d.ramGb != null) validateConfig({ vcpus: tier.cpus, ramGb: tier.memoryGb, diskGb: tier.diskGb }, d.kind);
    if (tier.memoryGb < (MIN_MEMORY_GB[d.kind] || 0)) throw new Error(`${KIND_NAME[d.kind]} needs ${MIN_MEMORY_GB[d.kind]} GB or more (tier pro or above)`);
    const n = kubeNames(d);
    const user = userOf(d, cfg);
    const t = TEMPLATES[d.kind](d, cfg, n, tier, { systemReset });
    // A box's pod carries the box mark (the boxes policy); a computer's pod is unchanged
    const podLabels = { ...labels(n, 'desktop'), ...(isBox(d) ? { [KIND_LABEL]: 'box' } : d.kind === 'android' ? { [KIND_LABEL]: 'android' } : {}) };
    // A box has no screen password, Files agent or Chrome: its Secret holds only its proxy
    const secretData = isBox(d) ? { ...(d.proxy ? { proxy: d.proxy } : {}) } : {
        password: desktopPassword(cfg.desktopSecret, d.id), 'agent-token': agentToken(cfg.desktopSecret, d.id),
        ...(d.proxy ? { proxy: d.proxy } : {}),
        'chrome-policy': CHROME_POLICY,
    };
    // The link code is a key of its own: left out of the config hash, so that giving or taking it
    // away does not restart the pod (kubelet updates the mounted file)
    const { [LINK_CODE_KEY]: _linkKey, ...configData } = secretData;
    if (linkCode != null) secretData[LINK_CODE_KEY] = String(linkCode);
    return [
        { apiVersion: 'v1', kind: 'Namespace', metadata: { name: n.ns, labels: { 'udesk.managed': MANAGED } } },
        // The orchestrator's rights inside this namespace only (deploy/k3s/system.yaml)
        {
            apiVersion: 'rbac.authorization.k8s.io/v1', kind: 'RoleBinding',
            metadata: { name: 'udesk-orchestrator', namespace: n.ns, labels: { 'udesk.managed': MANAGED } },
            roleRef: { apiGroup: 'rbac.authorization.k8s.io', kind: 'ClusterRole', name: 'udesk-desktops' },
            subjects: [{ kind: 'ServiceAccount', name: 'orchestrator', namespace: SYSTEM_NAMESPACE }],
        },
        ...networkPolicies(n.ns, cfg),
        ...(d.kind === 'android' ? [androidPolicy(n.ns)] : []),
        {
            apiVersion: 'v1', kind: 'Secret', metadata: meta(d, n, 'secret'), type: 'Opaque',
            stringData: secretData,
        },
        {
            apiVersion: 'v1', kind: 'PersistentVolumeClaim', metadata: meta(d, n, 'files'),
            spec: { accessModes: ['ReadWriteOnce'], resources: { requests: { storage: `${t.diskGb}Gi` } } },
        },
        {
            apiVersion: 'v1', kind: 'Service', metadata: meta(d, n, 'service'),
            // Inside the cluster only (no type: ClusterIP); a box's web address reaches it through box-proxy
            spec: { selector: { 'udesk.desktop': n.name, 'udesk.role': 'desktop' }, ports: t.service || [{ name: 'rdp', port: 3389, targetPort: 3389 }, { name: 'agent', port: AGENT_PORT, targetPort: AGENT_PORT }] },
        },
        {
            apiVersion: 'apps/v1', kind: 'Deployment',
            metadata: { ...meta(d, n, 'deployment'), annotations: { 'udesk.id': d.id, ...(systemReset ? { [SYSTEM_RESET_NOTE]: systemReset } : {}), ...(user ? { [USER_NOTE]: user } : {}), ...(t.note || {}) } },
            spec: {
                replicas: 1,
                strategy: { type: 'Recreate' },      // one disk: never two pods at once
                selector: { matchLabels: { 'udesk.desktop': n.name, 'udesk.role': 'desktop' } },
                template: {
                    // Another proxy changes only the secret: this hash makes the pod restart
                    metadata: { labels: podLabels, annotations: { 'udesk.config': configHash(configData) } },
                    spec: {
                        automountServiceAccountToken: false,
                        enableServiceLinks: false,
                        ...t.pod,
                        initContainers: [...t.init, ...(d.proxy ? [egress(cfg, n)] : [])].map(withNodeDisk).map(literalCommand),
                        containers: t.containers.map(withNodeDisk).map(literalCommand),
                        volumes: [{ name: 'files', persistentVolumeClaim: { claimName: n.name } }, ...t.volumes],
                    },
                },
            },
        },
    ];
}

module.exports = { manifests, networkPolicies, LINK_CODE_KEY, ANDROID_IMAGE, BOX_PORT, BOX_PROXY, KIND_LABEL, BOX_HOME_INIT, DISK_WATCH, DISK_WATCH_SECONDS, MANAGED, GUACD, FILES_PROXY, AGENT_PORT, FILES_NOTE, ADB_PORT, REAL_DIRS, HOME_INIT, SYSTEM_INIT, SYSTEM_MOUNT, systemMount, USER_NOTE, SYSTEM_LAY, SYSTEM_DIRS, SYSTEM_PATH, SYSTEM_EPOCH, SYSTEM_RESET_RE, SYSTEM_RESET_NOTE };
