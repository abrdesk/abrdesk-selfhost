const http = require('http');
const express = require('express');
const crypto = require('crypto');
const multer = require('multer');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { Readable } = require('stream');
const net = require('net');
const GuacamoleLite = require('guacamole-lite');
const Guest = require('./guest');
const { identifyUser, requireSignedIn, authenticateUpgradeUser, page, enabled: AUTH_ENABLED, OWNER_ID, ussoCall, switchWorkspace, logout, LOGIN_URL_TEMPLATE, loginUrl, local: localAuth, oidc } = require('./auth');
const { loginPage } = require('./local-auth');
const { desktopFromEnv, guacdConnection, pageFeatures, homeDesktop, originAllowed, sealToken, openToken, guardGuacamoleLite } = require('./desktop');
const { ShareSession, parseInstructions, encodeInstruction, allowFromBrowser } = require('./share');
const { SessionStore, handleFrom } = require('./store');
const { Rooms, unseen } = require('./rooms');
const D = require('./desktops');
const { desktopPassword, rdpHost, publicView, TIERS, afterBuild, memoryHigh, upgradeError, fitsOnServer } = require('./desktops');
const { UssoAgent } = require('./usso-agent');
const { Webshare, WebshareSync } = require('./webshare');
const { createUpgrader } = require('./upgrade');
const A = require('./addons');
const { HourlyBilling, switchKey, hourlyRates, renewable, BillingUnavailable, deleteAtOf } = require('./hourly');
const { UnpaidCleanup, DELETE_AFTER_MS, deleteAt, enabledFrom: unpaidEnabledFrom } = require('./unpaid');
const { OwnerNotices } = require('./notices');
const { createNotifySender } = require('./notify-client');
const { checkAmount, CardProblem, chargeWithAutopay, ACCOUNTING_SCOPES, Accounting, billingGate, dueOnStart, topUpTarget, payLinkFor, paymentKey, priceOf, priceTable, ipPriceOf, monthlyFor, prorate, loadPrices, PERIOD_MS, CURRENCY, InsufficientFunds } = require('./billing');
const { createViewerBudget } = require('./viewer-budget');
const { AgentFiles } = require('./agent');
const { Vouchers, VoucherRefused, normalizeCode, masked: maskedCode } = require('./vouchers');
const { createAdminApi } = require('./admin');
const { createSupportChat, createSupportChatApi } = require('./support-chat');
const { createFounderTelegram } = require('./telegram');
const chatAi = require('./chat-ai');
const { checkCapacity } = require('./capacity');
const { createMembership } = require('./membership');
const { createCodeEdge, codeUrlTemplate } = require('./code-edge');
const { createMembersApi, createPersonLookup, isUssoId } = require('./members');
const P = require('./permissions');
const { Invites, InviteError, plainWords, verifiedEmailsFrom } = require('./invites');
const { createDeviceAsks, homeAskMs } = require('./device-asks');
const { createReportIntake } = require('./device-reports');
const R = require('./roles');
const Settings = require('./settings');
const Home = require('./home');
const { createRoleVerdicts } = require('./role-verdicts');
const { createFanoutOpener, closeOf: closeOfFanout } = require('./media-fanout');
const { createCloudScreen, createComputerRemover } = require('./cloud-screen');
const BoxEdge = require('./box-edge');
const { Level } = P;

const app = express();
// A box's web address (docs/PLAN-ai-box.md A3; web/box-edge.js): first of all, so no request
// to a host that starts with "box-" ever reaches the panel, its API, its files or the sign-in
// (which would renew a USSO session and set its cookies there). Made below, once the store is.
let boxEdge = null;
let codeEdge = null;     // VS Code of a computer, each at an address of its own (web/code-edge.js)
app.use((req, res, next) => {
    if (codeEdge && codeEdge.http(req, res)) return undefined;
    if (boxEdge) return boxEdge.http(req, res, next);
    if (BoxEdge.looksLikeBox(req.headers.host)) return res.status(503).type('text').send('not ready');
    next();
});
// Every answer of the panel: no other site shows it in a frame (a click there would be a click on
// the person's computer), and a file is never read as another type than it says
app.disable('x-powered-by');
app.use((req, res, next) => { res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'SAMEORIGIN' }); next(); });
// A box page is the same site as the panel (box-x.abrdesk.com and app.abrdesk.com; staging's
// box-x-stg.abrdesk.com too), so the browser sends the visitor's sign-in cookies (SameSite=Lax)
// with a change a box page's script sends to the panel. Any change (POST, PUT, PATCH, DELETE)
// must come from this gateway's own pages, on every path, before the sign-in is read: a box
// address, any other sibling address and "null" (a sandboxed frame) are refused, by the rule the
// WebSockets already follow (desktop.js originAllowed; audit 2026-12-27, G4). No Origin: not a
// browser. Reads are not changed by this.
app.use((req, res, next) => {
    if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return next();
    if (originAllowed(req, { allowed: ALLOWED_ORIGINS })) return next();
    const box = BoxEdge.originIsBox(req.headers.origin);
    console.log(JSON.stringify({ event: box ? 'box.origin_refused' : 'http.origin_refused', method: req.method, path: logPath(req.path).slice(0, 200) }));
    // the body is never read; the connection closes after the answer, so nothing of it is taken
    // for a next request
    res.set('Connection', 'close').status(403).json({ success: false, error: box ? 'a request from a box address is refused' : 'cross-site request refused' });
    req.resume();
});
// ---- Monitoring (docs/SPEC.md 9.4 N3; deploy/monitoring/) ----
// Counters for events, gauges read from state; served on METRICS_PORT (private: Traefik
// routes only port 3000). Prometheus scrapes it; rules in deploy/monitoring/abrdesk.yml.
const { Metrics } = require('./metrics');
const { problemsOf, diskRatio } = require('./health');
const metrics = new Metrics();
const M = {
    builds: metrics.counter('abrdesk_builds_total', 'Computer builds (create, rebuild) by result', ['how', 'result']),
    orchErrors: metrics.counter('abrdesk_orchestrator_errors_total', 'Calls to the orchestrator that failed'),
    billingErrors: metrics.counter('abrdesk_billing_errors_total', 'Billing calls that failed (not a low balance)'),
    upgrades: metrics.counter('abrdesk_package_upgrades_total', 'Package upgrades by how they ended', ['result']),
    memoryHigh: metrics.counter('abrdesk_memory_high_total', 'Times a computer crossed 90% of its memory'),
    upgradeRefused: metrics.counter('abrdesk_ws_refused_total', 'WebSocket upgrades refused before opening: another site\'s page (origin) or a token that is bad, expired or for another computer', ['cause']),
    membership: metrics.counter('abrdesk_membership_answers_total', 'What USSO said when asked whether a person is still a member (unknown: no answer, the last one or the session decides)', ['answer']),
};
// Errors to GlitchTip (web/errors.js; project abrdesk). Off without GLITCHTIP_DSN.
const { createReporter, routeErrorHandler, logPath } = require('./errors');
const glitch = { environment: process.env.GLITCHTIP_ENV || 'production', serverName: process.env.GLITCHTIP_SERVER || 'gateway' };
const reporter = createReporter({ dsn: process.env.GLITCHTIP_DSN, ...glitch });
// The screen viewer's errors (client source screen/1) go to project abrdesk-connect. Off without it.
const connectReporter = createReporter({ dsn: process.env.GLITCHTIP_CONNECT_DSN, ...glitch });
process.on('unhandledRejection', (e) => {
    console.error('unhandled rejection:', e);
    reporter.capture(e instanceof Error ? e : new Error(String(e)), { tags: { source: 'unhandled-rejection' } });
});
process.on('uncaughtException', (e) => {
    // Still a crash (Docker restarts the gateway), but GlitchTip hears of it first
    console.error('uncaught exception:', e);
    Promise.race([reporter.capture(e, { level: 'fatal', tags: { source: 'uncaught-exception' } }), new Promise((r) => setTimeout(r, 2000))])
        .finally(() => process.exit(1));
});

// The version this gateway runs (baked into the image by deploy/release.sh; "dev" from a
// checkout). The release script waits for it, and support can see what is live.
const VERSION = process.env.ABRDESK_VERSION || 'dev';
app.get('/api/version', (req, res) => res.set('Cache-Control', 'no-store').json({ version: VERSION }));

// Errors in the dashboard and the screen page, from the browser: same origin, so no key
// is ever in the page. Small, limited per address, sent on like the gateway's own.
const clientErrorsByIp = new Map();
app.post('/api/client-error', express.json({ limit: '8kb' }), (req, res) => {
    res.status(204).end();
    const ip = limitClient(req);
    const t = Date.now();
    const seen = (clientErrorsByIp.get(ip) || []).filter((x) => t - x < 60000);
    if (seen.length >= 10) return;
    clientErrorsByIp.set(ip, [...seen, t]);
    if (clientErrorsByIp.size > 5000) clientErrorsByIp.clear();
    const b = req.body || {};
    const source = ['dashboard', 'screen', 'landing', 'screen/1'].includes(b.source) ? b.source : 'browser';
    const err = new Error(String(b.message || 'unknown error').slice(0, 500));
    err.name = String(b.type || 'Error').slice(0, 60);
    err.stack = String(b.stack || '').slice(0, 4000);      // the browser's frames, not this route's
    (source === 'screen/1' ? connectReporter : reporter).capture(err, {
        platform: 'javascript',
        tags: { source, page: String(b.page || '').replace(/[?#].*$/, '').slice(0, 200) },
        extra: { agent: String(req.get('user-agent') || '').slice(0, 200) },
    });
});

// Public and cheap: the gateway answers and its database reads (the uptime probe's target)
app.get('/healthz', (req, res) => {
    res.set('Cache-Control', 'no-store');
    try { store.countDesktopsByStatus(); res.json({ ok: true }); }
    catch (e) { res.status(503).json({ ok: false }); }
});
const server = http.createServer(app);

// Behind one proxy of ours (Traefik hosted, Caddy self-host): only the X-Forwarded-* entry it
// wrote counts (web/client-address.js; test/client-address.test.js)
app.set('trust proxy', require('./client-address').TRUST_PROXY);
// The page is served by the routes below (owner's desktop, share links), never as a file
app.get('/index.html', (req, res) => res.redirect(302, '/'));
// Scripts, fonts and icons carry no data: public, so a public share link works signed out
app.use(express.static(__dirname + '/public', { index: false }));
// Public: stable links to the newest connector packages (the download page on abrdesk.com)
app.get('/download/:target', require('./connector-download').handler(path.join(__dirname, 'public', 'downloads', 'connector')));
// Who is calling (or nobody); renews a USSO session that is about to expire. Each route
// below decides what that caller may do (docs/SPEC.md 6: access is per resource).
app.use(identifyUser);
// ...and whether they are still in the workspace their session names (web/membership.js; made
// below, with the USSO agent). Without the agent the session decides.
let memberships = null;
app.use((req, res, next) => {
    if (!memberships || !req.user || !req.user.workspaceId) return next();
    memberships.apply(req.user).then(() => next(), next);
});
// OIDC: an answer still being sent (a download, VS Code) also ends when the person's access ends
if (oidc) app.use((req, res, next) => { if (req.user) trackSocket(req.user.id, res); next(); });
// A guest of a lent computer (web/guest.js): read here, used only where a share session is opened
// Over HTTPS (APP_URL https, or the request itself) the guest cookie has the __Host- name
const guestSecure = (req) => !!(req && req.secure) || /^https:/.test(process.env.APP_URL || '');
app.use((req, res, next) => { req.guest = req.user ? null : Guest.guestOf(req, { secure: guestSecure(req) }); next(); });

// Self-host switches (web/selfhost.js). Unset: hosted, nothing below changes.
const SELF = require('./selfhost').settings();
if (SELF.localAuth || oidc) {
    const problem = require('./selfhost').secretProblem(process.env);
    if (problem) { console.error(problem); process.exit(1); }
    // Cross-site requests: any change (POST, PUT, DELETE) whose Origin is another host is refused,
    // a sibling subdomain included, on every path (a share invite too). Reads are not changed by this.
    const { sameHost } = require('./local-auth');
    app.use((req, res, next) => {
        if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return next();
        const origin = req.get('origin');
        if (origin && !sameHost(origin, req.get('host'))) return res.status(403).json({ success: false, error: 'cross-site request refused' });
        next();
    });
}
if (oidc) {
    // Sign-in with the organisation's identity provider (web/oidc-auth.js)
    app.get('/login', (req, res) => res.type('html').set('Cache-Control', 'no-store').send(require('./oidc-auth').signInPage({ next: req.query.next })));
    app.get('/login/start', (req, res, next) => { oidc.start(req, res).catch(next); });
    app.get('/login/callback', (req, res, next) => { oidc.callback(req, res).catch(next); });
    // Access ended from outside (the organisation's platform, or bin/revoke-user.js): every session
    // and open connection of that person closes now. {sub} or {email}, with the key as Bearer.
    app.post('/internal/oidc/revoke', (req, res, next) => (oidc.mayRevoke(req) ? next() : res.status(401).json({ success: false, error: 'the revoke key is wrong' })),
        express.json({ limit: '2kb' }), (req, res) => {
            const { sub, email } = req.body || {};
            const given = [sub, email].filter((v) => typeof v === 'string' && v.trim() && v.length <= 320);
            if (given.length !== 1) return res.status(400).json({ success: false, error: 'give sub or email (one of them)' });
            const users = oidc.revoke(given[0] === sub ? { sub } : { email });
            for (const id of users) cutUser(id);
            res.status(users.length ? 200 : 404).json({ success: users.length > 0, users, ...(users.length ? {} : { error: 'nobody with this e-mail has signed in here' }) });
        });
}
if (SELF.localAuth) {
    // Sign-in for self-host (web/local-auth.js): one admin from env
    app.get('/login', (req, res) => res.type('html').set('Cache-Control', 'no-store').send(loginPage({ next: req.query.next })));
    app.post('/login', express.urlencoded({ extended: false, limit: '2kb' }), (req, res) => localAuth.handleLogin(req, res));
}

// Session keep-alive: the page calls this every minute (identifyUser above renews the USSO
// session). Never 401: a signed-out public viewer is simply no user; the page reloads
// through the login only when it had a user and lost it.
// The desktop this gateway serves (desktop.js): RDP or VNC, its address and sign-in. The
// page types Persian differently on Windows (Unicode key events) than on the Linux desktop
// (xrdp needs the Persian layout trick), shows VS Code only where code-server runs, and
// offers resize, sound and microphone only over RDP. A wrong setting stops the gateway.
let DESKTOP;
// Self-host has no default computer of its own (its computers are the dashboard's): the start
// check still wants a desktop address, so a placeholder that is never used is given.
const desktopEnv = SELF.localAuth || oidc ? { DESKTOP_HOST: '127.0.0.1', UDESK_PASSWORD: crypto.randomBytes(16).toString('hex'), ...process.env } : process.env;
try { DESKTOP = desktopFromEnv(desktopEnv); } catch (e) { console.error(e.message); process.exit(1); }
const CODE_SERVER_ON = DESKTOP.code;

// ---- Rooms: one per desktop (rooms.js, docs/SPEC.md 8.2) ------------------------------
// The deployment's own desktop (above) is the default room; each dashboard desktop is a
// room of its own, entered at /d/{id} by its owner or through one of its share sessions.
const HOLD_MS = Number(process.env.HOLD_MS ?? 60000);
// The device in control that sent no key or mouse for this long may be taken without asking by
// anyone who may control (share.js idleMs; owner 2026-11-29). 0 turns it off.
const CONTROL_IDLE_MS = Math.max(0, Number(process.env.CONTROL_IDLE_SECONDS ?? 300)) * 1000;
const DB_PATH = process.env.UDESK_DB || path.join(__dirname, 'state', 'udesk.db');
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const store = new SessionStore(DB_PATH);
if (oidc) oidc.useDb(store.db);
// The owner's name in share URLs (/{handle}/{session_id})
const OWNER_HANDLE = process.env.UDESK_OWNER_HANDLE || null;

// A dashboard desktop is reached over RDP at its container (or its egress, behind a proxy);
// its password is derived from DESKTOP_SECRET, as the orchestrator set it
const DESKTOP_SECRET = process.env.DESKTOP_SECRET || '';
// Where the orchestrator builds desktops (docs/SPEC.md 9.2 D14): docker or k8s
const ORCH_BACKEND = process.env.ORCH_BACKEND || 'docker';
// The AI coding box (docs/PLAN-ai-box.md A2): its web address, https://box-{name}.<domain>, or
// on staging https://box-{name}-stg.<domain> (desktops.boxUrlTemplate: one DNS level, as the
// edge's certificate covers). Boxes are offered only with it and on the cluster (the Docker
// backend has no box template).
const BOX_URL = D.boxUrlTemplate(process.env.BOX_URL_TEMPLATE);
if (process.env.BOX_URL_TEMPLATE && !BOX_URL) console.error('BOX_URL_TEMPLATE must be https://box-{name}.<domain> or https://box-{name}-stg.<domain>: boxes are off');
const BOXES_ON = ORCH_BACKEND === 'k8s' && !!BOX_URL;
// Android computers (BlissOS, deploy/k3s/android-base): not sold until the base disk and the image are
// set up on the cluster; ANDROID_ON=1 says they are. Off: refused before anything is created or charged.
const ANDROID_ON = process.env.ANDROID_ON === '1';
// USSO keeps the sign-in cookie on the panel's parent domain (web/auth.js clearedCookies). A box
// under that same domain is code the customer controls. The edge (web/box-edge.js) keeps the
// sign-in cookies and Authorization from it and lets it set only its own cookie, but a script on
// a box page can still set a cookie for the parent domain itself: said at start until boxes have
// a domain of their own (owner, 2026-11-15: after the first user).
// Staging's boxes (https://box-{name}-stg.<domain>) sit under production's domain by design, so
// they share production's panel cookie domain even though this gateway's own panel is elsewhere.
if (BOX_URL && D.boxSharesCookieDomain(BOX_URL, process.env.APP_URL)) {
    console.warn("BOX_URL_TEMPLATE: boxes share the panel's cookie domain: the edge strips the sign-in cookies, but a box page's script can still set cookies for the panel's domain; boxes need a domain of their own");
} else if (BOX_URL && D.isStagingBoxTemplate(BOX_URL)) {
    console.warn("BOX_URL_TEMPLATE: staging's boxes are under the production panel's domain: a box page's script can set cookies the production panel reads; boxes need a domain of their own");
}
const boxAddress = (d) => (BOX_URL && D.isBox(d) ? D.boxUrl(BOX_URL, d.name) : null);
// The way from a box's address to its T3 Code: box-proxy in the cluster, through its relay
// (deploy/k3s/system.yaml: <the host>:4824). Without it a box address answers 503.
const BOX_PROXY_URL = process.env.BOX_PROXY_URL || '';
if (BOXES_ON && !BOX_PROXY_URL) console.error('BOX_PROXY_URL is not set: box addresses answer 503 "not set up"');
boxEdge = BoxEdge.createBoxEdge({
    template: BOXES_ON ? BOX_URL : null, proxyUrl: BOX_PROXY_URL || null,
    findBox: (name) => store.getBoxByName(name), kubeNames: D.kubeNames,
    ownerLeft: (d) => !!memberships && !!d.workspace_id && memberships.left(d.workspace_id, d.owner_id),
    appUrl: process.env.APP_URL || null, metrics,
    ...(Number(process.env.BOX_EDGE_WAIT_MS) > 0 ? { waitMs: Number(process.env.BOX_EDGE_WAIT_MS) } : {}),
});
function dashboardDesktop(d) {
    // A home computer is reached through link, never at a cloud address (task G3 wires it)
    if (D.isHome(d)) return homeDesktop(d);
    // Android's screen is its VM's VNC (5900, deploy/k3s: kube-templates android); no user name over VNC
    const screen = D.screenOf(d);
    const vnc = screen.protocol === 'vnc';
    return {
        // The computer's own user: what the orchestrator last said of it (desktops.js osUserOf;
        // `udesk` for a computer of before the rename, and for Windows). Android has none: VNC.
        protocol: screen.protocol, hostname: rdpHost(d, ORCH_BACKEND), port: screen.port, ...(vnc ? {} : { username: D.osUserOf(d) }),
        password: desktopPassword(DESKTOP_SECRET, d.id), os: d.kind === 'windows' ? 'windows' : 'linux', code: false, keyboard: vnc ? 'unicode' : 'layout', settings: {},
    };
}
const rooms = new Rooms({ store, defaultDesktop: DESKTOP, defaultOwner: OWNER_ID || 'owner', holdMs: HOLD_MS, idleMs: CONTROL_IDLE_MS, desktopFor: dashboardDesktop, onRoom: wireRoom, saas: process.env.UDESK_SAAS === '1',
    hasLeft: (ws, uid) => !!memberships && memberships.left(ws, uid),
    // the shared screen's control rules (RC-share, share.js sharedScreen), per tab: that tab has a live media connection,
    // or it is gone (presence closed, timeout passed: the share session says) while the room's hub lives (rounds 6, 7);
    // any other tab keeps the old rules, so control is never left without an owner there (round 5). Asked when control
    // moves, after start: fanoutOpener is defined by then
    sharedScreenOf: (room, pid, gone) => !!(fanoutOpener && room.screenLink && fanoutOpener.onSharedScreen(room, pid, gone)) });
const defaultRoom = rooms.room('');
// The deployment desktop's own session: files, code-server and the page at / are its
const session = defaultRoom.session;
const isOwnerUser = (req) => !!req.user && session.isOwnerUser(req.user.id);
// The administrator of this server: its owner, or with OIDC sign-in anyone in OIDC_ADMIN_EMAILS.
// It opens the owner's panel (/api/admin), never another person's screen or files.
const isPlatformAdmin = (req) => (oidc ? !!(req.user && req.user.platformAdmin) : isOwnerUser(req));

// Which session and desktop a request names (?session=, ?desktop=)
const placeOf = (q) => ({
    sid: typeof q.session === 'string' ? q.session : null,
    desktopId: typeof q.desktop === 'string' ? q.desktop : null,
});

// What `user` (or nobody) may do, entering through session `sid` or at dashboard desktop
// `desktopId` (neither: the deployment desktop). -> { room, level, rec }
// Someone whose session ended meanwhile (OIDC: signed out or revoked) is nobody, also for a
// connection that was already being opened.
const accessFor = (user, sid, desktopId = null) => rooms.resolve(user && user.revoked && user.revoked() ? null : user, { sid, desktopId });

// An Android computer takes files only when its Deployment has the agent (store: android_files)
const androidFilesOn = (d) => d.android_files === 1;
const ANDROID_RESTART = 'This Android computer cannot take files yet: turn it off and on once from the dashboard (its files stay), then send them again';
const ANDROID_STARTING = 'This Android computer is still starting: wait a minute, then try again';
// An Android computer whose system does not answer adb yet (its agent's 503), or whose pod is not up
// yet (the files proxy's 502): "still starting", not a failure. true: answered
function androidStarting(req, res, e) {
    if (!(req.filesDesktop && req.filesDesktop.kind === 'android' && (e.status === 502 || e.status === 503))) return false;
    res.status(503).json({ success: false, reason: 'android_starting', error: ANDROID_STARTING });
    return true;
}

// A dashboard computer's files (k3s): its agent, through files-proxy (web/agent.js)
const agentFiles = ORCH_BACKEND === 'k8s' && process.env.FILES_URL
    ? new AgentFiles({ url: process.env.FILES_URL, secret: DESKTOP_SECRET }) : null;

// What the page offers in a room: the desktop's features; files on the deployment desktop
// (its Downloads folder is the gateway's) and on k3s computers (their agent); the name of
// a dashboard desktop
function featuresOf(room) {
    const d = room.key ? store.getDesktop(room.key) : null;
    // A home computer has no Files panel (docs/PLAN-home-computer.md 4.6)
    // An Android computer: the Files panel only when its Deployment has the agent (androidFiles);
    // one of before is told to turn the computer off and on once (it is then built with the agent)
    const androidOff = !!d && d.kind === 'android' && !androidFilesOn(d);
    const f = { ...pageFeatures(room.desktop), files: !room.key || (!!agentFiles && !D.isHome(d) && !androidOff), name: d ? d.name : null };
    if (androidOff && agentFiles) f.filesOff = 'android_restart';
    if (d && d.kind === 'android') f.filesFolder = 'android';
    // A Linux dashboard computer has VS Code at /d/{id}/code/ (through its agent)
    if (d) { f.code = !!agentFiles && d.kind === 'plasma' && !!codeEdge && A.idsOf(d.addons).includes('vscode'); f.codeUrl = f.code ? codeUrlOf(d) : null; }
    // The deployment's own desktop: its VS Code is at /code/, its user is DESKTOP_USERNAME
    else if (!room.key) f.codeUrl = f.code ? '/code/' + (room.desktop.os === 'linux' && D.validOsUser(room.desktop.username) ? `?folder=/home/${room.desktop.username}/workspace` : '') : null;
    return f;
}
// The page's viewer of a computer (task R3): 'screen/1' when link says the home computer can do it
// (SCREEN-PROTOCOL 7.1), else the guacamole viewer as before. Asked of link at most every 30 s.
// A guest who may only watch never gets screen/1: its bytes go both ways unread (the input too),
// so only the owner and a guest at control (EDIT) use it; a watcher has Guacamole, which keeps
// the levels (ShareSession)
async function viewerOf(room, caller = null, level = Level.OWNER) {
    try {
        const d = room.key ? store.getDesktop(room.key) : null;
        if (!d || !(D.isHome(d) || D.screenLinkOf(d)) || !homeLink) return 'guacamole';
        // watchers (VIEW) get screen/1 only on a shared cloud screen (RC-share, MEDIA_FANOUT): the hub reads every
        // frame, so their input never passes; on the raw pass-through their bytes would reach the device unread
        const watcherOk = MEDIA_FANOUT && D.screenLinkOf(d);
        if (!watcherOk && !(caller && room.session && room.session.isOwnerUser(caller.id)) && level < Level.EDIT) return 'guacamole';
        // With the fan-out off, /media takes the owner only on a link computer (review 3 B): every other person gets guacamole
        if (!MEDIA_FANOUT && D.screenLinkOf(d) && !(caller && room.session && room.session.isOwnerUser(caller.id))) return 'guacamole';
        return (await capsOf(d.link_device_id)).includes('screen/1') ? 'screen/1' : 'guacamole';
    } catch (e) {
        return 'guacamole';   // never fails the page: express 4 does not catch a rejected async route
    }
}
// Where a Linux dashboard computer's VS Code opens: the workspace folder in its own user's
// home folder (web/desktops.js osUserOf: /home/udesk on a computer of before the rename)
const codeUrlOf = (d) => `/d/${d.id}/code/?folder=/home/${D.osUserOf(d)}/workspace`;

// USSO's public address: the pages renew the sign-in with it themselves (every 5 minutes)
const USSO_PUBLIC_URL = (process.env.USSO_BASE_URL || '').replace(/\/+$/, '') || null;
// How users reach support (the panel's support page; owner, 2026-11-01): a Telegram handle
// and an email address, from .env; a handle without "@" or a link.
const handle = (v) => (String(v || '').trim().replace(/^https?:\/\/t\.me\//, '').replace(/^@/, '').match(/^[A-Za-z0-9_]{3,64}$/) || [null])[0];
const SUPPORT = {
    telegram: handle(process.env.SUPPORT_TELEGRAM),
    email: /^[^@\s]+@[^@\s]+\.[a-z]{2,}$/i.test(process.env.SUPPORT_EMAIL || '') ? process.env.SUPPORT_EMAIL : 'contact@abrdesk.com',
};

app.get('/api/session', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const caller = req.user || req.guest;
    const place = accessFor(caller, placeOf(req.query).sid, placeOf(req.query).desktopId);
    // a computer the caller may not see: as if it did not exist (its name, its system)
    const { room, level } = place.level >= Level.VIEW ? place : { room: null, level: Level.NONE };
    const desktop = featuresOf(room || defaultRoom);
    desktop.viewer = await viewerOf(room || defaultRoom, caller, level);
    // the shared screen (RC-share, MEDIA_FANOUT on a cloud computer on link's screen): the page gates its control hook
    // on it; elsewhere (the setting off, a home computer) the page keeps the input path it had before phase 3
    desktop.sharedScreen = !!(fanoutOpener && room && room.screenLink && desktop.viewer === 'screen/1');
    res.json({
        user: req.user ? { id: req.user.id, name: req.user.name } : null, expiresAt: req.user ? req.user.expiresAt : null,
        // an owner of this computer now (the creator, or a workspace admin by the current verdict, RC-share r5.1 2.6, 10):
        // the page starts a guest's screen only after presence confirms it
        isOwner: !!(room && caller && caller.id && level >= Level.OWNER && room.session.isOwnerUser(caller.id)),
        desktop,
        usso: USSO_PUBLIC_URL,
        links: linksFor(req, room),
    });
});

// The screen menu's ways out (owner 2026-11-03): this computer's page in the dashboard and
// support, for a member of the computer's workspace only (a share-link guest gets none).
// The workspace's uid leads there: the dashboard turns it into the workspace's address.
function linksFor(req, room) {
    const d = room && room.key ? store.getDesktop(room.key) : null;
    if (!d || !req.user || workspaceOf(req) !== d.workspace_id) return null;
    const ws = encodeURIComponent(d.workspace_id);
    return { computer: `/w/${ws}/m/${d.id}`, support: `/w/${ws}/support` };
}

// A link room's stream with the fan-out off may stay only for the owner, or for a guest whose share is open and whose
// loan runs now (review 2, finding 1). e: the opener's entry (userId, via)
function mediaMayStay(room, e) {
    if (room.session.isOwnerUser(e.userId)) return true;
    const rec = e.via ? store.get(e.via) : null;
    return !!(rec && !rec.closed_at && (rec.desktop_id || '') === room.key && store.hasInviteAccess(e.via, e.userId, Date.now()));
}

// A session's ACL, public link or state changed: everyone in its room who came through it
// gets their new level at once (and leaves if it is NONE now)
function reapplySession(sid) {
    armExpiry();                     // a loan made, changed or ended: the next end may have moved
    const rec = store.get(sid);
    // The room is found from the session itself: resolve() with no user finds no home room
    const room = rec ? rooms.room(rec.desktop_id || '') : null;
    if (!room) return;
    const levelOfUser = (uid) => {
        if (rec.closed_at) return Level.NONE;
        // A lent home computer: the invitation decides (it may have run out or been revoked), never a stray ACL entry
        if (room.home && !(uid && store.hasInviteAccess(sid, uid, Date.now()))) return Level.NONE;
        return P.effectiveLevel(rec, uid);
    };
    room.session.reapplySession(sid, (p) => levelOfUser(p.anonymous ? null : p.userId));
    if (fanoutOpener) fanoutOpener.recheckRoom(room.key);
    // With the fan-out off, a guest's link stream ends when its loan or share ends (review 2, finding 1)
    if (!fanoutOpener && mediaOpener && room.screenLink) mediaOpener.recheckRoom(room.key, mediaMayStay.bind(null, room)).catch(() => {});
    // The desktop connection does not depend on the page's presence channel: someone who only
    // opened the desktop connection is cut off too
    for (const conn of [...room.clientConnections]) {
        const sh = shareOf(conn);
        if (!sh || sh.isOwner || sh.via !== sid) continue;
        if (levelOfUser(sh.userId.startsWith('anon:') ? null : sh.userId) < Level.VIEW) { conn.noHold = true; try { conn.close(); } catch (e) { /* gone */ } }
    }
    // ...and their screen/1 session, which needs control (EDIT) for anyone but the owner: lent
    // through this session and no longer allowed, it ends (home.js endUser)
    const media = (room.home || room.screenLink) && mediaOpener ? mediaOpener.sessions.get(room.key) : null;
    if (media && media.via === sid && !room.session.isOwnerUser(media.userId)) {
        const level = levelOfUser(media.userId);
        if (level < Level.EDIT) mediaOpener.endUser(room.key, media.userId, level < Level.VIEW ? 'revoked' : 'level_lowered', sid).catch(() => {});
    }
}

// The desktop's clipboard and files belong to the owner, and to the editor while editing. The
// creator by their level, not by their name: they may have left the workspace (rooms.js resolve)
const mayUseData = (room, level, user) => level >= Level.OWNER || (user.id !== room.session.ownerId && room.session.mayUseDesktopData(user.id));
// The room a file request names (?desktop= / ?session=, as the page's connection does):
// the owner or the current editor of THAT room only
function requireDesktopData(req, res, next) {
    const { sid, desktopId } = placeOf(req.query);
    const { room, level } = req.user ? accessFor(req.user, sid, desktopId) : {};
    if (!room || !mayUseData(room, level, req.user)) {
        return res.status(403).json({ success: false, error: 'only the owner or the current editor' });
    }
    if (room.key && !agentFiles) return res.status(404).json({ success: false, error: 'no files here' });
    req.filesDesktop = room.key ? store.getDesktop(room.key) : null;
    if (room.key && !req.filesDesktop) return res.status(404).json({ success: false, error: 'no such desktop' });
    if (D.isHome(req.filesDesktop) || D.isBox(req.filesDesktop)) return res.status(404).json({ success: false, error: 'no files here' });
    if (req.filesDesktop && req.filesDesktop.kind === 'android' && !androidFilesOn(req.filesDesktop)) {
        return res.status(409).json({ success: false, reason: 'android_restart', error: ANDROID_RESTART });
    }
    next();
}
app.use(['/api/upload', '/api/clipboard-files', '/api/files', '/api/download'], requireSignedIn, requireDesktopData);
// code-server is a terminal on the owner's desktop: the owner only
app.use('/code', requireSignedIn, (req, res, next) => (isOwnerUser(req) ? next() : res.status(403).type('text').send('VS Code is for the desktop owner')));

// ---- Pages: the owner's desktop, and share links --------------------------------------
const INDEX = path.join(__dirname, 'public', 'index.html');
const sendIndex = (res) => res.set('Cache-Control', 'no-store').sendFile(INDEX);

// SaaS mode (UDESK_SAAS=1, app.abrdesk.com): every user of the tenant has a dashboard in
// their USSO workspaces; the page at / is the dashboard, not the deployment's own desktop.
const SAAS = process.env.UDESK_SAAS === '1';
// The same wherever there is an orchestrator (the dashboard deployments): / is never the
// old single-desktop page there (owner, 2026-10-30)
const HOME_DASHBOARD = SAAS || !!process.env.ORCH_URL;
if (HOME_DASHBOARD) app.get('/', requireSignedIn, (req, res) => res.redirect(SAAS ? '/w' : (SELF.panel ? '/panel' : '/w/personal')));
// The simple panel for self-host (web/panel/; PANEL=on): plain HTML and a small script, the
// existing /api/desktops routes behind it. Signed-in users only.
if (SELF.panel) app.use('/panel', requireSignedIn, express.static(path.join(__dirname, 'panel'), { index: 'index.html', maxAge: 0 }));

app.get('/', requireSignedIn, (req, res) => {
    if (isOwnerUser(req)) return sendIndex(res);
    page(res, 403, 'This computer is not yours', (esc) =>
        '<p>To see it, its owner must send you a share link.</p>'
        + `<p>Your ID (so they can add you):</p><p><code>${esc(req.user.id)}</code></p>`);
});

// A dashboard desktop: its owner's view
app.get('/d/:id', requireSignedIn, (req, res) => {
    const { room, level } = accessFor(req.user, null, req.params.id);
    if (!room) return page(res, 404, 'This computer does not exist', () => '<p>It may have been deleted. Go to the <a href="/dashboard">dashboard</a>.</p>');
    if (level >= Level.OWNER && D.isBox(store.getDesktop(req.params.id))) {
        return page(res, 409, 'A box has no screen', () => '<p>An AI coding box has no screen. Open it at its web address, from its page in the <a href="/dashboard">dashboard</a>.</p>');
    }
    if (level >= Level.OWNER) return sendIndex(res);
    // Theirs, but this session is in another workspace (rooms.js resolve: the creator needs the current one)
    if (room.session.ownerId === req.user.id && room.workspaceId && workspaceOf(req) !== room.workspaceId) {
        return page(res, 403, 'This computer is in another workspace', () => '<p>Choose its workspace in the <a href="/dashboard">dashboard</a>, then open the computer from there.</p>');
    }
    page(res, 403, 'This computer is not yours', () => '<p>To see it, its owner must send you a share link.</p>');
});

// A lent computer's time runs out: at the next end (a timer armed for the earliest one, round 3
// review) and every 15 s besides, the accesses past their time end and the people leave their
// rooms (rooms.resolve already refuses a home guest at once; this removes the entry and the people
// in the room, closes their connections, and writes the event)
function expireNow() {
    try { for (const uid of invites.expireDue()) reapplySession(uid); } catch (e) { console.error('share expiry failed:', e && e.message); }
    // a person waiting on a phone's answer for 2 minutes is refused (web/device-asks.js)
    try { if (deviceAsks) for (const uid of deviceAsks.sweep()) reapplySession(uid); } catch (e) { console.error('share ask expiry failed:', e && e.message); }
    armExpiry();
}
let expiryTimer = null, expiryAt = null;
// (Re)armed after every change of a share (reapplySession) and each expiry run. An end already
// past (an expiry that failed) is tried again after a second, not in a tight loop.
function armExpiry() {
    let next;
    try { next = store.nextInviteEnd(); } catch (e) { return; }
    if (next === expiryAt && expiryTimer) return;
    if (expiryTimer) clearTimeout(expiryTimer);
    expiryTimer = null;
    expiryAt = next;
    if (next == null) return;
    const wait = next > Date.now() ? next - Date.now() + 5 : 1000;
    expiryTimer = setTimeout(() => { expiryTimer = null; expiryAt = null; expireNow(); }, Math.min(wait, 2 ** 31 - 1));
    expiryTimer.unref();
}
armExpiry();
setInterval(expireNow, Number(process.env.SHARE_SWEEP_MS) || 15000).unref();

// The invitations' answers (invites.js reasons) as the page says them
const INVITE_REFUSAL = {
    'not-found': ['This invitation does not exist.', 'The link is wrong or was removed.', 404],
    revoked: ['This invitation was cancelled.', 'Ask the owner to send a new one.', 403],
    used: ['This invitation was already used.', 'Ask the owner to send a new one.', 403],
    closed: ['This session has ended.', 'The owner of the computer closed this session.', 410],
    expired: ['This link has expired.', 'Ask the owner to send a new one.', 410],
    'other-email': ['This invitation is for another e-mail address.', 'Sign in with the address the owner invited, then open the link again.', 403],
    unavailable: ['Could not check your e-mail address.', 'Try again in a minute.', 503],
    'sign-in': ['Sign in to open this computer.', 'This link is for one e-mail address. Sign in with it, then open the link again.', 401],
    declined: ['The owner did not let you in.', 'If you still need the computer, ask its owner for a new link.', 403],
    ended: ['Your time with this computer has ended.', 'To use it again, ask its owner for a new link.', 410],
};
const refusePage = (res, reason) => {
    const [title, text, status] = INVITE_REFUSAL[reason] || INVITE_REFUSAL.unavailable;
    page(res, status, title, (esc) => `<p>${esc(text)}</p>`);
};
// The verified e-mail addresses of the signed-in user, from USSO with their own token (the same
// identifiers web/home.js trusts). Throws when USSO cannot say: the invitation is then not granted.
async function verifiedEmailsOf(req) {
    if (oidc) return req.user && req.user.email ? [req.user.email] : [];
    if (!req.ussoToken) throw new Error('no sign-in token');
    return verifiedEmailsFrom(await ussoCall(req.ussoToken, 'GET', `/users/${encodeURIComponent(req.user.id)}/identifiers?limit=50`));
}
const invites = new Invites({ store, record, askMs: homeAskMs(store) });

// The invitation page. The token is in the URL's fragment (#invite=), which a browser never
// sends, so it reaches no server or proxy log. This page's script reads the fragment and asks
// POST /:handle/:sid/invite/check (the token in the body) whether it may join; the join itself is
// the form below. Signed out, the script sends the visitor to sign-in with this same URL, fragment
// included, so the link comes back here.
const LEVEL_NAME = (level) => (level === Level.EDIT ? 'control' : 'view');
function invitePage(res, rec, user, { asking = false } = {}) {
    const reasons = Object.fromEntries(Object.entries(INVITE_REFUSAL).map(([k, v]) => [k, [v[0], v[1]]]));
    const js = (v) => JSON.stringify(v).replace(/</g, '\\u003c');   // a value inside the script
    const status = user ? 403 : 200;
    const declined = INVITE_REFUSAL.declined;
    page(res, asking ? 200 : status, asking ? 'Waiting for the owner' : user ? 'Share link' : 'Open a shared computer', (esc) => `
<div id="ask"><p>Checking your link…</p></div>
<div id="wait" hidden><p id="waitmsg">The owner of this computer was asked to let you in. Keep this page open: the computer opens here as soon as they allow it.</p></div>
<div id="signin" hidden><p>This link is for one e-mail address. Sign in with it to open this computer. This page comes back after that.</p><p><a id="go" href="#">Sign in</a></p></div>
<div id="none" hidden><p>You have no access to this session.</p>${user ? `<p>The session owner must share it with you. Send them this ID:</p><p><code>${esc(user.id)}</code></p>` : ''}</div>
<div id="join" hidden><p id="what"></p><form method="post" action="/${esc(rec.handle)}/${esc(rec.uid)}/invite">
<input type="hidden" name="invite" id="invite" value=""><button type="submit">Connect</button></form></div>
<script>(function () {
var handle = ${js(rec.handle)}, sid = ${js(rec.uid)}, login = ${js(LOGIN_URL_TEMPLATE)}, reasons = ${js(reasons)};
var signedIn = ${user ? 'true' : 'false'}, asking = ${asking ? 'true' : 'false'}, declined = ${js([declined[0], declined[1]])};
function $(id) { return document.getElementById(id); }
function show(id) { ['ask', 'wait', 'signin', 'none', 'join'].forEach(function (x) { $(x).hidden = x !== id; }); }
// Waiting to be let in: ask every few seconds; the computer opens here once the owner allows
function wait() {
    document.querySelector('h1').textContent = 'Waiting for the owner'; show('wait');
    fetch('/' + handle + '/' + sid + '/invite/state', { credentials: 'same-origin', cache: 'no-store' }).then(function (r) { return r.json(); }).then(function (b) {
        if (b.state === 'in') { location.replace(location.pathname); return; }
        if (b.state === 'asking') { setTimeout(wait, 3000); return; }
        document.querySelector('h1').textContent = declined[0]; $('waitmsg').textContent = declined[1];
    }, function () { setTimeout(wait, 5000); });
}
var m = /(?:^#|&)invite=([A-Za-z0-9_-]{20,80})(?=&|$)/.exec(location.hash);
// a link in the URL is judged first (a new link works even while an older request waits)
if (asking && !m) { wait(); return; }
if (!signedIn && !m) { location.replace(login.replace('{url}', encodeURIComponent(location.origin + location.pathname))); return; }
$('go').href = login.replace('{url}', encodeURIComponent(location.href));
if (!m) { show('none'); return; }
$('invite').value = m[1];
fetch('/' + handle + '/' + sid + '/invite/check', { method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ invite: m[1] }) })
    .then(function (r) { return r.json(); })
    .then(function (b) {
        if (!b.ok && b.reason === 'sign-in') { show('signin'); return; }
        if (b.ok && b.waiting) { history.replaceState(null, '', location.pathname); wait(); return; }
        if (b.ok) { $('what').textContent = (b.level === 'control' ? 'You can watch and control this computer' : 'You can watch this computer') + (b.hours ? ' for ' + b.hours + (b.hours === 1 ? ' hour' : ' hours') + ' after you join.' : '.') + (b.ask ? ' The owner lets you in after you press Connect.' : ''); show('join'); return; }
        var t = reasons[b.reason] || reasons.unavailable;
        document.querySelector('h1').textContent = t[0];
        $('ask').innerHTML = '';
        $('ask').appendChild(document.createTextNode(t[1]));
        show('ask');
    })
    .catch(function () { var t = reasons.unavailable; document.querySelector('h1').textContent = t[0]; $('ask').textContent = t[1]; show('ask'); });
})();</script>`);
}

// The state of this browser's (or signed-in person's) request: asking | in | none
app.get('/:handle/:sid/invite/state', (req, res, next) => {
    const { handle, sid } = req.params;
    const rec = SessionStore.isHandle(handle) && SessionStore.isSessionId(sid) ? store.get(sid) : null;
    if (!rec || rec.handle !== handle) return next();
    const caller = req.user || req.guest;
    res.set('Cache-Control', 'no-store');
    if (!caller) return res.json({ state: 'none' });
    if (accessFor(caller, sid).level >= Level.VIEW) return res.json({ state: 'in' });
    res.json({ state: invites.asking(rec, caller.id) ? 'asking' : 'none' });
});

app.get('/:handle/:sid', (req, res, next) => {
    const { handle, sid } = req.params;
    if (!SessionStore.isHandle(handle) || !SessionStore.isSessionId(sid)) return next();
    const rec = store.get(sid);
    if (!rec || rec.handle !== handle) {
        return page(res, 404, 'This link does not exist', () => '<p>The share link is wrong or was removed.</p>');
    }
    // A link of before, with the token in the query: sent on once to the fragment form. Nothing here
    // logs the token; the redirect's own URL has none.
    if (typeof req.query.invite === 'string') {
        return res.redirect(302, `/${rec.handle}/${rec.uid}#invite=${encodeURIComponent(req.query.invite)}`);
    }
    const { level } = accessFor(req.user || req.guest, sid);
    if (level >= Level.VIEW) return sendIndex(res);
    const caller = req.user || req.guest;
    if (caller && invites.asking(rec, caller.id)) return invitePage(res, rec, req.user, { asking: true });
    if (req.user || req.authRejected) {
        if (!req.user) return requireSignedIn(req, res, next);   // a session USSO accepted but we refuse: says why
        return invitePage(res, rec, req.user);
    }
    // signed out: the invitation page sends them to sign-in (keeps the fragment), or to sign-in as is
    return invitePage(res, rec, null);
});

// New guests (Connect without a cookie) per address: 20 in 10 minutes
const newGuestsByIp = new Map();
const recentGuests = (ip) => (newGuestsByIp.get(ip) || []).filter((x) => Date.now() - x < 600_000);
const newGuestAllowed = (ip) => recentGuests(ip).length < 20;
const countNewGuest = (ip) => {
    if (newGuestsByIp.size > 5000) newGuestsByIp.clear();
    newGuestsByIp.set(ip, [...recentGuests(ip), Date.now()]);
};

// The check the invitation page asks, with the token in the body: the same rules as the join
// The link's two POSTs take no sign-in: another site (or a box page) must not send them for a
// visitor's browser (it would land them on the sender's computer). A browser sends Origin on them.
const sameOrigin = (req, res, next) => (originAllowed(req, { allowed: ALLOWED_ORIGINS }) ? next() : res.status(403).json({ ok: false, reason: 'origin' }));
app.post('/:handle/:sid/invite/check', sameOrigin, express.json({ limit: '2kb' }), (req, res, next) => {
    const { handle, sid } = req.params;
    const rec = SessionStore.isHandle(handle) && SessionStore.isSessionId(sid) ? store.get(sid) : null;
    if (!rec || rec.handle !== handle) return res.status(404).json({ ok: false, reason: 'not-found' });
    // Signed out: judged as this browser's guest (or a new one, not made until Connect)
    const user = req.user || req.guest || { id: 'guest_new', guest: true };
    invites.judge({ token: (req.body || {}).invite, rec, user, emailsOf: () => verifiedEmailsOf(req) })
        .then((r) => {
            if (r.ok) return res.json({ ok: true, level: LEVEL_NAME(r.invite.level), hours: r.invite.access_hours || null, ask: !!r.invite.ask, ...(r.waiting ? { waiting: true } : {}) });
            const reason = INVITE_REFUSAL[r.reason] ? r.reason : 'unavailable';
            res.status(INVITE_REFUSAL[reason][2]).json({ ok: false, reason });
        })
        .catch(next);
});

// Joining: the form on the invitation page (the invitee signs in as the invited address)
app.post('/:handle/:sid/invite', sameOrigin, express.urlencoded({ extended: false, limit: '2kb' }), (req, res, next) => {
    const { handle, sid } = req.params;
    const rec = SessionStore.isHandle(handle) && SessionStore.isSessionId(sid) ? store.get(sid) : null;
    if (!rec || rec.handle !== handle) return page(res, 404, 'This link does not exist', () => '<p>The share link is wrong or was removed.</p>');
    const token = (req.body || {}).invite;
    // Signed out: this browser's guest, or a new one whose cookie is given only if the link is accepted
    const fresh = req.user || req.guest ? null : Guest.mintGuest();
    // One address cannot take every place of a link for several (a new browser each time)
    if (fresh && !newGuestAllowed(limitClient(req))) return page(res, 429, 'Too many tries', () => '<p>Wait a few minutes, then open the link again.</p>');
    const user = req.user || req.guest || fresh.user;
    invites.accept({ token, rec, user, emailsOf: () => verifiedEmailsOf(req) })
        .then((r) => {
            if (!r.ok) return refusePage(res, r.reason);
            if (fresh) { fresh.give(res, { secure: guestSecure(req) }); countNewGuest(limitClient(req)); }
            reapplySession(rec.uid);
            res.redirect(303, `/${rec.handle}/${rec.uid}`);
        })
        .catch(next);
});

// ---- Session API (docs/SPEC.md 6) ------------------------------------------------------
const sessionOut = (rec, level) => ({
    uid: rec.uid, desktop: rec.desktop_id || null, handle: rec.handle, title: rec.title, url: '/' + rec.handle + '/' + rec.uid,
    public_permission: rec.public_permission, created_at: rec.created_at, closed_at: rec.closed_at,
    level: P.LEVEL_NAMES[level],
    // The ACL itself only for those who may change it
    ...(level >= Level.MANAGE ? { permissions: rec.permissions.map(e => ({ user_id: e.user_id, level: P.LEVEL_NAMES[e.level] })) } : {}),
});
const sessionApi = express.Router();
sessionApi.use(requireSignedIn, express.json({ limit: '8kb' }));

// Create a share session of a desktop (body.desktop: a dashboard desktop; none: the
// deployment desktop). Layer 1 (who may create sessions) will come from USSO scopes; for
// now, the desktop's owner.
sessionApi.post('/', (req, res) => {
    const desktopId = req.body && typeof req.body.desktop === 'string' ? req.body.desktop : null;
    const { room, level } = accessFor(req.user, null, desktopId);
    if (!room || level < Level.OWNER) return res.status(403).json({ success: false, error: 'only the desktop owner creates sessions' });
    // A box has no screen to share (docs/PLAN-ai-box.md A2)
    if (room.key && D.isBox(store.getDesktop(room.key))) return res.status(409).json({ success: false, error: 'a box has no screen to share' });
    const handle = OWNER_HANDLE || handleFrom(req.user.name) || 'desk';
    const rec = store.create({ ownerId: req.user.id, handle, workspaceId: req.user.workspaceId || null, title: req.body && req.body.title, desktopId: room.key || null });
    record('share.session', { result: 'created', workspace: rec.workspace_id || null, desktop: rec.desktop_id || null, user: req.user.id, detail: {} });
    res.status(201).json(sessionOut(rec, Level.OWNER));
});

sessionApi.get('/', async (req, res) => {
    const owned = store.listOwned(req.user.id).map(r => sessionOut(r, Level.OWNER));
    const shared = store.listSharedWith(req.user.id).map(r => sessionOut(r, P.effectiveLevel(r, req.user.id)));
    // Invitations for this person's verified addresses (owner, 2026-11-29): joined from here, no
    // link needed. USSO down: the list is only without them.
    let invited = [];
    // at most 3 s: a slow USSO must not hold the owner's own list (review 3)
    const late = new Promise((_, no) => setTimeout(() => no(new Error('slow')), 3000).unref());
    try { invited = invites.invitedFor(await Promise.race([verifiedEmailsOf(req), late])); } catch (e) { /* no USSO answer */ }
    res.json({ owned, shared, invited });
});

// The invitee joins an invitation from their own list (Shared with me) -> { url } or { waiting }
sessionApi.post('/invited/:id/accept', (req, res, next) => {
    const row = store.inviteById(String(req.params.id));
    const rec = row ? store.get(row.session_uid) : null;
    if (!rec) return res.status(404).json({ ok: false, reason: 'not-found' });
    invites.accept({ id: row.id, rec, user: req.user, emailsOf: () => verifiedEmailsOf(req) })
        .then((r) => {
            if (!r.ok) {
                const reason = INVITE_REFUSAL[r.reason] ? r.reason : 'unavailable';
                return res.status(INVITE_REFUSAL[reason][2]).json({ ok: false, reason });
            }
            reapplySession(rec.uid);
            res.json({ ok: true, url: `/${rec.handle}/${rec.uid}`, ...(r.waiting ? { waiting: true } : {}) });
        })
        .catch(next);
});

function loadSession(req, res, min) {
    const { level, rec } = accessFor(req.user, req.params.sid);
    if (!rec || level < min) { res.status(404).json({ success: false, error: 'no such session' }); return null; }
    return { rec, level };
}

sessionApi.get('/:sid', (req, res) => {
    const s = loadSession(req, res, Level.VIEW);
    if (s) res.json(sessionOut(s.rec, s.level));
});

// Public link and title: the owner
sessionApi.patch('/:sid', (req, res) => {
    const s = loadSession(req, res, Level.VIEW);
    if (!s) return;
    if (s.level < Level.OWNER) return res.status(403).json({ success: false, error: 'only the owner' });
    const body = req.body || {};
    if (body.public_permission !== undefined) {
        if (!P.PUBLIC_PERMISSIONS.includes(body.public_permission)) return res.status(400).json({ success: false, error: 'public_permission: none | view' });
        store.setPublic(s.rec.uid, body.public_permission);
        record('share.public', { result: 'changed', workspace: s.rec.workspace_id || null, desktop: s.rec.desktop_id || null, user: req.user.id, detail: { public: body.public_permission } });
        reapplySession(s.rec.uid);
    }
    res.json(sessionOut(store.get(s.rec.uid), s.level));
});

// Add, change or remove (level "none") one user
sessionApi.put('/:sid/permissions', (req, res) => {
    const s = loadSession(req, res, Level.VIEW);
    if (!s) return;
    // A lent home computer: only its owner changes who is in (a guest never lets others in or raises them)
    if (s.rec.desktop_id && D.isHome(store.getDesktop(s.rec.desktop_id)) && s.level < Level.OWNER) return res.status(403).json({ success: false, error: 'only the owner' });
    const userId = String((req.body && req.body.user_id) || '').trim();
    const level = P.parseLevel(req.body && req.body.level);
    if (!userId || userId.length > 64 || level === null) return res.status(400).json({ success: false, error: 'user_id and level (none|view|point|edit|manage)' });
    if (!P.canGrant(s.rec, req.user.id, userId, level)) return res.status(403).json({ success: false, error: 'not allowed' });
    store.setPermission(s.rec.uid, userId, level);
    record('share.permission', { result: 'changed', workspace: s.rec.workspace_id || null, desktop: s.rec.desktop_id || null, user: req.user.id, detail: { ...(isUssoId(userId) ? { member: userId } : {}), level: P.LEVEL_NAMES[level] ?? String(req.body.level) } });
    reapplySession(s.rec.uid);
    res.json(sessionOut(store.get(s.rec.uid), s.level));
});

// The e-mail to a person shared by address (owner, 2026-11-29), through the notification service
// (NOTIFY_URL). One try, not queued: the invitation is also in their Shared with me. An event says
// how it went (the error code only, never the address or the text).
const inviteMailer = createNotifySender(process.env.NOTIFY_URL || '', { token: process.env.NOTIFY_TOKEN || '' });
function mailInvite(rec, invite, owner, path) {
    const ev = (result, code = null) => record('share.mail', { result, workspace: rec.workspace_id || null, desktop: rec.desktop_id || null, user: owner.id, detail: { invite: invite.id, ...(code ? { code } : {}) } });
    if (!inviteMailer) return ev('skipped', 'no_sender');
    const base = (process.env.APP_URL || '').replace(/\/+$/, '');
    const who = plainWords(owner.name) || 'Someone';
    const what = invite.level === 'control' ? 'use' : 'watch';
    const title = plainWords(rec.title) ? `«${plainWords(rec.title)}»` : 'a computer';
    const text = [
        `${who} شما را به ${title} در میز ابری دعوت کرد.`,
        'با همین ایمیل وارد شوید؛ در بخش «Sharing» با «Join» وصل می‌شوید، یا این لینک را باز کنید:',
        base + path, '',
        `${who} invited you to ${what} ${title} on abrdesk.`,
        'Sign in with this e-mail address: it is under Sharing (Join), or open the link above.',
    ].join('\n');
    inviteMailer({ to: invite.email, subject: `${who} shared a computer with you · abrdesk`, text })
        .then(() => ev('sent'), (e) => ev('failed', (e && e.code) || 'error'));
}

// Invitations by e-mail (card #11): the owner invites, sees and revokes. The link is shown once.
sessionApi.post('/:sid/invites', (req, res, next) => {
    const s = loadSession(req, res, Level.VIEW);
    if (!s) return;
    if (s.level < Level.OWNER) return res.status(403).json({ success: false, error: 'only the owner' });
    try {
        // a home computer is never lent without an end (owner, 2026-11-26)
        const home = !!s.rec.desktop_id && D.isHome(store.getDesktop(s.rec.desktop_id));
        const { invite, token } = invites.create(s.rec, req.body || {}, req.user.id, { requireHours: home });
        if (invite.email) mailInvite(s.rec, invite, req.user, `/${s.rec.handle}/${s.rec.uid}#invite=${token}`);
        // the token is in the fragment: a browser does not send it, so no server or proxy log has it
        res.status(201).json({ invite, url: `/${s.rec.handle}/${s.rec.uid}#invite=${token}` });
    } catch (e) {
        if (e instanceof InviteError) return res.status(e.status).json({ success: false, error: e.message });
        next(e);
    }
});
sessionApi.get('/:sid/invites', (req, res) => {
    const s = loadSession(req, res, Level.VIEW);
    if (!s) return;
    if (s.level < Level.OWNER) return res.status(403).json({ success: false, error: 'only the owner' });
    res.json({ invites: invites.list(s.rec) });
});
// The owner lets in a person who asks (a link that asks). Refusing them is the DELETE below.
sessionApi.post('/:sid/invites/:id/allow', (req, res, next) => {
    const s = loadSession(req, res, Level.VIEW);
    if (!s) return;
    if (s.level < Level.OWNER) return res.status(403).json({ success: false, error: 'only the owner' });
    try {
        const invite = invites.allow(s.rec, req.params.id, req.user.id);
        reapplySession(s.rec.uid);
        res.json({ invite });
    } catch (e) {
        if (e instanceof InviteError) return res.status(e.status).json({ success: false, error: e.message });
        next(e);
    }
});
sessionApi.delete('/:sid/invites/:id', (req, res, next) => {
    const s = loadSession(req, res, Level.VIEW);
    if (!s) return;
    if (s.level < Level.OWNER) return res.status(403).json({ success: false, error: 'only the owner' });
    try {
        const invite = invites.revoke(s.rec, req.params.id, req.user.id);
        reapplySession(s.rec.uid);
        res.json({ invite });
    } catch (e) {
        if (e instanceof InviteError) return res.status(e.status).json({ success: false, error: e.message });
        next(e);
    }
});

// The owner removes an entry that ended from the list (owner, 2026-11-29): 409 while it still works
sessionApi.post('/:sid/invites/:id/remove', (req, res, next) => {
    const s = loadSession(req, res, Level.VIEW);
    if (!s) return;
    if (s.level < Level.OWNER) return res.status(403).json({ success: false, error: 'only the owner' });
    try {
        const out = invites.forget(s.rec, req.params.id, req.user.id);
        reapplySession(s.rec.uid);
        res.json(out);
    } catch (e) {
        if (e instanceof InviteError) return res.status(e.status).json({ success: false, error: e.message });
        next(e);
    }
});

sessionApi.post('/:sid/close', (req, res) => {
    const s = loadSession(req, res, Level.VIEW);
    if (!s) return;
    if (s.level < Level.OWNER) return res.status(403).json({ success: false, error: 'only the owner' });
    store.close(s.rec.uid);
    reapplySession(s.rec.uid);
    res.json(sessionOut(store.get(s.rec.uid), s.level));
});
app.use('/api/sessions', sessionApi);

// ---- Dashboard (docs/SPEC.md 8.4): the owner creates and runs desktops ------------------
// The orchestrator (8.3) builds the containers; the gateway keeps the records and the
// rooms. Owner only for now (customers later, with quotas). Off without ORCH_URL.
const ORCH_URL = (process.env.ORCH_URL || '').replace(/\/+$/, '');
const ORCH_TOKEN = process.env.ORCH_TOKEN || '';
const DASHBOARD_ON = !!ORCH_URL;
if (DASHBOARD_ON && (Buffer.byteLength(ORCH_TOKEN) < 32 || Buffer.byteLength(DESKTOP_SECRET) < 32)) {
    console.error('ORCH_URL is set: ORCH_TOKEN and DESKTOP_SECRET must be 32+ bytes');
    process.exit(1);
}

// The desktop's workspace on calls by id (k3s finds its namespace from it, D14)
const wsQuery = (d) => (d.workspace_id ? `?workspace=${encodeURIComponent(d.workspace_id)}` : '');

// requestId: the gateway request's id, passed on (x-request-id) so one operation can be followed
async function orchestrate(method, p, body, requestId = null) {
    // A home computer never reaches the orchestrator (docs/PLAN-home-computer.md I11)
    Home.assertNotHome(store, p, body);
    let r;
    try {
        r = await fetch(ORCH_URL + p, {
            // On a self-host's Docker the first start after 1.82 copies the computer's files (minutes)
            method, signal: AbortSignal.timeout(!SAAS && /\/start(\?|$)/.test(p) ? 3600000 : 120000), timeout: false,
            headers: { authorization: 'Bearer ' + ORCH_TOKEN, 'content-type': 'application/json', ...(requestId ? { 'x-request-id': requestId } : {}) },
            body: body ? JSON.stringify(body) : undefined,
        });
    } catch (e) {
        M.orchErrors.inc();
        throw e;
    }
    const out = await r.json().catch(() => ({}));
    if (!r.ok) { M.orchErrors.inc(); throw new Error(out.error || 'orchestrator answered ' + r.status); }
    noteOsUser(method, p, body, out);
    noteAndroidFiles(method, p, body, out);
    return out;
}

// The same for a rebuild: while the orchestrator still works on this computer (a step asked by the
// gateway before this one, or a start), it is asked again for up to 5 minutes, not taken as failed
async function orchestrateWhenFree(...args) {
    for (const end = Date.now() + 5 * 60000; ;) {
        try { return await orchestrate(...args); }
        catch (e) { if (e.message !== 'busy' || Date.now() > end) throw e; }
        await new Promise((r) => setTimeout(r, 3000));
    }
}

// An Android computer's state says whether its Deployment has the agent that takes files
// (androidFiles; orchestrator/kube.js). Kept like the user above: the Files panel follows it.
function noteAndroidFiles(method, p, body, out) {
    if (!out || typeof out.androidFiles !== 'boolean') return;
    const m = STATE_PATH_RE.exec(p);
    const id = m && (m[1] || (method === 'POST' && body && body.id));
    if (!id || typeof id !== 'string') return;
    try {
        const d = store.getDesktop(id);
        if (d && store.setDesktopAndroidFiles(id, out.androidFiles)) record('desktop.android_files', { result: out.androidFiles ? 'on' : 'off', workspace: d.workspace_id, desktop: id });
    } catch (e) {
        console.warn('android files not kept:', id, e.message);
    }
}

// Every answer of the orchestrator that is a computer's state (create, state, start, stop,
// recreate, reinstall) says the user of the image the computer runs (`user`). It is kept at
// once, here, for every caller: the RDP sign-in and VS Code's folder use the stored one, and a
// computer built again on another image answers its new user before any page can connect.
// Other answers (memory, health, disk, pair, capacity) are not states.
const STATE_PATH_RE = /^\/desktops(?:\/([A-Za-z0-9_-]+)(?:\/(?:start|stop|recreate|reinstall))?)?(?:\?|$)/;
function noteOsUser(method, p, body, out) {
    if (!out || !D.validOsUser(out.user)) return;
    const m = STATE_PATH_RE.exec(p);
    const id = m && (m[1] || (method === 'POST' && body && body.id));
    if (!id || typeof id !== 'string') return;
    try {
        const d = store.getDesktop(id);
        // Windows' user is not the Linux image's: nothing to keep (osUserOf answers udesk)
        if (!d || d.kind !== 'plasma') return;
        const from = D.osUserOf(d);
        if (store.setDesktopOsUser(id, out.user) && from !== out.user) record('desktop.os_user', { result: 'changed', workspace: d.workspace_id, desktop: id, detail: { from, to: out.user } });
    } catch (e) {
        // Not kept: the sign-in goes on with the user stored before; said, never silent
        console.warn('desktop user not kept:', id, e.message);
    }
}

// Desktops being built or rebuilt right now (create, IP change): not ready until done,
// even while an old container still answers
const building = new Set();
// Computers with an in-flight IP change or delete (before build() starts): blocks concurrent
// mutations without triggering stopAfterBuild while payment or delete is still awaiting.
const ipBusy = new Set();
// In-memory reservation counts per country while POST /:id/ip awaits payment (never persisted
// to desktops/ip_stock, so a crash before payment leaves zero dirty IP state).
const ipReserving = new Map();
const isMutating = (id) => building.has(id) || ipBusy.has(id);
// Stops asked while a build runs: done when it ends (afterBuild)
const stopAfterBuild = new Set();
// Desktops last seen ready by /:id/state, so the list shows "ready" without asking again
// (forgotten on stop, rebuild, delete; a gateway restart forgets all: the page asks)
const seenReady = new Set();
// A running computer's memory for the "memory full" notice (owner 2026-11-02: Chrome
// crashed at the 4 GB limit), from the orchestrator (metrics-server), asked at most every
// 15 s per computer. Crossing into "high" is logged once (desktop.memory_high).
const MEMORY_TTL_MS = 15000;
const memoryCache = new Map();
async function memoryOf(d) {
    const hit = memoryCache.get(d.id);
    if (hit && Date.now() - hit.at < MEMORY_TTL_MS) return hit.value;
    const m = await orchestrate('GET', `/desktops/${d.id}/memory${wsQuery(d)}`);
    const value = { used: m.used ?? null, limit: m.limit ?? null, high: memoryHigh(m.used, m.limit) };
    if (value.high && !(hit && hit.value.high)) {
        M.memoryHigh.inc();
        console.log(JSON.stringify({ event: 'desktop.memory_high', desktop: d.id, workspace: d.workspace_id, used: value.used, limit: value.limit }));
    }
    memoryCache.set(d.id, { at: Date.now(), value });
    return value;
}
const NO_MEMORY = { used: null, limit: null, high: false };

// ---- Billing (docs/SPEC.md 9.2 D5): on when the accounting service and the gateway's USSO
// agent (web/usso-agent.js; deploy/usso-agent/README.md) are set ----
function billingAgent(env = process.env) {
    if (!env.ACCOUNTING_URL || !env.USSO_AGENT_ID || !env.USSO_AGENT_KEY_FILE) return null;
    try {
        return new UssoAgent({ ussoUrl: env.USSO_BASE_URL, agentId: env.USSO_AGENT_ID, privateKeyPem: fs.readFileSync(env.USSO_AGENT_KEY_FILE), scopes: ACCOUNTING_SCOPES });
    } catch (e) {
        console.error('billing off: the USSO agent cannot start:', e.message);
        return null;
    }
}
// BILLING=off (self-host): no accounting at all, so nothing is charged and no wallet is kept
const ussoAgent = SELF.billingOff ? null : billingAgent();
const accounting = ussoAgent ? new Accounting({ url: process.env.ACCOUNTING_URL, agent: ussoAgent }) : null;
const PRICES = loadPrices();
// An event: one JSON log line, and a row in the owner's panel (recent events; web/admin.js).
// fields: result, workspace, desktop, user, detail (small; never secrets or customer content)
function record(type, { result = null, workspace = null, desktop = null, user = null, detail = null } = {}) {
    console.log(JSON.stringify({ event: type, result, workspace, desktop, user, ...(detail || {}) }));
    try { store.addEvent({ type, result, workspace, desktop, user, detail }); } catch (e) { console.warn('event not kept:', e.message); }
}
// Credit codes (web/vouchers.js): with billing only
const vouchers = accounting ? new Vouchers({ store, accounting, log: ({ event, workspace, user, result, ...detail }) => record(event, { result, workspace, user, detail }) }) : null;
// Hourly rental (web/hourly.js; docs/SPEC.md 9.2 D15): the same orchestrator calls as the routes
// Messages to owners outside the panel (web/notices.js, card #68). The sender is the abrdesk
// notification service (notify/, web/notify-client.js) at NOTIFY_URL. Without NOTIFY_URL nothing
// is sent: the messages wait in owner_notices.
// The deletion date is read at send time: a computer that is paid or gone gets no message (null)
const notices = new OwnerNotices({
    store, send: createNotifySender(process.env.NOTIFY_URL || '', { token: process.env.NOTIFY_TOKEN || '' }), personOf: (ws, u) => personOf(ws, u), record,
    deadlineFor: (row) => {
        const d = row.desktop_id ? store.getDesktop(row.desktop_id) : null;
        if (!d || d.unpaid_since == null) return null;
        return { at: d.billing_mode === 'hourly' ? deleteAtOf(d) : deleteAt(d, store.warnedAt(d.id, d.unpaid_since), Date.now()) };
    },
});
// A message for a computer's owner, queued once (its own row per owner, kind and subject)
const noticeOf = (m) => notices.enqueue({ kind: m.kind, ownerId: m.desktop.owner_id, workspaceId: m.desktop.workspace_id, desktopId: m.desktop.id, subject: m.subject, data: m.data });
const hourly = accounting ? new HourlyBilling({
    store, accounting, prices: PRICES, record, notify: noticeOf,
    hooks: {
        start: async (d) => { await orchestrate('POST', `/desktops/${d.id}/start${wsQuery(d)}`, buildSpec(d)); seenReady.delete(d.id); },
        stop: async (d) => { closeRoom(d.id, 'stopped'); seenReady.delete(d.id); await orchestrate('POST', `/desktops/${d.id}/stop${wsQuery(d)}`); },
        remove: (d, by) => removeComputer(d, by),
        returnMonth: (d) => returnPayment(monthKey(d)),
        // running | stopped | missing: what the orchestrator says a computer is (a start intent is settled by it)
        state: async (d) => (await orchestrate('GET', `/desktops/${d.id}${wsQuery(d)}`)).state,
    },
    connected: (id) => rooms.connected(id),
    // What keeps a computer's billing stuck is for the operator: counted and sent to GlitchTip
    alert: (msg, detail) => {
        M.billingErrors.inc();
        reporter.capture(new Error(msg), { level: 'error', tags: { source: 'billing-hourly' }, extra: detail });
        console.warn('billing alert:', msg, JSON.stringify(detail));
    },
}) : null;
// A hourly step failed: ours (the wallet or the payment service; 503, try again), else the answer of the step itself
const hourlyFail = (res, e, needed) => (e && e.name === 'BillingUnavailable'
    ? (M.billingErrors.inc(), reporter.capture(e, { level: 'warning', tags: { source: 'billing-hourly' } }), console.warn('billing:', e.message), res.status(503).json({ success: false, error: 'billing unavailable, try again' }))
    : billingError(res, e, needed));
// The card payment service (web/ipg; docs/SPEC.md 9.5): the workspace's saved card pays what
// the wallet lacks. Off without IPG_URL and IPG_TOKEN (then the wallet alone, as before).
const { IpgClient } = require('./ipg-client');
const ipg = process.env.IPG_URL && process.env.IPG_TOKEN ? new IpgClient({ url: process.env.IPG_URL, token: process.env.IPG_TOKEN }) : null;
// Pay from the wallet; short -> the saved card pays the difference first (auto-pay)
// Every payment goes through here. Its amount and description are fixed under its key on
// first use, so a retry sends accounting exactly the same transfer (store migration 11).
// When the customer could not pay, nothing reached accounting: the quote is dropped.
async function pay(ws, amount, { key, description }) {
    checkAmount(amount);                  // a price that is not a number is never "nothing to pay"
    if (SELF.billingOff) return null;     // BILLING=off: free, nothing to pay or refund
    const existing = store.getChargeQuote(key);
    if (!existing && amount === 0) return null;
    const q = existing ? { ...existing, reused: true } : store.chargeQuote(key, ws, amount, description);
    if (!(q.amount > 0)) return null;
    try { return await chargeWithAutopay(accounting, ipg, ws, q.amount, { key, description: q.description, retry: !!q.reused }); }
    catch (e) {
        // Only drop a fresh quote that never sent a proposal to accounting; a reused quote
        // may already be recorded by accounting under `key` (even with status "error"), so
        // keeping its fixed amount and description prevents 409 idempotency conflicts on retry.
        if (customerCannotPay(e) && !q.reused) store.dropChargeQuote(key);
        throw e;
    }
}
// A package or an own size, paid before it is made. The payment is marked as not delivered until
// the change is saved (store.deliver), so its money is never lost: the same change asked again
// finds it, another change of this computer gives it back first, and one never asked again is given
// back by the billing round (returnUndelivered). -> what was charged ({ amount, key }), or null
// keyOf(): its payment key now (another one after a payment under it went back)
async function payChange(d, amount, { keyOf, description }) {
    checkAmount(amount);
    let key = keyOf();
    for (const p of store.pendingPayments(d.id)) if (p.type !== 'ip' && p.key !== key) await reconcilePending(p.key);
    // Marked first: an old price that turns out to be payable is taken for a moment, and must go back if its answer is lost
    if (store.getChargeQuote(key)) store.setPending(key, d.workspace_id, amount);
    if (await dropOldPrice(key, amount)) key = keyOf();
    if (amount === 0 && !store.getChargeQuote(key)) return null;
    store.setPending(key, d.workspace_id, amount);
    try { await pay(d.workspace_id, amount, { key, description }); }
    finally { if (!store.getChargeQuote(key)) store.dropChargeQuote('pending:' + key); }   // the customer could not pay: nothing was sent
    const q = store.getChargeQuote(key);   // a retry pays what the first try asked: that is what a refund gives back
    return q && q.amount > 0 ? { amount: q.amount, key } : null;
}
// The payment key of a move to package `to` in this period: a move that was refunded and is bought
// again is a new charge, and a payment whose answer was lost keeps its key
const packageKey = (d, to) => store.payKey(`package:${d.id}:${to}:${d.paid_until}`);
// The payment key of the month a computer pays next: its first, or the one after its paid period
const monthKey = (d) => store.payKey(`desktop:${d.id}:${d.paid_until || 'first'}`);
const publicBase = (req) => (process.env.APP_URL || `${req.protocol}://${req.get('host')}`).replace(/\/+$/, '');
const monthlyOf = (d) => monthlyFor(d, PRICES);
// SaaS without billing: refuse what costs money (create, add an IP, start an unpaid one)
const billingClosed = (res) => {
    const why = billingGate(SAAS, !!accounting);
    if (why) res.status(503).json({ success: false, error: why });
    return !!why;
};
// A card problem that is ours (payment service down, wallet not credited yet) is counted
// and reported like any billing failure, and answered 503 (try again), not 402
const cardOurs = (e) => e instanceof CardProblem && ['unavailable', 'processing', 'paid_not_credited', 'paid_but_short'].includes(e.status);
// The customer's side: not enough money, or their card would not pay (else the failure is ours)
const customerCannotPay = (e) => e instanceof InsufficientFunds || (e instanceof CardProblem && !cardOurs(e));
const billingError = (res, e, needed, extra = {}) => (e instanceof CardProblem
    ? (cardOurs(e) && (M.billingErrors.inc(), reporter.capture(e, { level: 'warning', tags: { source: 'billing-card', card: e.status } })),
        res.status(cardOurs(e) ? 503 : 402).json({ success: false, error: e.message, card: e.status, needed, available: e.available, ...extra }))
    : e instanceof InsufficientFunds
    ? res.status(402).json({ success: false, error: 'insufficient balance', needed, available: e.available })
    : (M.billingErrors.inc(), reporter.capture(e, { level: 'warning', tags: { source: 'billing' } }), console.warn('billing:', e.message), res.status(502).json({ success: false, error: 'billing unavailable', ...extra })));

// Pay the next period of a desktop (renewal, or turning on after it ended). The key is the
// period's start, so a retry or a second gateway never charges the same month twice.
async function renew(d, now = Date.now()) {
    if (D.isHome(d)) throw new Error('a home computer is never billed');
    // Under the computer's billing lock (web/hourly.js): a switch to hourly cannot land between the check and the payment
    return hourly ? hourly.locked(d.id, () => renewNow(d.id, now)) : renewNow(d.id, now);
}
async function renewNow(id, now) {
    if (isMutating(id)) return null;
    ipBusy.add(id);
    try {
        // The row is read again here (a switch may have changed it since the list was read); null = not renewed
        const d = store.getDesktop(id);
        if (!renewable(d)) return null;
        // Paid meanwhile (another renewal had the lock): the month after it is not paid too
        if (d.paid_until && d.paid_until > now) return null;
        // Settle unsettled refunds and payments that were never delivered before checking renewal
        // funds, so their money is back in time to pay renewal
        await replayRefunds(d.id);
        for (const p of store.pendingPayments(d.id)) {
            if (p.type !== 'ip' || !isCurrentPeriodIpKey(d, p.key, now)) await reconcilePending(p.key);
        }
        const from = Math.max(d.paid_until || now, now - PERIOD_MS);
        // Never paid (the first month failed on our side): the first month's key, settled now
        await pay(d.workspace_id, monthlyOf(d), { key: monthKey(d), description: d.paid_until ? `${d.name}: monthly renewal` : `${d.name}: first month` });
        return store.setPaidUntil(d.id, Math.max(from, now) + PERIOD_MS);
    } finally {
        ipBusy.delete(id);
    }
}

// The last reinstall of a computer, for a day: running, done (keepFiles says what stayed) or failed
const reinstalls = new Map();
const reinstallNotice = (id) => { const r = reinstalls.get(id); return r && Date.now() - r.at < 24 * 3600 * 1000 ? r : null; };
const desktopOut = (d) => ({
    ...publicView(d), url: '/d/' + d.id, building: building.has(d.id), ownSize: d.vcpus != null,
    // A Linux computer: where its VS Code opens (the dashboard shows the link with the add-on)
    ...(d.kind === 'plasma' ? { codeUrl: codeUrlOf(d) } : {}),
    ...(upgradeNotice(d.id) ? { upgrade: upgradeNotice(d.id) } : {}),
    ...(reinstallNotice(d.id) ? { reinstall: reinstallNotice(d.id) } : {}),
    ready: d.status === 'running' && !building.has(d.id) && seenReady.has(d.id),
    addons: addonsOut(d),
    ...(accounting && d.paid_until ? { monthly: monthlyOf(d), paidUntil: d.paid_until, unpaid: !!d.unpaid_since } : {}),
    // An unpaid monthly computer: the deletion date (web/unpaid.js); none while the switch is off
    ...(accounting && d.unpaid_since != null && d.billing_mode !== 'hourly' && UNPAID_DELETE ? { deleteAt: deleteAt(d, store.warnedAt(d.id, d.unpaid_since)) } : {}),
    billing: d.billing_mode || 'monthly', switchTo: d.switch_to || null,
    ...(d.billing_mode === 'hourly' ? { hourly: { ...hourlyRates(d, PRICES), warned: !!d.hourly_warned } } : {}),
    // An AI coding box: its web address (null while the setting is off; A3 makes it answer)
    ...(D.isBox(d) ? { address: boxAddress(d) } : {}),
});
// The workspace a dashboard call acts in (docs/SPEC.md 9.1): in SaaS mode the workspace
// of the caller's USSO session (one session per workspace); otherwise the owner alone,
// whose desktops form one workspace keyed by the owner's id.
function workspaceOf(req) {
    if (!req.user) return null;
    if (SAAS) return req.user.workspaceId || null;
    if (oidc) return req.user.id;          // each person's own computers, nobody else's
    return isOwnerUser(req) ? req.user.id : null;
}
// The caller's role in that workspace (docs/SPEC.md 9.2 D10, web/roles.js): from the USSO
// roles of this session; owner mode: the owner is the owner
const roleOf = (req) => (SAAS ? R.roleFrom(req.user.roles) : (oidc || isOwnerUser(req) ? 'owner' : null));
const callerOf = (req) => ({ id: req.user.id, role: roleOf(req) });

// A request's id: the caller's x-request-id when it is a plain one, else a new one. It goes into
// the events of the request, to the orchestrator and back in the answer, so one operation can be
// followed from the page to the cluster.
const requestIdOf = (req) => {
    const sent = String(req.get('x-request-id') || '');
    return /^[A-Za-z0-9_-]{1,64}$/.test(sent) ? sent : 'req-' + SessionStore.newId();
};
const desktopApi = express.Router();
desktopApi.use(requireSignedIn, (req, res, next) => {
    if (!DASHBOARD_ON) return res.status(404).json({ success: false, error: 'no dashboard here' });
    if (!workspaceOf(req)) return res.status(403).json({ success: false, error: SAAS ? 'no workspace in this session' : 'only the owner' });
    req.requestId = requestIdOf(req);
    res.set('x-request-id', req.requestId);
    next();
}, express.json({ limit: '4kb' }));
// What only one size has no use for a box: a package, a size, a reinstall (docs/PLAN-ai-box.md A2)
const BOX_ONE_SIZE = 'a box has one size (2 cores, 4 GB, 20 GB)';

// A desktop of the caller's workspace that the caller may use, or a 404 answer (a member
// does not learn that another member's computer exists)
function ownDesktop(req, res) {
    const d = store.getDesktop(req.params.id);
    if (!d || d.workspace_id !== workspaceOf(req) || !R.mayUse(d, callerOf(req))) { res.status(404).json({ success: false, error: 'no such desktop' }); return null; }
    return d;
}

// The same, for what only a cloud computer has (package, size, state, IP, start and stop):
// a home computer is answered 409 and goes no further (no orchestrator, no billing)
function cloudDesktop(req, res) {
    const d = ownDesktop(req, res);
    if (d && D.isHome(d)) { res.status(409).json({ success: false, error: 'not for a home computer' }); return null; }
    return d;
}

// The caller's own Windows license declaration in this workspace (card 73): no Windows computer
// is made without one. PUT {type, owned}; an activation key is refused (never logged or kept).
// The event keeps who, which type, when and the request id (x-request-id, or a new one).
desktopApi.get('/windows-license', (req, res) => {
    const license = store.windowsLicense(workspaceOf(req), req.user.id);
    res.json({ license, types: D.WINDOWS_LICENSE_TYPES, ...(license ? { allowed: !D.windowsLicenseError(license, 'shared') } : {}) });
});
desktopApi.put('/windows-license', (req, res) => {
    if (!R.can(roleOf(req), 'computers.use')) return res.status(403).json({ success: false, error: 'this role has no computers' });
    const sent = String(req.get('x-request-id') || '');
    const requestId = /^[A-Za-z0-9_-]{1,64}$/.test(sent) ? sent : ('winlic-' + SessionStore.newId());
    const b = req.body || {};
    let license;
    try { D.validateWindowsLicense(b); license = store.declareWindowsLicense({ workspaceId: workspaceOf(req), userId: req.user.id, type: b.type, owned: b.owned, requestId }); }
    catch (e) {
        record('license.declare', { result: 'refused', workspace: workspaceOf(req), user: req.user.id, detail: { requestId, error: e.message.slice(0, 120) } });
        return res.status(400).json({ success: false, error: e.message, requestId });
    }
    record('license.declare', { result: 'ok', workspace: workspaceOf(req), user: req.user.id, detail: { type: license.type, owned: license.owned, requestId } });
    res.json({ license, allowed: !D.windowsLicenseError(license, 'shared') });
});

desktopApi.get('/', (req, res) => res.json({ desktops: R.visibleComputers(store.listWorkspaceDesktops(workspaceOf(req)), callerOf(req)).map(desktopOut) }));

// ---- Package upgrade (owner 2026-11-03: "ask for more resources and the computer runs
// with them") ----
// A running computer moves to a bigger package: checked against the server's real free
// memory, the price difference for the rest of the paid period is charged, the computer is
// rebuilt with the new limits (files kept, open programs close) and must become ready
// within a few minutes. If it does not, it goes back to its old package and the charge is
// refunded (web/upgrade.js). Each step is logged as desktop.package_upgrade with one op id.
const upgrader = createUpgrader({
    orchestrate: orchestrateWhenFree, store, buildSpec, wsQuery, building, seenReady, stopAfterBuild,
    // The refund is owed from the moment the computer goes back: both are saved in one step
    rollBack: (d, paid, back) => store.db.transaction(() => {
        store.setOpenChange(d.id, { kind: 'rebuild' });   // the old size still has to be built
        if (paid) store.markRefund(paid.key, 'refund:' + paid.key, d.workspace_id, paid.amount, `${d.name}: package upgrade did not run`);
        return back();
    })(),
    refund: (d, paid) => sendRefund(store.getChargeQuote('refund:' + paid.key)),
    settled: (id) => store.closeOpenChange(id),
    log: (o) => {
        console.log(JSON.stringify(o));
        const result = { ready: 'done', stopped_meanwhile: 'done', rolled_back: 'rolled_back', rollback_failed: 'rollback_failed', refund_failed: 'refund_failed' }[o.stage];
        if (result) M.upgrades.inc({ result });
        if (result || o.stage === 'refunded') {
            record(o.event, { result: o.stage, workspace: o.workspace, desktop: o.desktop, user: o.user ?? null, detail: { op: o.op, from: o.from, to: o.to, amount: o.amount ?? null } });
        }
        if (['apply_failed', 'rollback_failed', 'refund_failed'].includes(o.stage)) {
            reporter.capture(new Error(`package upgrade ${o.stage}: ${o.error || ''}`.trim()), {
                level: o.stage === 'apply_failed' ? 'warning' : 'error',
                tags: { source: 'package-upgrade', stage: o.stage },
                extra: { op: o.op, desktop: o.desktop, workspace: o.workspace, from: o.from, to: o.to, amount: o.amount },
            });
        }
    },
});

// A changed computer is rebuilt in the background (upgrader.run). change: { from, paid, op, back,
// event, user }: what it needs, stored with the new size (store.deliver). back: the own size to
// return to if it does not come up ({ config }), or null: the package `from`.
const runChange = (d, c) => upgrader.run(d, c.from, c.paid, c.op, c.back ? (id) => store.setDesktopConfig(id, c.back.config, { force: true }) : null, { event: c.event, user: c.user });
// At the start: what the gateway before this one was building is built again, so a change that was
// paid is delivered, or undone and refunded; never only saved (money review 2026-12-27)
function finishOpenChanges() {
    for (const c of store.openChanges()) {
        const d = store.getDesktop(c.id);
        // Stopped meanwhile (or gone): its next start builds it as it is saved
        if (!d || d.status !== 'running') { store.closeOpenChange(c.id); continue; }
        record('desktop.build', { result: 'resumed', workspace: d.workspace_id, desktop: d.id, user: c.user ?? null, detail: { how: c.kind } });
        if (c.kind === 'change') runChange(d, c); else build(d, 'recreate', c.user ?? null);
    }
    // Paid (or free, or by the hour) and never built; one whose first month is not known as paid: renewDue
    for (const d of store.listStuckBuilds()) {
        if (accounting && d.billing_mode !== 'hourly' && !d.paid_until) continue;
        record('desktop.build', { result: 'resumed', workspace: d.workspace_id, desktop: d.id, detail: { how: 'create' } });
        build(d, 'recreate');
    }
}

// Once a minute: is the orchestrator answering, how much memory the computers' server
// has free, and each running computer's memory (for the gauges and the memory alerts)
let orchUp = null, serverAvailable = null;
// Each running computer's pods (orchestrator health: ready, restarts, evictions), for the
// computer alerts. Read once a minute; a reading older than 3 minutes is no longer a gauge.
const healthCache = new Map();
const healthErrors = metrics.counter('abrdesk_computer_health_errors_total', 'Health checks of running computers that failed (the orchestrator, or no read right on pods)');
// Each running Linux computer's disk use and size (orchestrator disk), for the "disk nearly
// full" alert: the size is asked of the cluster, not enforced (card «سقف دیسک هر کامپیوتر»)
const diskCache = new Map();
const diskErrors = metrics.counter('abrdesk_computer_disk_errors_total', 'Disk readings of running computers that failed (the orchestrator, or no read right on pod logs)');
let monitorBusy = false;
async function monitorTick() {
    // One pass at a time: a slow cluster must not stack passes (review 2026-11-13)
    if (monitorBusy) return;
    monitorBusy = true;
    try {
        // Closed support chats older than 90 days are deleted (web/support-chat.js); not tied to the orchestrator
        try { supportChat.purgeClosed(); } catch (e) { console.warn('support chat purge:', e.message); }
        try { store.deleteDeviceReports(Date.now() - require('./device-support').LIMITS.keepMs); } catch (e) { console.warn('device reports purge:', e.message); }
        await monitorPass();
    } finally { monitorBusy = false; }
}
async function monitorPass() {
    // Down: no reading either (web/capacity.js), so the panel does not show the last one as current
    const capacity = await checkCapacity(() => orchestrate('GET', '/capacity'));
    orchUp = capacity.up;
    serverAvailable = capacity.memAvailable;
    if (!capacity.up) return;
    const running = store.listRunningDesktops();
    // Stopped computers leave the gauges at once
    const ids = new Set(running.map((d) => d.id));
    for (const id of healthCache.keys()) if (!ids.has(id)) healthCache.delete(id);
    for (const d of running) {
        // A computer being built is not ready on purpose: no reading until it ends
        if (building.has(d.id)) { healthCache.delete(d.id); continue; }
        await memoryOf(d).catch(() => null);
        try {
            const value = await orchestrate('GET', `/desktops/${d.id}/health${wsQuery(d)}`);
            healthCache.set(d.id, { at: Date.now(), workspace: d.workspace_id || '', kind: d.kind, value });
        } catch (e) {
            healthErrors.inc();
        }
        // Disk use of a Linux computer (Windows: its disk file has a fixed size of its own)
        if (d.kind === 'plasma' || D.isBox(d)) {
            const prev = diskCache.get(d.id);
            try {
                diskCache.set(d.id, { workspace: d.workspace_id || '', value: await orchestrate('GET', `/desktops/${d.id}/disk${wsQuery(d)}`) });
            } catch (e) {
                diskErrors.inc();
                // The last reading stays until it is too old; none: the computer shows as not watched
                if (!prev) diskCache.set(d.id, { workspace: d.workspace_id || '', value: null });
            }
        }
    }
    for (const id of diskCache.keys()) if (!ids.has(id)) diskCache.delete(id);
}
if (DASHBOARD_ON) { setTimeout(monitorTick, 10000); setInterval(monitorTick, 60000); }
metrics.gauge('abrdesk_computers', 'Computers by status', () => store.countDesktopsByStatus().map((r) => [{ status: r.status }, r.n]));
metrics.gauge('abrdesk_computers_building', 'Computers being built or rebuilt now', () => building.size);
metrics.gauge('abrdesk_orchestrator_up', 'The orchestrator answered the last check (1) or not (0)', () => (orchUp === null ? NaN : orchUp));
metrics.gauge('abrdesk_server_memory_available_bytes', "Free memory (MemAvailable) on the computers' server", () => (serverAvailable === null ? NaN : serverAvailable));
metrics.gauge('abrdesk_computer_memory_ratio', 'Memory used / limit of each running computer (last reading, at most 3 minutes old)', () => {
    const fresh = Date.now() - 180000;
    return [...memoryCache].filter(([, h]) => h.at > fresh && h.value.used !== null && h.value.limit)
        .map(([id, h]) => [{ desktop: id }, h.value.used / h.value.limit]);
});
const healthFresh = () => { const cut = Date.now() - 180000; return [...healthCache].filter(([, h]) => h.at > cut); };
metrics.gauge('abrdesk_computer_not_ready_seconds', 'Seconds a running computer\'s newest pod has not been ready (0: ready)', () => healthFresh()
    .filter(([, h]) => typeof h.value.notReadySeconds === 'number')
    .map(([id, h]) => [{ desktop: id, workspace: h.workspace, kind: h.kind }, h.value.notReadySeconds]));
metrics.gauge('abrdesk_computer_restarts', 'Restarts of the desktop container of a running computer (its newest pod; a new pod counts from 0)', () => healthFresh()
    .filter(([, h]) => typeof h.value.restartCount === 'number')
    .map(([id, h]) => [{ desktop: id, workspace: h.workspace }, h.value.restartCount]));
metrics.gauge('abrdesk_computer_problem', 'A running computer has this problem now (1): crash_loop, image_pull, oom, evicted, rejected', () => healthFresh()
    .flatMap(([id, h]) => problemsOf(h.value).map((reason) => [{ desktop: id, workspace: h.workspace, reason }, 1])));
metrics.gauge('abrdesk_computer_disk_ratio', 'Disk used / disk size of each running Linux computer (a reading at most 15 minutes old)', () => [...diskCache]
    .flatMap(([id, h]) => { const r = diskRatio(h.value); return r === null ? [] : [[{ desktop: id, workspace: h.workspace }, r]]; }));
metrics.gauge('abrdesk_computer_disk_unwatched', 'A running Linux computer has no fresh disk reading (1): its use is not known', () => [...diskCache]
    .filter(([, h]) => diskRatio(h.value) === null).map(([id, h]) => [{ desktop: id, workspace: h.workspace }, 1]));
const upgradeNotice = (id) => upgrader.notice(id);

// The bigger packages this computer can move to, with what each costs now and per month
function upgradeOptions(d) {
    const cur = monthlyOf(d);
    return Object.keys(TIERS).filter((t) => !upgradeError(d.tier, t)).map((t) => {
        const monthly = monthlyOf({ ...d, tier: t });
        return { tier: t, ...TIERS[t], monthly, dueNow: accounting && d.paid_until ? Math.max(0, prorate(monthly - cur, d.paid_until)) : 0 };
    });
}

desktopApi.get('/:id/package', (req, res) => {
    const d = cloudDesktop(req, res);
    if (!d) return;
    if (D.isBox(d)) return res.json({ current: { tier: null, ...D.resourcesOf(d), monthly: monthlyOf(d) }, options: [], currency: CURRENCY });
    // A computer with its own size is not on a package: show its real size and no package moves (review 2026-11-10)
    if (d.vcpus != null) return res.json({ current: { tier: null, ...D.resourcesOf(d), monthly: monthlyOf(d) }, options: [], currency: CURRENCY });
    res.json({ current: { tier: d.tier, ...TIERS[d.tier], monthly: monthlyOf(d) }, options: upgradeOptions(d), currency: CURRENCY });
});

desktopApi.post('/:id/package', (req, res) => {
    const d0 = cloudDesktop(req, res);
    if (!d0) return;
    return changeAlone(d0.id, res, (d) => upgradePackage(d, req, res));
});
// One paid change of a computer at a time, under its lock (web/hourly.js), as renewal and the IP: the
// size, the period and the build state are read inside it, so a renewal is never priced with the old
// size while the new one is paid for the end of the old period, and two changes are never both paid
// (M1). Held (ipBusy) through the payment, until the rebuild (building) takes it over: meanwhile a
// stop, a start and a delete are refused, not kept for a rebuild that may never come.
function changeAlone(id, res, fn) {
    const run = async () => {
        const d = store.getDesktop(id);
        if (!d) return res.status(404).json({ success: false, error: 'no such desktop' });
        if (isMutating(id)) return res.status(409).json({ success: false, error: 'busy: the desktop is being built' });
        ipBusy.add(id);
        try { return await fn(d); }
        finally { ipBusy.delete(id); }
    };
    if (ipBusy.has(id)) return res.status(409).json({ success: false, error: 'busy: the desktop is being updated' });   // said at once, not after a wait for the lock
    return Promise.resolve(hourly ? hourly.locked(id, run) : run()).catch((e) => {
        console.warn('change:', e.message);
        reporter.capture(e, { level: 'error', tags: { source: 'desktop-change' }, extra: { desktop: id } });
        if (!res.headersSent) res.status(500).json({ success: false, error: 'the change failed: try again' });
    });
}
async function upgradePackage(d, req, res) {
    if (D.isBox(d)) return res.status(409).json({ success: false, error: BOX_ONE_SIZE });
    const to = String((req.body || {}).tier || '');
    const why = upgradeError(d.tier, to);
    if (why) return res.status(400).json({ success: false, error: why });
    if (d.billing_mode === 'hourly') return res.status(409).json({ success: false, error: 'switch to monthly first: a computer billed by the hour keeps its size' });
    if (d.vcpus != null) return res.status(409).json({ success: false, error: 'this computer has its own configuration; reset it to a package first' });
    if (d.status !== 'running') return res.status(409).json({ success: false, error: 'turn the computer on first' });
    if (billingClosed(res)) return;
    // A month that ended (or is unpaid) is renewed first, as for the IP and the own size
    if (accounting && (dueOnStart(d, SAAS) || d.unpaid_since != null)) return res.status(409).json({ success: false, error: 'renew first' });
    const op = crypto.randomUUID();
    const from = d.tier;
    // Room on the server for the extra memory (real free memory, not the cluster's count)
    const extra = (TIERS[to].memoryGb - TIERS[from].memoryGb) * 1024 ** 3;
    let cap;
    try { cap = await orchestrate('GET', '/capacity'); } catch (e) { cap = {}; }
    if (!fitsOnServer(extra, cap.memAvailable)) {
        record('desktop.package_upgrade', { result: 'refused', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { op, from, to, cause: 'no_room', available: cap.memAvailable ?? null, extra } });
        return res.status(409).json({ success: false, error: 'no room on the server' });
    }
    let paid = null;
    if (accounting && d.paid_until) {
        const amount = Math.max(0, prorate(monthlyOf({ ...d, tier: to }) - monthlyOf(d), d.paid_until));
        try { paid = await payChange(d, amount, { keyOf: () => packageKey(d, to), description: `${d.name}: upgrade to ${to}` }); }
        catch (e) {
            record('desktop.package_upgrade', { result: customerCannotPay(e) ? 'cannot_pay' : 'billing_failed', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { op, from, to, amount, error: String(e.message).slice(0, 200) } });
            return billingError(res, e, amount);
        }
    }
    // Not saved (it throws): the payment stays marked as not delivered, so a retry finds it or it goes back
    const change = { kind: 'change', from, paid, op, back: null, event: 'desktop.package_upgrade', user: req.user.id };
    d = store.deliver(paid && paid.key, () => store.setDesktopTier(d.id, to), change);
    record('desktop.package_upgrade', { result: 'started', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { op, from, to, amount: paid ? paid.amount : 0 } });
    closeRoom(d.id, 'package changed');
    runChange(d, change);
    res.status(202).json(desktopOut(d));
}

// A computer's own configuration (docs/PLAN-open-source.md 5.1), first slice: the platform
// owner only, no charge. {vcpus, ramGb, diskGb}, or {reset: true} for the package again.
// Rebuilt like a package upgrade (files kept); if it does not come up, the old one returns.
desktopApi.put('/:id/config', (req, res) => {
    if (!isPlatformAdmin(req)) return res.status(403).json({ success: false, error: 'only the platform owner' });
    const d = cloudDesktop(req, res);
    if (d) return changeConfig(d, req.body || {}, req, res);
});
const changeConfig = (d, b, req, res) => changeAlone(d.id, res, (row) => setConfig(row, b, req, res));
// Also the owner's panel, for any workspace's computer (web/admin.js)
async function setConfig(d, b, req, res) {
    if (D.isHome(d)) return res.status(409).json({ success: false, error: 'not for a home computer' });
    if (D.isBox(d)) return res.status(409).json({ success: false, error: BOX_ONE_SIZE });
    if (d.billing_mode === 'hourly') return res.status(409).json({ success: false, error: 'switch to monthly first: a computer billed by the hour keeps its size' });
    const before = D.resourcesOf(d);
    let next = null, after = D.resourcesOf({ tier: d.tier });
    if (!b.reset) {
        try { next = D.validateConfig({ vcpus: b.vcpus, ramGb: b.ramGb, diskGb: b.diskGb }, d.kind); }
        catch (e) { return res.status(400).json({ success: false, error: e.message }); }
        after = { cpus: next.vcpus, memoryGb: next.ramGb, diskGb: next.diskGb };
    }
    // The disk only grows (a smaller one could cut off files), also back to a package
    if (after.diskGb < before.diskGb) return res.status(400).json({ success: false, error: 'disk can only grow' });
    if (d.status !== 'running') return res.status(409).json({ success: false, error: 'turn the computer on first' });
    const op = crypto.randomUUID();
    const extra = (after.memoryGb - before.memoryGb) * 1024 ** 3;
    if (extra > 0) {
        let cap;
        try { cap = await orchestrate('GET', '/capacity'); } catch (e) { cap = {}; }
        if (!fitsOnServer(extra, cap.memAvailable)) {
            record('desktop.config_change', { result: 'refused', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { op, cause: 'no_room', available: cap.memAvailable ?? null, extra } });
            return res.status(409).json({ success: false, error: 'no room on the server' });
        }
    }
    const prev = D.resourcesOf(d);
    const hadConfig = d.vcpus != null;
    // If it does not come up, the old memory and cores return; the disk never shrinks (the
    // volume already grew and cannot go back), so it keeps the larger size
    const change = { kind: 'change', from: d.tier, paid: null, op, back: { config: D.configRollback({ prev, after, hadConfig, tier: d.tier }) }, event: 'desktop.config_change', user: req.user.id };
    d = store.deliver(null, () => store.setDesktopConfig(d.id, next, { force: true }), change);
    record('desktop.config_change', { result: 'started', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { op, from: before, to: after } });
    closeRoom(d.id, 'configuration changed');
    runChange(d, change);
    res.status(202).json(desktopOut(d));
}

// ---- The customer's own size (card #50, owner 2026-11-13) ----
// A Linux computer with its own size changes it from its page. Priced like a package move:
// the difference of the two monthly prices for the rest of the paid month is charged first.
// Then the computer is rebuilt with the new size; if it does not come up, the old size comes
// back and the charge is refunded (web/upgrade.js). A smaller size costs nothing now: the new
// price applies from the next renewal, and the rest of the month is not refunded. The disk
// only grows. Windows keeps its size (its disk is built fixed).
// The plan of a change, or [status, message] when it is not allowed. Pure checks, no money.
// alone: asked by the change itself, which holds the computer already (changeAlone)
function ownSizePlan(d, b, alone = false) {
    if (d.kind === 'windows' || d.kind === 'android') return { refuse: [409, `${D.KIND_NAME[d.kind]} computers cannot change their size: their disk is built fixed. Choose a bigger package instead.`] };
    if (D.isBox(d)) return { refuse: [409, BOX_ONE_SIZE] };
    if (d.billing_mode === 'hourly') return { refuse: [409, 'switch to monthly first: a computer billed by the hour keeps its size'] };
    if (d.vcpus == null) return { refuse: [409, 'this computer is on a package: use Make it bigger'] };
    if (!alone && isMutating(d.id)) return { refuse: [409, 'busy: the desktop is being built'] };
    if (d.status !== 'running') return { refuse: [409, 'turn the computer on first'] };
    // A month that ended (or is unpaid) is renewed first, as for add-ons: the renewal prices the next
    // month with the size it has, so a change now would be priced against a period not running
    if (accounting && (!d.paid_until || d.paid_until <= Date.now() || d.unpaid_since != null)) return { refuse: [409, 'renew first'] };
    let next;
    try { next = D.validateConfig({ vcpus: b.vcpus, ramGb: b.ramGb, diskGb: b.diskGb }, d.kind); }
    catch (e) { return { refuse: [400, e.message] }; }
    const before = D.resourcesOf(d);
    if (next.vcpus === before.cpus && next.ramGb === before.memoryGb && next.diskGb === before.diskGb) return { refuse: [400, 'that is the size it has now'] };
    // The disk stays as it is for now: the cluster cannot grow a claim (local-path has no volume expansion), and a
    // rollback after a grown claim would leave the computer unstartable. Cores and memory only.
    if (next.diskGb !== before.diskGb) return { refuse: [400, OWN_DISK_NOT_YET] };
    const monthly = monthlyOf(d);
    const nextMonthly = monthlyOf({ ...d, vcpus: next.vcpus, ram_gb: next.ramGb, disk_gb: next.diskGb });
    const dueNow = accounting && d.paid_until ? Math.max(0, prorate(nextMonthly - monthly, d.paid_until)) : 0;
    return { next, after: { cpus: next.vcpus, memoryGb: next.ramGb, diskGb: next.diskGb }, before, monthly, nextMonthly, dueNow };
}
const sizeOut = (r) => ({ cpus: r.cpus, memoryGb: r.memoryGb, diskGb: r.diskGb });
const OWN_DISK_NOT_YET = 'Changing the disk size is not available yet; cores and memory can be changed.';
// The computer's owner only: anyone else who may see it (an owner or admin of the workspace) gets 404
function myComputer(req, res) {
    const d = cloudDesktop(req, res);
    if (!d) return null;
    if (d.owner_id !== req.user.id) { res.status(404).json({ success: false, error: 'no such desktop' }); return null; }
    return d;
}

// What the change would cost, before anything is done (the page shows it before the button)
desktopApi.post('/:id/size/quote', (req, res) => {
    const d = myComputer(req, res);
    if (!d) return;
    const p = ownSizePlan(d, req.body || {});
    if (p.refuse) return res.status(p.refuse[0]).json({ success: false, error: p.refuse[1] });
    res.json({ current: { ...sizeOut(p.before), monthly: p.monthly }, next: { ...sizeOut(p.after), monthly: p.nextMonthly }, dueNow: p.dueNow, currency: CURRENCY });
});

// {vcpus, ramGb, diskGb}: the customer's own size. Charged first, then rebuilt (see above).
desktopApi.put('/:id/size', (req, res) => {
    const d = myComputer(req, res);
    if (d) return changeAlone(d.id, res, (row) => changeSize(row, req, res));
});
async function changeSize(d, req, res) {
    const p = ownSizePlan(d, req.body || {}, true);
    if (p.refuse) return res.status(p.refuse[0]).json({ success: false, error: p.refuse[1] });
    // The price the customer saw (GET quote): a different one is not charged; they see the new price first
    const expected = (req.body || {}).expectedDueNow;
    if (typeof expected !== 'number') return res.status(400).json({ success: false, error: 'see the price first' });
    // The price only falls while the page is open (less of the month is left): what was shown or less is
    // charged as it is now; only a higher price is refused
    if (p.dueNow - expected > 0.005) {
        record('desktop.config_change', { result: 'refused', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { cause: 'price_changed', from: sizeOut(p.before), to: sizeOut(p.after), expected, dueNow: p.dueNow } });
        return res.status(409).json({ success: false, error: 'the price changed, see the new price', dueNow: p.dueNow });
    }
    if (billingClosed(res)) return;
    const op = crypto.randomUUID();
    const from = sizeOut(p.before), to = sizeOut(p.after);
    const { id, workspace_id: ws, name } = d;
    // Nothing changed: the refusal is recorded
    const refused = (cause, extra = {}) => {
        record('desktop.config_change', { result: 'refused', workspace: ws, desktop: id, user: req.user.id, detail: { op, cause, from, to, ...extra } });
    };
    if (p.next.ramGb > p.before.memoryGb) {
        let cap;
        try { cap = await orchestrate('GET', '/capacity'); } catch (e) { cap = {}; }
        if (!fitsOnServer((p.next.ramGb - p.before.memoryGb) * 1024 ** 3, cap.memAvailable)) {
            refused('no_room', { available: cap.memAvailable ?? null });
            return res.status(409).json({ success: false, error: 'no room on the server' });
        }
    }
    let paid = null;
    if (p.dueNow > 0) {
        // The key names the target and the change counter: a payment that failed for another size is never reused, and the same change bought again later is a new charge
        const keyOf = () => `size:${id}:${d.paid_until}:${store.getDesktop(id).size_changes}:${p.next.vcpus}-${p.next.ramGb}-${p.next.diskGb}`;
        try { paid = await payChange(d, p.dueNow, { keyOf, description: `${name}: own size ${to.cpus}/${to.memoryGb}/${to.diskGb}` }); }
        catch (e) {
            refused('payment', { amount: p.dueNow });
            return billingError(res, e, p.dueNow);
        }
    }
    // Back to the old size if it does not come up: the same own size, exactly as it was
    const change = { kind: 'change', from: d.tier, paid, op, back: { config: { vcpus: p.before.cpus, ramGb: p.before.memoryGb, diskGb: p.before.diskGb } }, event: 'desktop.config_change', user: req.user.id };
    let saved = null, saveError = null;
    try { saved = store.deliver(paid && paid.key, () => store.setDesktopConfig(id, p.next, { force: true }), change); }
    catch (e) { saveError = e; }
    if (saveError) {
        // Nothing was saved: the money taken goes back, and the change counter moves on so a retry is a new charge
        // (store.markRefund). One that fails here is sent again by the billing round
        if (paid) await returnPayment(paid.key, `${name}: own size was not set`)
            .catch((r) => reporter.capture(r, { level: 'error', tags: { source: 'size-refund' }, extra: { desktop: id, amount: paid.amount } }));
        refused('store', { amount: paid ? paid.amount : 0, error: String(saveError.message).slice(0, 200) });
        return res.status(500).json({ success: false, error: 'the size could not be saved; nothing changed' });
    }
    d = saved;
    record('desktop.config_change', { result: 'started', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { op, from, to, amount: paid ? paid.amount : 0 } });
    closeRoom(d.id, 'configuration changed');
    runChange(d, change);
    res.status(202).json(desktopOut(d));
}

// The record the orchestrator builds from. The proxy: the computer's own residential line,
// else a shared datacenter line (store.egressOf), so nothing goes out from the server's IP
// (owner, 2026-10-30). Without any line it still goes out directly, and the log says so.
function buildSpec(d) {
    const proxy = store.egressOf(d.id);
    if (!proxy) console.warn(`egress: no shared line; computer ${d.id} goes out from the server IP`);
    const own = D.resourcesOf(d);
    const custom = d.vcpus != null && d.ram_gb != null && d.disk_gb != null;
    const addons = A.idsOf(d.addons).filter((id) => A.addonFits(id, d.kind));
    // The paid add-ons' memory (not the ones the price already had: those take none)
    const addonMemoryGb = A.addonMemoryGb(A.idsOf(d.paid_addons).filter((id) => A.addonFits(id, d.kind)));
    // A box's name is its hostname in the cluster (a computer's name stays here)
    return { kind: d.kind, tier: d.tier, proxy, workspace: d.workspace_id || null, addons, addonMemoryGb, version: d.version ?? null, screen_path: d.screen_path || 'guacd',...(custom ? { vcpus: own.cpus, ramGb: own.memoryGb, diskGb: own.diskGb } : {}), ...(D.isBox(d) ? { name: d.name } : {}) };
}

// The enrolment's texts for a cloud computer (link shows them; no person approves it: docs/cloud-own-screen.md D2)
const CLOUD_ENROL = { account: 'c•••@abrdesk', workspace: 'Cloud' };

// Build in the background: the page gets the record at once (status creating) and asks
// /:id/state until it is ready. A failed build leaves status error (retry with start).
// requestId: the request that asked for the build (its events and the orchestrator's call carry it)
function build(d, how = 'create', by = null, keep = null, requestId = null) {
    const reinstall = how === 'reinstall';
    const p = how === 'create' ? '/desktops' : reinstall ? `/desktops/${d.id}/reinstall` : `/desktops/${d.id}/recreate`;
    const rid = requestId ? { requestId } : {};
    building.add(d.id);
    seenReady.delete(d.id);
    // Kept until it ends: a gateway started after a crash rebuilds it then (finishOpenChanges)
    if (how === 'recreate') store.setOpenChange(d.id, { kind: 'rebuild', user: by });
    orchestrateWhenFree('POST', p, { id: d.id, ...buildSpec(d), ...(reinstall ? { keep } : {}) }, requestId)
        .then(async () => {
            M.builds.inc({ how, result: 'ok' });
            record('desktop.build', { result: 'done', workspace: d.workspace_id, desktop: d.id, user: by, detail: { how, ...rid } });
            if (reinstall) {
                reinstalls.set(d.id, { state: 'done', keepFiles: keep, at: Date.now() });
                record('desktop.reinstall', { result: 'done', workspace: d.workspace_id, desktop: d.id, user: by, detail: { keep } });
            }
            // A reset took the connector's key with the disk: a cloud computer on the link screen enrols again now (finding 5)
            if (reinstall && !keep && cloudScreen) await cloudScreen.enrolAfterReset(store.getDesktop(d.id), CLOUD_ENROL);
            const cur = store.getDesktop(d.id);
            const next = afterBuild(cur && { status: cur.status, stopWanted: stopAfterBuild.has(d.id) });
            stopAfterBuild.delete(d.id);
            if (next === 'running') {
                if (hourly && cur.billing_mode === 'hourly') await hourly.markRunning(d.id);
                else store.setDesktopStatus(d.id, 'running');
            }
            if (next === 'stop') {
                await orchestrate('POST', `/desktops/${d.id}/stop${wsQuery(d)}`);
                if (cur.status !== 'stopped') store.setDesktopStatus(d.id, 'stopped');
            }
        })
        .catch(async (e) => {
            M.builds.inc({ how, result: 'failed' });
            // The running time up to the failure is kept as owed, whatever the wallet does (the stop instant first)
            if (hourly && (store.getDesktop(d.id) || {}).billing_mode === 'hourly') {
                await hourly.noteStop(d.id);
                await hourly.settle(d.id).catch(() => {});
            }
            record('desktop.build', { result: 'failed', workspace: d.workspace_id, desktop: d.id, user: by, detail: { how, ...rid, error: String(e.message).slice(0, 200) } });
            if (reinstall) {
                reinstalls.set(d.id, { state: 'failed', keepFiles: keep, at: Date.now(), error: String(e.message).slice(0, 200) });
                record('desktop.reinstall', { result: 'failed', workspace: d.workspace_id, desktop: d.id, user: by, detail: { keep, error: String(e.message).slice(0, 200) } });
                if (!keep && cloudScreen && store.getDesktop(d.id)) cloudScreen.resetFailed(store.getDesktop(d.id));
            }
            reporter.capture(e, { tags: { source: 'build', how }, extra: { desktop: d.id, workspace: d.workspace_id } });
            console.warn(how + ' desktop:', e.message);
            const cur = store.getDesktop(d.id);
            if (cur && cur.status !== 'error') store.setDesktopStatus(d.id, 'error');
        })
        .finally(() => { building.delete(d.id); store.closeOpenChange(d.id); });
}

// The Windows declaration that allowed a make, kept with its event: the declaration's own row
// is replaced by a later one (card 73, review 2026-11-15)
function licenseOf(d) {
    if (d.kind !== 'windows') return {};
    const l = store.windowsLicense(d.workspace_id, d.owner_id);
    return l ? { license: { type: l.type, requestId: l.requestId } } : {};
}

// {name, kind, tier, ipCountry}: a residential IP from the stock (docs/SPEC.md 9.2 D4). Or
// {name, kind, vcpus, ramGb, diskGb} for the customer's own size (all three, or none).
// A raw proxy URL is accepted from this server's administrator only (staging tests), never shown back.
desktopApi.post('/', async (req, res) => {
    if (!R.can(roleOf(req), 'computers.use')) return res.status(403).json({ success: false, error: 'this role has no computers' });
    if (billingClosed(res)) return;
    if ((req.body || {}).billing === 'hourly' && !accounting) return res.status(503).json({ success: false, error: 'billing unavailable: hourly computers need billing' });
    const rid = { requestId: req.requestId };
    if ((req.body || {}).kind === 'android' && !ANDROID_ON) {
        record('desktop.create', { result: 'refused', workspace: workspaceOf(req), user: req.user.id, detail: { kind: 'android', cause: 'android_off', ...rid } });
        return res.status(503).json({ success: false, error: 'Android computers are not set up yet' });
    }
    // A box nobody could reach is not sold (no web address set, or no cluster to run it)
    if ((req.body || {}).kind === D.BOX_KIND && !BOXES_ON) {
        record('desktop.create', { result: 'refused', workspace: workspaceOf(req), user: req.user.id, detail: { kind: 'box', cause: 'boxes_off', ...rid } });
        return res.status(503).json({ success: false, error: 'boxes are not set up yet' });
    }
    // key: made by the order form (a UUID). The same form sent again (a double click, or a retry after a
    // lost answer) is the same order: the computer it made, never a second one paid beside it
    const sent = (req.body || {}).key;
    if (sent != null && !(typeof sent === 'string' && /^[A-Za-z0-9_-]{16,64}$/.test(sent))) return res.status(400).json({ success: false, error: 'key: 16-64 letters, digits, "-" or "_"' });
    const formKey = sent ? JSON.stringify([workspaceOf(req), req.user.id, sent]) : null;
    const made = formKey && store.desktopOfForm(formKey);
    if (made) return res.status(200).json(desktopOut(made));
    let d;
    try {
        const b = req.body || {};
        if (b.proxy && !b.ipCountry && !isPlatformAdmin(req)) throw new Error('proxy: choose a country instead; an own address is for the administrator of this server');
        if (b.ipCountry) {
            const c = D.validCountry(b.ipCountry);
            if (store.freeIpCount(c) - (ipReserving.get(c) || 0) <= 0) throw new Error(`no free IP in ${c}`);
        }
        d = store.createDesktop({ ownerId: req.user.id, workspaceId: workspaceOf(req), name: b.name, kind: b.kind, tier: b.tier, vcpus: b.vcpus, ramGb: b.ramGb, diskGb: b.diskGb, ipCountry: b.ipCountry || null, proxy: b.ipCountry ? null : (b.proxy || null), billing: b.billing, version: b.version, formKey });
    } catch (e) {
        if ((req.body || {}).kind === D.BOX_KIND) record('desktop.create', { result: 'refused', workspace: workspaceOf(req), user: req.user.id, detail: { kind: 'box', error: String(e.message).slice(0, 120), ...rid } });
        return res.status(e.message.startsWith('no free IP') || e.message.startsWith('box name is taken') ? 409 : 400).json({ success: false, error: e.message });
    }
    // Held from the first moment the computer exists until its build takes over: while it is being
    // paid it cannot be deleted, turned on or changed (its money would be lost, or paid twice; M5)
    ipBusy.add(d.id);
    try { return await payAndBuild(d, req, res, rid); }
    finally { ipBusy.delete(d.id); }
});
async function payAndBuild(d, req, res, rid) {
    // Hourly: nothing is prepaid; the wallet must hold two hours of the running rate, else nothing is made
    if (d.billing_mode === 'hourly') {
        let gate;
        try { gate = await hourly.checkStart(d.id); }
        catch (e) {
            store.deleteDesktop(d.id);
            record('desktop.create', { result: 'billing_failed', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { billing: 'hourly', error: String(e.message).slice(0, 200) } });
            return hourlyFail(res, e, 0);
        }
        if (!gate.ok) {
            store.deleteDesktop(d.id);
            record('desktop.create', { result: 'refused', workspace: d.workspace_id, user: req.user.id, detail: { billing: 'hourly', needed: gate.needed, available: gate.available } });
            return res.status(402).json({ success: false, error: 'insufficient balance', needed: gate.needed, available: gate.available });
        }
        record('desktop.create', { result: 'hourly', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { kind: d.kind, ...licenseOf(d), ...rid } });
        build(d, 'create', req.user.id, null, req.requestId);
        return res.status(201).json(desktopOut(d));
    }
    // Prepaid: the first month is paid before anything is built
    if (accounting) {
        const needed = monthlyOf(d);
        try {
            await pay(d.workspace_id, needed, { key: monthKey(d), description: `${d.name}: first month` });
        } catch (e) {
            // The customer could not pay: nothing was charged, the computer is not made.
            // Ours (accounting or the card service failed; money may have moved): it is
            // kept, not built, unpaid; turning it on settles the same first-month key.
            if (customerCannotPay(e)) store.deleteDesktop(d.id);      // frees its IP line too
            else { store.setDesktopStatus(d.id, 'stopped'); console.log(JSON.stringify({ event: 'billing.first_month_pending', desktop: d.id, workspace: d.workspace_id, error: e.message })); }
            record('desktop.create', { result: customerCannotPay(e) ? 'cannot_pay' : 'billing_failed', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { amount: needed, kind: d.kind, error: e.message, ...rid } });
            // Kept: the page sends the person to it, not to make (and pay) another one
            return billingError(res, e, needed, customerCannotPay(e) ? {} : { desktop: { id: d.id } });
        }
        d = store.setPaidUntil(d.id, Date.now() + PERIOD_MS);
        record('desktop.create', { result: 'paid', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { amount: needed, kind: d.kind, ...licenseOf(d), ...rid } });
    } else record('desktop.create', { result: 'free', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { kind: d.kind, ...rid } });
    build(d, 'create', req.user.id, null, req.requestId);
    res.status(201).json(desktopOut(d));
}

// Is it ready to connect? creating -> building; running -> ask the orchestrator
desktopApi.get('/:id/state', async (req, res) => {
    const d = cloudDesktop(req, res);
    if (!d) return;
    if (d.status !== 'running' || building.has(d.id)) return res.json({ status: d.status, ready: false, building: building.has(d.id) });
    try {
        const s = await orchestrate('GET', `/desktops/${d.id}${wsQuery(d)}`);
        if (s.ready) seenReady.add(d.id); else seenReady.delete(d.id);
        const memory = s.ready ? await memoryOf(d).catch(() => NO_MEMORY) : NO_MEMORY;
        res.json({ status: s.state === 'running' ? 'running' : d.status, ready: !!s.ready, memory });
    } catch (e) {
        res.status(502).json({ success: false, error: e.message });
    }
});

desktopApi.patch('/:id', (req, res) => {
    const d = ownDesktop(req, res);
    if (!d) return;
    try { res.json(desktopOut(store.renameDesktop(d.id, (req.body || {}).name))); }
    catch (e) { res.status(400).json({ success: false, error: e.message }); return; }
    record('desktop.rename', { result: 'done', workspace: d.workspace_id, desktop: d.id, user: req.user.id });
});

const isCurrentPeriodIpKey = (d, key, now = Date.now()) => !!(
    d && d.billing_mode === 'monthly' && d.paid_until && d.paid_until > now
    && (key === `ip:${d.id}:${d.paid_until}` || key.startsWith(`ip:${d.id}:${d.paid_until}:`))
);
// Is what a payment was for there now? (Its key says what: package, size, ip or addon)
function wasDelivered(payKey) {
    const [type, id, ...what] = payKey.split(':');
    const d = store.getDesktop(id);
    if (!d) return false;
    if (type === 'package') return d.vcpus == null && d.tier === what[0];
    if (type === 'size') return `${d.vcpus}-${d.ram_gb}-${d.disk_gb}` === what[2];
    if (type === 'ip') return !!(d.ip_country || d.proxy);
    if (type === 'addon') { const r = store.addonRow(id, what[0]); return !!r && r.state === 'on' && r.seq === Number(what[1]); }
    return false;
}
// Give back a payment that was not delivered (an IP of an earlier period, a package or size never
// made, a month of a computer that is deleted) without ever triggering card autopay:
// - If accounting already committed it (lost response), `transfer` returns 200 completed at $0
//   extra cost, and we record + issue its refund back to the wallet.
// - If accounting never committed it and the wallet is short, `transfer` throws AccountingRefused
//   with status 'error' -> 'refused': no money moved. The quote is kept (accounting recorded the
//   error proposal under `payKey` and its original description, so dropping it would cause 409 on
//   rename + retry).
// - If accounting never committed it and the wallet had funds, `transfer` + immediate `refund`
//   net to $0 (and if refund fails, the persisted `refund:` quote is replayed automatically).
// - If accounting is unreachable or the proposal is still 'processing', throws so the caller
//   retries later without stranding money.
async function returnPayment(payKey, description) {
    const q = store.getChargeQuote(payKey);
    if (SELF.billingOff || !q || !(q.amount > 0)) return null;
    if (!accounting) throw Object.assign(new Error('billing unavailable'), { name: 'BillingUnavailable' });
    try {
        await accounting.transfer(q.workspace_id, q.amount, { key: payKey, description: q.description });
    } catch (e) {
        if (e.name === 'AccountingRefused' && e.proposalStatus === 'error') return 'refused';
        throw e;
    }
    await sendRefund(store.markRefund(payKey, 'refund:' + payKey, q.workspace_id, q.amount, description || `${q.description}: not delivered`));
    return 'refunded';
}
// The same, and a payment that moved no money is over too: its key is never used again, so what is
// asked later is paid at the price of that moment, not at the one kept here
async function endPayment(payKey, description) {
    const q = store.getChargeQuote(payKey);
    const out = await returnPayment(payKey, description);
    if (out === 'refused') store.db.transaction(() => { store.markRefund(payKey, 'refund:' + payKey, q.workspace_id, 0, 'not paid'); store.markRefundSettled('refund:' + payKey, q.workspace_id); })();
    return out;
}
// Before a payment under `key`: one kept from an earlier try at another price ends first (given back if
// it was made). -> true: `key` is over, the payment needs the next one
async function dropOldPrice(key, amount) {
    const q = store.getChargeQuote(key);
    if (SELF.billingOff || !q || !(q.amount > 0) || q.amount === amount) return false;
    await endPayment(key);
    return true;
}
// The switch to monthly, paid at the price of the computer as it is now. A payment of it whose answer
// was lost, at another price (an IP or an add-on changed since), goes back first: it never buys more
// than it was for. When no money had moved, its key is only retired.
async function paySwitch(d, amount, { key, description }) {
    if (await dropOldPrice(key, amount)) key = switchKey(store, d);
    return pay(d.workspace_id, amount, { key, description });
}
// Send a stored refund (store.markRefund) and mark it settled once accounting took it
async function sendRefund(rq) {
    if (!accounting) throw Object.assign(new Error('billing unavailable'), { name: 'BillingUnavailable' });
    await accounting.refund(rq.workspace_id, rq.amount, { key: rq.key, description: rq.description });
    store.markRefundSettled(rq.key, rq.workspace_id);
}
// A payment marked as not delivered (store.setPending) goes back. keepPendingOnRefusal: the mark
// stays when no money had moved (for DELETE before remove), else it is cleared.
async function reconcilePending(payKey, { keepPendingOnRefusal = false } = {}) {
    if (SELF.billingOff) return null;
    // Re-verify the pending marker under the caller's ipBusy guard so a stale snapshot never
    // refunds what was delivered while another key was awaiting accounting.
    if (!store.getChargeQuote('pending:' + payKey)) return null;
    // Made already: a gateway of the release before (after a rollback) delivers and leaves the mark
    if (wasDelivered(payKey)) { store.dropChargeQuote('pending:' + payKey); return null; }
    const q = store.getChargeQuote(payKey);
    const out = await (keepPendingOnRefusal ? returnPayment : endPayment)(payKey, q && payKey.startsWith('ip:') ? `${q.description.replace(/: residential IP$/, '')}: residential IP not assigned` : undefined);
    if (out === null || (out === 'refused' && !keepPendingOnRefusal)) store.dropChargeQuote('pending:' + payKey);
    return out;
}
// Replay any unsettled refunds for a desktop (idempotent in accounting; marks settled once accepted)
async function replayRefunds(desktopId) {
    if (SELF.billingOff) return;
    for (const rq of store.refundQuotes(desktopId)) await sendRefund(rq);
}
async function replayAllPendingRefunds() {
    if (!accounting || SELF.billingOff) return;
    for (const rq of store.allPendingRefunds()) {
        if (store.getChargeQuote('settled:' + rq.key)) continue;
        try {
            await sendRefund(rq);
        } catch (e) {
            console.warn('refund replay:', rq.key, e.message);
            // Owed for over an hour (e.g. accounting left it "processing" with no ledger rows,
            // which it never finishes): a person must settle it in accounting
            if (Date.now() - rq.created_at > 3600000) reporter.capture(e, { level: 'error', tags: { source: 'refund-stuck' }, extra: { key: rq.key, workspace: rq.workspace_id, amount: rq.amount } });
        }
    }
}
// Payments marked as not delivered that nobody asked again: an IP of an earlier period; a package or
// an own size after 10 minutes (a retry until then finds its payment and is not charged again)
const UNDELIVERED_MS = 10 * 60 * 1000;
async function returnUndelivered() {
    if (!accounting || SELF.billingOff) return;
    for (const p of store.pendingPayments()) {
        if (!p.desktopId || isMutating(p.desktopId)) continue;
        ipBusy.add(p.desktopId);
        try {
            const waiting = p.type === 'ip' ? isCurrentPeriodIpKey(store.getDesktop(p.desktopId), p.key) : Date.now() - p.since < UNDELIVERED_MS;
            if (!waiting) await reconcilePending(p.key);
        } catch (e) { console.warn('undelivered payment:', p.key, e.message); }
        finally { ipBusy.delete(p.desktopId); }
    }
}

// Change the residential IP: {country} or {country: null}. The machine is rebuilt (about a
// minute); its files stay, open programs close.
desktopApi.post('/:id/ip', (req, res) => {
    const d0 = cloudDesktop(req, res);
    if (!d0) return;
    if (d0.billing_mode === 'hourly' && !hourly) return res.status(503).json({ success: false, error: 'billing unavailable' });
    const country = (req.body || {}).country || null;
    if (country && !(d0.ip_country || d0.proxy) && billingClosed(res)) return;
    const desktopId = d0.id;
    const ipEv = { workspace: d0.workspace_id, desktop: desktopId, user: req.user.id };
    const run = async () => {
        let d = store.getDesktop(desktopId);
        if (!d) return res.status(404).json({ success: false, error: 'no such desktop' });
        if (isMutating(desktopId)) return res.status(409).json({ success: false, error: 'busy: the desktop is being built' });
        // Nothing to take off: no rebuild, and no "done" event (it means an IP was there: store.js FIX_OLD_MONEY)
        if (!country && !d.ip_country && !d.proxy) return res.json(desktopOut(d));
        // A monthly computer whose month ended (or is unpaid) must renew before changing IP or starting
        if ((accounting || SAAS) && d.billing_mode === 'monthly' && (dueOnStart(d, SAAS) || d.unpaid_since != null)) {
            if (!accounting) { billingClosed(res); return; }
            return res.status(409).json({ success: false, error: 'renew first' });
        }
        if (d.billing_mode === 'hourly' && d.status !== 'running') {
            return res.status(409).json({ success: false, error: 'turn the computer on first' });
        }
        let normalizedCountry = null;
        if (country) {
            try { normalizedCountry = D.validCountry(country); }
            catch (e) {
                record('desktop.ip', { ...ipEv, result: 'refused', detail: { country, cause: String(e.message).slice(0, 200) } });
                return res.status(400).json({ success: false, error: e.message });
            }
            if (d.ip_country === normalizedCountry) {
                const msg = `the desktop already has an IP in ${normalizedCountry}`;
                record('desktop.ip', { ...ipEv, result: 'refused', detail: { country: normalizedCountry, cause: msg } });
                return res.status(400).json({ success: false, error: msg });
            }
        }
        let reservedCountry = null;
        if (normalizedCountry) {
            const freeCount = store.freeIpCount(normalizedCountry);
            const held = ipReserving.get(normalizedCountry) || 0;
            if (freeCount - held <= 0) {
                const msg = `no free IP in ${normalizedCountry}`;
                record('desktop.ip', { ...ipEv, result: 'refused', detail: { country: normalizedCountry, cause: msg } });
                return res.status(409).json({ success: false, error: msg });
            }
            ipReserving.set(normalizedCountry, held + 1);
            reservedCountry = normalizedCountry;
        }
        ipBusy.add(desktopId);
        try {
            if (d.billing_mode === 'hourly') {
                let settled;
                try { settled = await hourly.settleInLock(desktopId); } catch (e) { return hourlyFail(res, e, 0); }
                if (settled.zero) return res.status(402).json({ success: false, error: 'unpaid: the disk fee is owed', needed: 0 });
                d = store.getDesktop(desktopId);
                if (!d) return res.status(404).json({ success: false, error: 'no such desktop' });
            }
            // Adding a residential IP mid-period: the rest of this period is paid now (changing the
            // country of an IP already paid for — including a custom proxy — or removing it costs nothing)
            const hasIp = !!(d.ip_country || d.proxy);
            const needsPay = !!(accounting && !SELF.billingOff && d.paid_until && normalizedCountry && !hasIp);
            let charged = 0;
            let payKey = null;
            if (needsPay) {
                // Replay unsettled IP refunds and settle any stale pending IP keys from earlier
                // periods before charging for the current period.
                try {
                    await replayRefunds(desktopId);
                    for (const pk of store.pendingIpKeys(desktopId)) {
                        if (!isCurrentPeriodIpKey(d, pk)) await reconcilePending(pk);
                    }
                } catch (e) {
                    record('desktop.ip', { ...ipEv, result: 'billing_failed', detail: { country: normalizedCountry, error: e.message } });
                    return billingError(res, e, 0);
                }
                const needed = prorate(ipPriceOf(d, PRICES), d.paid_until);
                payKey = store.ipPayKey(desktopId, d.paid_until);
                // Asked before at another price and never delivered (one without the mark was: it is paid for)
                try { if (store.getChargeQuote('pending:' + payKey) && await dropOldPrice(payKey, needed)) payKey = store.ipPayKey(desktopId, d.paid_until); }
                catch (e) {
                    record('desktop.ip', { ...ipEv, result: 'billing_failed', detail: { country: normalizedCountry, error: e.message } });
                    return billingError(res, e, needed);
                }
                const existedBefore = !!store.getChargeQuote(payKey);
                const isPending = !!store.getChargeQuote('pending:' + payKey) || (!existedBefore && needed > 0);
                if (!existedBefore && needed > 0) {
                    store.setPending(payKey, d.workspace_id, needed);
                }
                let paidRes;
                try { paidRes = await pay(d.workspace_id, needed, { key: payKey, description: `${d.name}: residential IP` }); }
                catch (e) {
                    if (customerCannotPay(e) && !existedBefore) store.dropChargeQuote('pending:' + payKey);
                    record('desktop.ip', { ...ipEv, result: customerCannotPay(e) ? 'cannot_pay' : 'billing_failed', detail: { country: normalizedCountry, amount: needed, error: e.message } });
                    return billingError(res, e, needed);
                }
                // Only count as refundable when this key is a pending post-upgrade delivery
                // (pre-upgrade or already-delivered keys are never refunded on a later empty-stock race).
                if (paidRes && isPending) {
                    const paidQuote = store.getChargeQuote(payKey);
                    charged = paidQuote ? paidQuote.amount : needed;
                }
            }
            // Persist the IP only after payment succeeds so a crash mid-payment never grants a free IP.
            let assigned;
            try {
                assigned = store.assignIp(desktopId, normalizedCountry, charged > 0 ? payKey : null);
            }
            catch (e) {
                if (charged > 0 && payKey) {
                    // Clear the pending marker and persist the refund quote BEFORE calling accounting
                    // so even a lost refund response bumps ipPayKey and stays replayable.
                    const rq = store.markRefund(payKey, 'refund:' + payKey, d.workspace_id, charged, `${d.name}: residential IP not assigned`);
                    try { await sendRefund(rq); }
                    catch (rb) { reporter.capture(rb, { level: 'error', tags: { source: 'ip-refund' }, extra: { desktop: desktopId, amount: rq.amount, key: rq.key } }); }
                }
                record('desktop.ip', { ...ipEv, result: 'refused', detail: { country: normalizedCountry, cause: String(e.message).slice(0, 200) } });
                return res.status(e.message.startsWith('no free IP') ? 409 : 400).json({ success: false, error: e.message });
            }
            d = assigned;
            record('desktop.ip', { ...ipEv, result: 'done', detail: { country: d.ip_country || null, amount: charged } });
            closeRoom(desktopId, 'ip changed');
            if (d.status === 'running') store.setDesktopStatus(desktopId, 'stopped');
            d = store.setDesktopStatus(desktopId, 'running');
            build(d, 'recreate', req.user.id);
            res.status(202).json(desktopOut(d));
        } finally {
            if (reservedCountry) {
                const left = (ipReserving.get(reservedCountry) || 1) - 1;
                if (left > 0) ipReserving.set(reservedCountry, left);
                else ipReserving.delete(reservedCountry);
            }
            ipBusy.delete(desktopId);
        }
    };
    if (ipBusy.has(desktopId)) return res.status(409).json({ success: false, error: 'busy: the desktop is being built' });
    const started = hourly ? hourly.locked(desktopId, run) : run();
    return Promise.resolve(started).catch((e) => {
        console.warn('ip change:', e.message);
        if (!res.headersSent) res.status(500).json({ success: false, error: 'the IP change failed: try again' });
    });
});

// ---- Add-ons: switches on a computer (docs/PLAN-open-source.md 5.2; owner 2026-11-13) ----
// Switched on: the rest of the paid period is paid now (prorated, as the IP); off: the unused
// part goes back to the wallet. Each change has its own payment key (addon:<computer>:<add-on>:
// <change number>), so a retry never charges twice. The money moves before the switch is saved:
// a failed payment leaves the computer as it was. A running computer is rebuilt with the add-on
// (files stay); a stopped one gets it at its next start. An hourly computer bills it in its
// running rate from now on (settled first, as the IP does).
function addonsOut(d) {
    const hourlyMode = d.billing_mode === 'hourly';
    return A.ADDON_IDS.filter((id) => A.addonFits(id, d.kind)).map((id) => {
        const r = store.addonRow(d.id, id);
        const on = !!r && r.state === 'on';
        const included = on && r.included;
        const price = A.addonPrice(id, PRICES.formula);
        // What switching it now moves (paid on, refunded off), for the rest of the paid period
        const dueNow = !accounting || !d.paid_until || hourlyMode || included ? 0 : prorate(price, d.paid_until);
        return { id, name: A.catalog(id).name, on, included, price: accounting ? price : null, dueNow, hourly: hourlyMode };
    });
}

desktopApi.post('/:id/addons/:addon', (req, res) => {
    const d0 = cloudDesktop(req, res);
    if (!d0) return;
    const add = A.catalog(req.params.addon);
    if (!add) return res.status(404).json({ success: false, error: 'no such add-on' });
    const on = (req.body || {}).on;
    if (typeof on !== 'boolean') return res.status(400).json({ success: false, error: 'on must be true or false' });
    if (!A.addonFits(add.id, d0.kind)) return res.status(400).json({ success: false, error: `add-on ${add.id} is not for ${d0.kind} computers` });
    if (d0.billing_mode === 'hourly' && !hourly) return res.status(503).json({ success: false, error: 'billing unavailable' });
    if (on && billingClosed(res)) return;
    const ev = { workspace: d0.workspace_id, desktop: d0.id, user: req.user.id };
    // Under the computer's lock (web/hourly.js), as renewal and the switch to monthly: the row, the
    // price, the period and the build state are read here, not before the lock
    const run = async () => {
        let d = store.getDesktop(d0.id);
        if (!d) return res.status(404).json({ success: false, error: 'no such desktop' });
        const cur = store.addonRow(d.id, add.id);
        // Already so: nothing to charge, nothing to rebuild
        const isOn = !!cur && cur.state === 'on';
        if (isOn === on) return res.json(desktopOut(d));
        // Two switches (or a delete / IP change) that arrive together: the second is refused
        if (isMutating(d.id)) return res.status(409).json({ success: false, error: 'busy: the desktop is being built' });
        // Held from here, through the payment, until the rebuild takes it over: a size change,
        // delete, IP change or package upgrade cannot race meanwhile (review of 1.60, 2026-11-13)
        building.add(d.id);
        ipBusy.add(d.id);
        let handed = false;
        try {
        if (d.billing_mode === 'hourly' && d.status === 'running') {
            let settled;
            try { settled = await hourly.settleInLock(d.id); } catch (e) { return hourlyFail(res, e, 0); }
            if (settled.zero) return res.status(402).json({ success: false, error: 'unpaid: the disk fee is owed', needed: 0 });
            d = store.getDesktop(d.id);
        }
        // A monthly computer whose month ended (or is unpaid) is renewed first: the renewal prices the
        // next month with the add-ons it has, so a switch now would be priced against a period not running
        if (accounting && d.billing_mode === 'monthly' && (!d.paid_until || d.paid_until <= Date.now() || d.unpaid_since != null)) {
            return res.status(409).json({ success: false, error: 'renew first' });
        }
        const seq = (cur ? cur.seq : 0) + 1;
        const base = A.changeKey(d, add.id, seq);
        const price = A.addonPrice(add.id, PRICES.formula);
        // Monthly and paid: the rest of the paid period. Hourly: the running rate, no payment now.
        // Off again after included (the price it was sold at): nothing to give back.
        const amount = !accounting || !d.paid_until || d.billing_mode === 'hourly' || (!on && cur && cur.included) ? 0 : prorate(price, d.paid_until);
        // On: paid first, and marked as not delivered until the switch is saved (payChange), so its money
        // comes back if nobody asks again. Off: the switch and the refund owed are saved together, then
        // the refund is sent (again by the billing round until it is made).
        let paid = null, owed = null;
        try {
            if (on && accounting && d.paid_until && d.billing_mode !== 'hourly') paid = await payChange(d, amount, { keyOf: () => store.payKey(base), description: `${d.name}: ${add.name}` });
            else if (!on && amount > 0 && !SELF.billingOff) {
                // Sent by the release before and its answer lost: the same transfer again, not a second one
                const was = store.getChargeQuote('addon-refund:' + base);
                if (was) await accounting.refund(d.workspace_id, was.amount, { key: was.key, description: was.description });
                else owed = 'refund:' + base;
            }
        } catch (e) {
            record('desktop.addon', { ...ev, result: customerCannotPay(e) ? 'cannot_pay' : 'billing_failed', detail: { addon: add.id, on, amount, error: e.message } });
            return billingError(res, e, amount);
        }
        try {
            store.deliver(paid && paid.key, () => {
                if (owed) store.chargeQuote(owed, d.workspace_id, amount, `${d.name}: ${add.name} switched off`);
                return store.setAddon(d.id, add.id, on);
            }, d.status === 'running' ? { kind: 'rebuild', user: req.user.id } : null);   // rebuilt with it, also after a crash here
        } catch (e) {
            // The money is keyed to this change: the same request again finds it and does not charge twice
            record('desktop.addon', { ...ev, result: 'not_saved', detail: { addon: add.id, on, amount, error: e.message } });
            return res.status(500).json({ success: false, error: 'the switch was not saved: try again' });
        }
        if (owed) await sendRefund(store.getChargeQuote(owed)).catch((e) => console.warn('add-on refund:', owed, e.message));
        record('desktop.addon', { ...ev, result: 'done', detail: { addon: add.id, on, amount, change: seq } });
        if (d.status !== 'running') return res.json(desktopOut(store.getDesktop(d.id)));
        closeRoom(d.id, 'add-on changed');
        d = store.getDesktop(d.id);
        handed = true;
        build(d, 'recreate', req.user.id);
        res.status(202).json(desktopOut(d));
        } finally {
            ipBusy.delete(d0.id);
            if (!handed) building.delete(d0.id);
        }
    };
    if (ipBusy.has(d0.id)) return res.status(409).json({ success: false, error: 'busy: the desktop is being built' });
    const started = hourly ? hourly.locked(d0.id, run) : run();
    return Promise.resolve(started).catch((e) => {
        console.warn('addon switch:', e.message);
        if (!res.headersSent) res.status(500).json({ success: false, error: 'the switch failed: try again' });
    });
});

// Reinstall the operating system (owner 2026-11-13). keepFiles: the system is rebuilt from
// the current image and the files stay; else the disk is reset too and the computer starts
// empty. The typed confirmation is the computer's name (the page asks for it too). Nothing is
// charged: the size and the paid period stay. A reset of a Windows computer is allowed (the
// base disk is read-only); keeping a Windows computer's files is not: they are on its disk.
desktopApi.post('/:id/reinstall', async (req, res) => {
    const d = cloudDesktop(req, res);
    if (!d) return;
    if (D.isBox(d)) return res.status(409).json({ success: false, error: 'not for a box yet' });
    const b = req.body || {};
    if (typeof b.keepFiles !== 'boolean') return res.status(400).json({ success: false, error: 'keepFiles must be true or false' });
    if (String(b.confirm || '') !== d.name) return res.status(400).json({ success: false, error: "type the computer's name to confirm" });
    if (b.keepFiles && (d.kind === 'windows' || d.kind === 'android')) return res.status(400).json({ success: false, error: `${D.KIND_NAME[d.kind]} keeps its files on its own disk, so they cannot stay: only a reset` });
    // A reset installs Windows again on our hardware: the computer owner's own license, as
    // when it was made (card 73). An admin resetting someone's computer does not lend theirs.
    if (d.kind === 'windows') {
        const why = D.windowsLicenseError(store.windowsLicense(d.workspace_id, d.owner_id), 'shared');
        if (why) {
            record('desktop.reinstall', { workspace: d.workspace_id, desktop: d.id, user: req.user.id, result: 'refused', detail: { kind: d.kind, reason: 'license' } });
            return res.status(403).json({ success: false, error: why });
        }
    }
    if (isMutating(d.id)) return res.status(409).json({ success: false, error: 'busy: the desktop is being built' });
    if (d.status !== 'running' && d.status !== 'error') return res.status(409).json({ success: false, error: 'turn the computer on first' });
    // An hourly computer in error is not being billed: turning it on (start) starts the billing, so it goes first
    if (d.billing_mode === 'hourly' && d.status !== 'running') return res.status(409).json({ success: false, error: 'turn the computer on first' });
    // A monthly computer whose paid period has ended is paid first, as turning it on is (review 2026-11-13)
    if (d.billing_mode !== 'hourly' && dueOnStart(d, SAAS)) return res.status(402).json({ success: false, error: 'unpaid: turn the computer on first; the next month is paid then' });
    const ev = { workspace: d.workspace_id, desktop: d.id, user: req.user.id };
    record('desktop.reinstall', { ...ev, result: 'started', detail: { keep: b.keepFiles, kind: d.kind } });
    closeRoom(d.id, 'reinstalling');
    seenReady.delete(d.id);
    // A reset deletes the disk with the connector's key: the device is revoked (queued first) and forgotten here, before
    // the reset runs, so no page is given a device that is gone (finding 5). It enrols again after the build.
    if (!b.keepFiles && cloudScreen) {
        try { await cloudScreen.forgetForReset(d, { userId: req.user.id, requestId: 'rs' + require('crypto').randomBytes(12).toString('base64url') }); }
        catch (e) { record('cloud.remove', { result: 'failed', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { cause: String(e.message).slice(0, 200) } }); }
    }
    reinstalls.set(d.id, { state: 'running', keepFiles: b.keepFiles, at: Date.now() });
    // A computer in error is shown as running while it is rebuilt, so a success ends running
    // (a running one keeps its status; the next state is not a change)
    const cur = d.status === 'running' ? d : store.setDesktopStatus(d.id, 'running');
    build(cur, 'reinstall', req.user.id, b.keepFiles);
    res.status(202).json(desktopOut(cur));
});

desktopApi.post('/:id/:action(start|stop)', async (req, res) => {
    let d = cloudDesktop(req, res);
    if (!d) return;
    if (d.billing_mode === 'hourly' && !hourly) return res.status(503).json({ success: false, error: 'billing unavailable' });
    const start = req.params.action === 'start';
    if (ipBusy.has(d.id)) return res.status(409).json({ success: false, error: 'busy: the desktop is being updated' });
    // Stop during a build: kept, and done as soon as the build ends
    if (!start && building.has(d.id)) {
        if (d.billing_mode === 'hourly' && hourly) await hourly.noteStop(d.id);
        stopAfterBuild.add(d.id);
        closeRoom(d.id, 'stopped');
        seenReady.delete(d.id);
        record('desktop.stop', { result: 'queued', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { cause: 'during_build', requestId: req.requestId } });
        return res.status(202).json(desktopOut(store.setDesktopStatus(d.id, 'stopped')));
    }
    if (building.has(d.id)) return res.status(409).json({ success: false, error: 'busy: the desktop is being built' });
    if (d.billing_mode === 'hourly') {
        try {
            if (start) {
                const r = await hourly.start(d.id, req.user.id);
                if (!r.ok) return res.status(402).json({ success: false, error: r.reason === 'unpaid' ? 'unpaid: the disk fee is owed' : 'insufficient balance', needed: r.needed, available: r.available });
            } else {
                await hourly.stop(d.id, 'user', req.user.id);
            }
        } catch (e) {
            if (e && e.name === 'BillingUnavailable') return hourlyFail(res, e, 0);
            console.warn(req.params.action + ' desktop:', e.message);
            return res.status(502).json({ success: false, error: e.message });
        }
        return res.json(desktopOut(store.getDesktop(d.id)));
    }
    // Turning on after the paid period ended: pay the next one first
    if (start && dueOnStart(d, SAAS)) {
        if (billingClosed(res)) return;
        if (accounting) {
            let next;
            const why = { workspace: d.workspace_id, desktop: d.id, user: req.user.id };
            try { next = await renew(d); }
            catch (e) {
                record('billing.renewal', { ...why, result: customerCannotPay(e) ? 'cannot_pay' : 'failed', detail: { amount: monthlyOf(d), why: 'turn_on', error: e.message, requestId: req.requestId } });
                return billingError(res, e, monthlyOf(d));
            }
            // Not renewable now (it is switching to hourly): try again in a minute, nothing started unpaid
            if (next === null) return res.status(409).json({ success: false, error: 'busy: the billing is changing, try again in a minute' });
            record('billing.renewal', { ...why, result: 'paid', detail: { amount: monthlyOf(d), why: 'turn_on', requestId: req.requestId } });
            d = next;
        }
    }
    seenReady.delete(d.id);
    if (!start) closeRoom(d.id, 'stopped');
    try {
        // Start sends the record: the computer is built again from the current templates
        // and its current proxy first (files kept)
        await orchestrate('POST', `/desktops/${d.id}/${req.params.action}${wsQuery(d)}`, start ? buildSpec(d) : undefined, req.requestId);
        if (d.status !== (start ? 'running' : 'stopped')) d = store.setDesktopStatus(d.id, start ? 'running' : 'stopped');
    } catch (e) {
        console.warn(req.params.action + ' desktop:', e.message);
        record('desktop.' + req.params.action, { result: 'failed', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { error: String(e.message).slice(0, 200), requestId: req.requestId } });
        return res.status(502).json({ success: false, error: e.message });
    }
    record('desktop.' + req.params.action, { result: 'done', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { requestId: req.requestId } });
    res.json(desktopOut(d));
});

// Switch the billing: {mode: 'hourly' | 'monthly'} (web/hourly.js switchMode)
desktopApi.post('/:id/billing', async (req, res) => {
    const d = cloudDesktop(req, res);
    if (!d) return;
    const mode = String((req.body || {}).mode || '');
    if (mode !== 'hourly' && mode !== 'monthly') return res.status(400).json({ success: false, error: 'mode must be hourly or monthly' });
    // Never by the hour: an hourly computer is stopped when idle, and a box is always on
    if (D.isBox(d) && mode === 'hourly') return res.status(409).json({ success: false, error: 'a box is billed by the month only' });
    if (!accounting) return res.status(503).json({ success: false, error: 'billing unavailable' });
    if (isMutating(d.id)) return res.status(409).json({ success: false, error: 'busy: the desktop is being built' });
    const price = monthlyOf(d);
    try {
        const r = await hourly.switchMode(d.id, mode, { price: (row) => monthlyOf(row), by: req.user.id, pay: paySwitch, busy: () => isMutating(d.id) });
        if (r.reason === 'busy') return res.status(409).json({ success: false, error: 'busy: the desktop is being built' });
        if (r.reason === 'unpaid') return res.status(402).json({ success: false, error: 'unpaid: the disk fee is owed', needed: 0 });
    } catch (e) { return hourlyFail(res, e, price); }
    res.json(desktopOut(store.getDesktop(d.id)));
});

// Delete: containers, network and its files; its share links stop working.
// A cloud computer's link device is queued for revocation by removeComputer, once the delete has succeeded (I18).
desktopApi.delete('/:id', async (req, res) => {
    const d = ownDesktop(req, res);
    if (!d) return;
    // A home computer: gone from the store at once, its device revoked at link (retried
    // until link takes it). G2 shows a revocation still waiting.
    if (D.isHome(d)) {
        try {
            const r = await Home.revokeHome(homeDeps, d, { reason: 'removed', userId: req.user.id, requestId: req.get('x-request-id') });
            return res.json({ success: true, revoked: !!r.revoked });
        } catch (e) {
            record('home.remove', { result: 'failed', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { cause: String(e.message).slice(0, 200) } });
            reporter.capture(e, { tags: { source: 'home-remove' }, extra: { desktop: d.id } });
            return res.status(500).json({ success: false, error: 'the computer could not be removed; try again' });
        }
    }
    // Under the computer's lock, so no size, switch or renewal is being paid or delivered while its money
    // is counted and given back
    const run = async () => {
        const row = store.getDesktop(d.id);
        if (!row) return res.status(404).json({ success: false, error: 'no such desktop' });
        if (ipBusy.has(d.id)) return res.status(409).json({ success: false, error: 'busy: the desktop is being updated' });
        ipBusy.add(d.id);
        try { return await deleteComputer(row, req, res); }
        finally { ipBusy.delete(d.id); }
    };
    if (ipBusy.has(d.id)) return res.status(409).json({ success: false, error: 'busy: the desktop is being updated' });   // said at once, not after a wait for the lock
    return Promise.resolve(hourly ? hourly.locked(d.id, run) : run()).catch((e) => {
        console.warn('delete desktop:', e.message);
        if (!res.headersSent) res.status(500).json({ success: false, error: 'the computer could not be deleted: try again' });
    });
});
async function deleteComputer(d, req, res) {
    // Settle any pending refund or undelivered payment before deleting the desktop so
    // no refund is orphaned. On an uncommitted balance refusal, keep the pending marker until
    // the desktop is actually deleted so a failed orchestrator delete can still retry cleanly.
    const refusedPending = [];
    try {
        await replayRefunds(d.id);
        for (const { key: pk } of store.pendingPayments(d.id)) {
            if (await reconcilePending(pk, { keepPendingOnRefusal: true }) === 'refused') refusedPending.push(pk);
        }
        // A month (the first, a renewal, or the switch to monthly) asked for and never given: a given one
        // moves the key on, so a payment still under it was not delivered. Its money goes back (M5).
        await returnPayment(d.billing_mode === 'hourly' ? switchKey(store, d) : monthKey(d));
    } catch (e) {
        record('desktop.delete', { result: 'billing_failed', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { error: String(e.message).slice(0, 200), requestId: req.requestId } });
        return res.status(e.name === 'BillingUnavailable' ? 503 : 502).json({ success: false, error: 'billing unavailable' });
    }
    if (d.billing_mode === 'hourly') {
        if (!hourly) return res.status(503).json({ success: false, error: 'billing unavailable' });
        // the shared remove hook (removeComputer) queues a cloud computer's device once the delete has succeeded
        try { await hourly.removeInLock(d.id, req.user.id); }
        catch (e) {
            if (e && e.name === 'BillingUnavailable') return hourlyFail(res, e, 0);
            console.warn('delete desktop:', e.message);
            return res.status(502).json({ success: false, error: e.message });
        }
        for (const pk of refusedPending) store.dropChargeQuote('pending:' + pk);
        return res.json({ success: true });
    }
    try {
        // the shared remove hook (review 3): closes the room, the orchestrator deletes, then a cloud device is queued
        await removeComputer(d, req.user.id, req.requestId);
    } catch (e) {
        console.warn('delete desktop:', e.message);
        record('desktop.delete', { result: 'failed', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { error: String(e.message).slice(0, 200), requestId: req.requestId } });
        return res.status(502).json({ success: false, error: e.message });
    }
    store.deleteDesktop(d.id);
    for (const pk of refusedPending) store.dropChargeQuote('pending:' + pk);
    record('desktop.delete', { result: 'done', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { requestId: req.requestId } });
    res.json({ success: true });
}
// An AI coding box's pairing link (docs/PLAN-ai-box.md A2, A4): the box's owner only (not the
// workspace's admins: the link gives a terminal on the box). {label?} names the device in T3
// Code. -> {pairUrl, expiresAt}: a one-time link, valid 10 minutes, made by T3 Code in the box.
// The link holds a token as good as a password: it is in this answer only, never in a log line,
// an event or an error. 503 while the box's address is not set up (BOX_URL_TEMPLATE).
const PAIR_LABEL_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$/;
desktopApi.post('/:id/pair', async (req, res) => {
    const d = ownDesktop(req, res);
    if (!d) return;
    const ev = { workspace: d.workspace_id, desktop: d.id, user: req.user.id };
    const refuse = (status, error, cause) => {
        record('box.pair', { ...ev, result: 'refused', detail: { cause, requestId: req.requestId } });
        return res.status(status).json({ success: false, error });
    };
    if (!D.isBox(d)) return refuse(409, 'not a box: only an AI coding box is paired', 'not_box');
    if (d.owner_id !== req.user.id) return refuse(403, "only the box's owner can pair a device", 'not_owner');
    if (!BOXES_ON) return refuse(503, 'pairing is not set up yet', 'boxes_off');
    const label = (req.body || {}).label == null || (req.body || {}).label === '' ? 'device' : String(req.body.label);
    if (!PAIR_LABEL_RE.test(label)) return refuse(400, 'label: 1-40 letters, digits, spaces, ".", "_" or "-"', 'bad_label');
    if (isMutating(d.id) || d.status !== 'running') return refuse(409, 'turn the box on first', 'not_running');
    if (d.unpaid_since != null) return refuse(402, 'unpaid: renew the box first', 'unpaid');
    let out;
    try {
        out = await orchestrate('POST', `/desktops/${d.id}/pair${wsQuery(d)}`, { workspace: d.workspace_id || null, baseUrl: boxAddress(d), label }, req.requestId);
    } catch (e) {
        // The orchestrator's errors never hold the link (orchestrator/kube.js pair)
        record('box.pair', { ...ev, result: 'failed', detail: { error: String(e.message).slice(0, 200), requestId: req.requestId } });
        return res.status(502).json({ success: false, error: 'the box could not make a link; try again in a minute' });
    }
    if (!out || typeof out.pairUrl !== 'string') {
        record('box.pair', { ...ev, result: 'failed', detail: { error: 'no link in the answer', requestId: req.requestId } });
        return res.status(502).json({ success: false, error: 'the box could not make a link; try again in a minute' });
    }
    record('box.pair', { ...ev, result: 'done', detail: { requestId: req.requestId } });
    res.set('Cache-Control', 'no-store').json({ pairUrl: out.pairUrl, expiresAt: out.expiresAt ?? null });
});
const { mountOwnerBrowserGrantsRoutes, createAgentBrowserApi } = require('./browser-access');
mountOwnerBrowserGrantsRoutes(desktopApi, { store, ownDesktop, sameOrigin });
app.use('/api/desktops', desktopApi);
app.use('/api/agent/browser', createAgentBrowserApi({ store, getAgentFiles: () => agentFiles, ownerLeft: (g) => !!memberships && !!g.workspace_id && memberships.left(g.workspace_id, g.owner_id) }));

// ---- Home computers (docs/PLAN-home-computer.md; task G1) ----
// On only with a configuration that keeps them safe (web/home.js homeConfig; D4 S-6, S-7):
// link's internal API and pass-through at IP addresses, its token by link's rule, APP_URL,
// and in SaaS the USSO agent of the membership check (I18). Otherwise off, with the reason
// printed and reported; the rest of the gateway runs on. `link` (good address and token) is
// kept even then, for revocations already queued; `homeLink` is link only when they are on.
const homeCfg = Home.homeConfig(process.env, {
    saas: SAAS,
    makeAgent: () => new UssoAgent({ ussoUrl: process.env.USSO_BASE_URL, agentId: process.env.USSO_AGENT_ID, privateKeyPem: fs.readFileSync(process.env.USSO_AGENT_KEY_FILE), scopes: ['read:sso/usso/workspace'] }),
});
const link = homeCfg.link;
const homeLink = homeCfg.on ? link : null;
if (homeCfg.reason) {
    const e = new Error('home computers are off: ' + homeCfg.reason);
    console.error(e.message);
    reporter.capture(e, { level: 'error', tags: { source: 'home-config' } });
}
metrics.gauge('abrdesk_home_on', 'Home computers are on here (1), or off: not set up or a configuration they cannot run with (0)', () => (homeCfg.on ? 1 : 0));
const homeDeps = {
    store, link,
    // a removed computer (by its owner, or by the membership sweep): its open screen/1 session ends too (R3)
    onRemoved: (d) => { closeRoom(d.id, 'removed'); if (mediaOpener) mediaOpener.endRoom(d.id).catch(() => {}); },
    log: (e) => {
        const { event, result, workspace = null, desktop = null, user = null, ...detail } = e;
        if (event === 'home.membership_check' && result === 'member') return console.log(JSON.stringify(e));
        record(event, { result, workspace, desktop, user, detail });
    },
};
// Revocations link has not taken yet: tried again until it does (plan 4.4), each one after
// 30 s doubling to an hour; one older than 10 minutes is reported (GlitchTip), again each day
// it stays. Gauges: how many wait and the oldest one's age (an alert rule can use them).
const revocationsReported = new Map();   // device id -> when last reported
let retrying = false;
metrics.gauge('abrdesk_link_revocations_pending', 'Home computer revocations link has not taken yet', () => store.pendingRevocations().length);
metrics.gauge('abrdesk_link_revocation_oldest_seconds', 'Age of the oldest revocation link has not taken (0: none)', () => {
    const p = store.pendingRevocations()[0];
    return p ? Math.round((Date.now() - p.created_at) / 1000) : 0;
});
setInterval(() => {
    if (retrying) return;
    retrying = true;
    Home.retryRevocations(homeDeps).then(() => {
    for (const p of Home.overdueRevocations(store)) {
        if (Date.now() - (revocationsReported.get(p.device_id) || 0) < 24 * 3600 * 1000) continue;
        revocationsReported.set(p.device_id, Date.now());
        reporter.capture(new Error('home computer: link has not taken a revocation for 10 minutes'), { level: 'error', tags: { source: 'link-revoke' }, extra: { device: p.device_id, desktop: p.desktop_id, attempts: p.attempts, cause: p.last_error } });
    }
    }).catch((e) => console.warn('link revocations:', e.message)).finally(() => { retrying = false; });
}, 30000).unref();
// A home computer never outlives its adder's membership (plan 4.4, I18): every 10 minutes
// USSO is asked, as the gateway's agent with read on workspaces. Only a clear "not a member"
// or a closed account revokes; anything else (USSO down, scope missing) revokes nothing and
// is recorded as home.membership_check unknown. Without the agent home computers are off
// (homeConfig above). HOME_MEMBERSHIP_SWEEP_MS is read only with NODE_ENV=test (the
// gateway-process harness): a short sweep would shrink the seen-twice rule to nothing.
const membershipStrikes = new Map();   // two checks in a row must say "gone" (home.js)
let sweeping = false;
const membership = SAAS && link && homeCfg.agent ? Home.ussoMembership({ ussoUrl: process.env.USSO_BASE_URL, agent: homeCfg.agent }) : null;
const SWEEP_MS = (process.env.NODE_ENV === 'test' && Number(process.env.HOME_MEMBERSHIP_SWEEP_MS) >= 200) ? Number(process.env.HOME_MEMBERSHIP_SWEEP_MS) : 10 * 60 * 1000;
if (membership) {
    setInterval(() => {
        if (sweeping) return;
        sweeping = true;
        Home.sweepMembership({ ...homeDeps, membership, saas: true, strikes: membershipStrikes }).then((r) => {
            if (r.unknown) reporter.capture(new Error(`home computers: membership of ${r.unknown} unknown`), { level: 'warning', tags: { source: 'home-membership' } });
            if (r.braked) reporter.capture(new Error(`home computers: ${r.braked} owners gone in one check; nothing revoked, check USSO`), { level: 'error', tags: { source: 'home-membership' } });
        }).catch((e) => console.warn('home membership:', e.message)).finally(() => { sweeping = false; });
    }, SWEEP_MS).unref();
}

// "Add my computer" and "my home computers" (task G2; routes and rules in web/home.js
// createHomeApi, tested there over HTTP). Here only the wiring: sign-in, the workspace and
// role of the session, and what the computer is shown about the account (from USSO, never
// from the browser: a stranger must not be able to dress their account up as the victim's).
// The client the support and link look-up limits count by: behind Cloudflare the real client, by
// link's rule (web/client-address.js; CLOUDFLARE_RANGES as link's LINK_CLOUDFLARE_RANGES). An
// invalid value stops the gateway at start, as it stops link.
const cloudflareRanges = require('./cloudflare').parseRanges(process.env.CLOUDFLARE_RANGES);
const limitClient = (req) => require('./client-address').clientAddress(req, cloudflareRanges);
const homeApi = Home.createHomeApi({
    store, link: homeLink, clientOf: limitClient, log: homeDeps.log, onRemoved: homeDeps.onRemoved,
    workspaceOf, roleOf,
    // reconcile, before it makes a computer: the person's role now (D4 minor). SaaS: USSO's
    // member record (role_lost and gone are "no"); owner mode: the owner alone, always yes.
    stillMayUse: async (ws, userId) => {
        if (!SAAS) return 'yes';
        if (!membership) return 'unknown';
        const a = await membership(ws, userId);
        return a === 'member' ? 'yes' : (a === 'gone' || a === 'role_lost') ? 'no' : 'unknown';
    },
    // the user's own identifiers, with the user's own token (USSO: a user reads their own)
    accountOf: async (req) => {
        // local sign-in (self-host): the one admin's own address, set by the operator (found by
        // the device app's e2e: every Link failed with account_unavailable without it)
        if (localAuth && req.user && req.user.id === localAuth.ownerId) return Home.localAccount(localAuth.email);
        if (oidc) return req.user && req.user.email ? Home.localAccount(req.user.email) : null;
        if (!req.ussoToken) return null;
        const out = await ussoCall(req.ussoToken, 'GET', `/users/${encodeURIComponent(req.user.id)}/identifiers?limit=50`);
        return Home.maskAccount(Array.isArray(out) ? out : out.items);
    },
    workspaceLabelOf: async (req) => {
        if (!SAAS) return 'Personal';
        const w = (await workspacesOf(req)).find((x) => x.uid === req.user.workspaceId);
        if (!w) throw new Error('workspace not found');
        return w.name;
    },
    // APP_URL only (homeConfig), never the request's Host header (D4 minor)
    serverUrl: () => homeCfg.appUrl,
    downloadUrl: process.env.HOME_CONNECTOR_URL || null,
});
// A home computer unlinking itself: no session, its own signed header (home.js deviceUnlink)
app.post('/api/device/unlink', Home.deviceUnlink({ store, link: homeLink, clientOf: limitClient, log: homeDeps.log, onRemoved: homeDeps.onRemoved }));
// Share by link, "ask me each time": the Android app answers the person waiting (web/device-asks.js).
// Before homeApi.device, which takes JSON only on every path: the poll is a GET without a body
var deviceAsks = homeLink ? createDeviceAsks({ store, invites, link: homeLink, clientOf: limitClient, log: homeDeps.log, reapply: reapplySession }) : null;
// Problem reports from the apps, signed in as above (web/device-reports.js; project abrdesk-devices).
// Without GLITCHTIP_DEVICES_DSN they are taken and dropped (a counter only). One stdout line per
// event taken (Loki, 14 days); never a row of the events table.
const devicesReporter = createReporter({ dsn: process.env.GLITCHTIP_DEVICES_DSN, ...glitch, fixed: true });
const deviceReportsCount = metrics.counter('abrdesk_device_reports_total', 'Problem reports of the apps, by what became of each', ['result']);
if (deviceAsks) app.post('/api/device/app/reports', (req, res, next) => (DASHBOARD_ON ? next() : res.status(404).json({ success: false, error: 'no dashboard here' })),
    ...createReportIntake({ who: deviceAsks.deviceOf, sink: devicesReporter, addressOf: limitClient, count: (result) => deviceReportsCount.inc({ result }) }));
if (deviceAsks) app.use('/api/device/app', (req, res, next) => (DASHBOARD_ON ? next() : res.status(404).json({ success: false, error: 'no dashboard here' })), deviceAsks.router);
// The Android app's «ورود به حساب» (home.js, "sign in from the app"): no session; its one-time
// request with its device key, and its signed questions about the code the person's tap made
app.use('/api/device/app', (req, res, next) => (DASHBOARD_ON ? next() : res.status(404).json({ success: false, error: 'no dashboard here' })), homeApi.device);
// The shared folder of a home computer (F1, web/home-files.js): before homeApi, whose routes take
// JSON only; an upload is the file's own bytes
const filesApi = require('./home-files').createFilesApi({
    store, link: homeLink, token: homeCfg.token, pass: homeCfg.pass, log: homeDeps.log, workspaceOf, roleOf,
});
app.use('/api/home', requireSignedIn, (req, res, next) => (DASHBOARD_ON ? next() : res.status(404).json({ success: false, error: 'no dashboard here' })), filesApi);
app.use('/api/home', requireSignedIn,(req, res, next) => (DASHBOARD_ON ? next() : res.status(404).json({ success: false, error: 'no dashboard here' })), homeApi);
// Enrolments approved at link whose answer never came back, left by the user: finished (or the
// device revoked) once a minute, so no device stays at link without a computer here
let reconciling = false;
if (homeLink) setInterval(() => {
    if (reconciling) return;
    reconciling = true;
    homeApi.reconcile().then((r) => {
        if (r.failed) console.warn(`home enrolments: ${r.failed} could not be settled with link; tried again in a minute`);
        if (r.gaveUp) reporter.capture(new Error(`home enrolments: ${r.gaveUp} approved at link revoked: the role of the person who started it was not known for an hour (USSO)`), { level: 'error', tags: { source: 'home-reconcile' } });
    }).catch((e) => console.warn('home enrolments:', e.message)).finally(() => { reconciling = false; });
}, 60000).unref();

// A cloud computer's connector (docs/cloud-own-screen.md, cloud-screen.js): the gateway approves the
// enrolment it made once the connector has said yes. Only computers on the link screen need it.
// The one-time code goes to the computer's Secret through the orchestrator, and is taken back after
// the enrolment (docs/cloud-own-screen.md, D2). Kubernetes only: a docker orchestrator answers 501.
const cloudScreen = homeLink ? createCloudScreen({
    store, link: homeLink, log: homeDeps.log,
    pushCode: (d, code) => orchestrate('POST', `/desktops/${d.id}/link-code${wsQuery(d)}`, { ...buildSpec(d), code }),
    // the computer's device changed: the page's rooms are made again (a room made before the approval has no link screen)
    onLinked: (d) => closeRoom(d.id, 'screen ready'),
    dropCode: (d) => orchestrate('DELETE', `/desktops/${d.id}/link-code${wsQuery(d)}`, buildSpec(d)),
}) : null;
// The remove hook of the hourly cleanup, the unpaid cleanup (review 2, finding 3): the orchestrator deletes the
// computer, then its cloud link device is queued (I18). A failed delete throws and queues nothing.
const removeComputer = createComputerRemover({
    cloudScreen, orchestrateDelete: (d, rid) => orchestrate('DELETE', `/desktops/${d.id}?data=1${wsQuery(d).replace('?', '&')}`, undefined, rid),
    closeRoom: (id, reason) => closeRoom(id, reason), forgetSeen: (id) => seenReady.delete(id),
    onQueueFailed: (d, e) => record('cloud.remove', { result: 'failed', workspace: d.workspace_id, desktop: d.id, detail: { cause: String(e.message).slice(0, 200) } }),
});
// after a restart, the open codes are polled again (3 s), not only at the 60 s reconcile (finding 9)
if (cloudScreen) cloudScreen.resume();
let cloudReconciling = false;
if (cloudScreen) setInterval(() => {
    if (cloudReconciling) return;
    cloudReconciling = true;
    Home.retryRevocations(homeDeps).catch((e) => console.warn('cloud revocations:', e.message));
    cloudScreen.reconcile().then((r) => {
        if (r.failed) console.warn(`cloud screens: ${r.failed} connectors could not be settled with link; tried again in a minute`);
    }).catch((e) => console.warn('cloud screens:', e.message)).finally(() => { cloudReconciling = false; });
}, 60000).unref();

// Renewal: every 10 minutes, desktops whose period ended are paid for; without enough
// money the desktop is turned off (files kept) and marked unpaid until paid again
async function renewDue() {
    await replayAllPendingRefunds();
    await returnUndelivered();
    // The gateway stopped while a first month was being paid: the computer is off, as when that payment
    // fails on our side; turning it on settles the same payment, deleting it gives the money back
    for (const d of store.listStuckFirstMonth(Date.now() - UNDELIVERED_MS)) {
        if (isMutating(d.id)) continue;
        store.setDesktopStatus(d.id, 'stopped');
        record('billing.first_month_pending', { result: 'kept_off', workspace: d.workspace_id, desktop: d.id });
    }
    for (const d of store.listDue()) {
        if (isMutating(d.id) || d.switch_to) continue;   // a switch to hourly is made by hourly.sweep, unpaid
        try {
            if (await renew(d) === null) continue;   // it changed meanwhile: not this one's to renew
            record('billing.renewal', { result: 'paid', workspace: d.workspace_id, desktop: d.id, detail: { amount: monthlyOf(d) } });
        }
        catch (e) {
            if (e instanceof CardProblem) console.log(JSON.stringify({ event: 'billing.renewal_card', desktop: d.id, workspace: d.workspace_id, card: e.status }));
            // Not the customer's doing (accounting or the payment service failed, or the card
            // paid and the wallet is not credited yet): keep the computer on, try next round
            const ours = e instanceof CardProblem ? cardOurs(e) : !(e instanceof InsufficientFunds);
            if (ours) {
                M.billingErrors.inc();
                reporter.capture(e, { level: 'warning', tags: { source: 'billing-renewal' }, extra: { desktop: d.id, workspace: d.workspace_id } });
                console.warn('renew', d.id, e.message);
                record('billing.renewal', { result: 'failed', workspace: d.workspace_id, desktop: d.id, detail: { error: e.message } });
                continue;
            }
            store.markUnpaid(d.id);
            record('billing.renewal', { result: 'unpaid', workspace: d.workspace_id, desktop: d.id, detail: { amount: monthlyOf(d), error: e.message } });
            // The owner is told outside the panel once per unpaid period (the period's start is the subject)
            noticeOf({ kind: 'unpaid_stopped', desktop: d, subject: `${d.id}|${store.getDesktop(d.id).unpaid_since}`, data: { name: d.name } });
            if (d.status === 'running') {
                closeRoom(d.id, 'unpaid');
                seenReady.delete(d.id);
                try { await orchestrate('POST', `/desktops/${d.id}/stop${wsQuery(d)}`); store.setDesktopStatus(d.id, 'stopped'); }
                catch (err) { console.warn('stop unpaid', d.id, err.message); }
            }
        }
    }
}
// Unpaid monthly computers (web/unpaid.js): warned, then deleted 7 days after they became unpaid,
// unless paid in full first. After the renewals, every 10 minutes. UNPAID_DELETE=off stops every deletion.
const UNPAID_DELETE = unpaidEnabledFrom();
const unpaidCleanup = accounting ? new UnpaidCleanup({
    store, enabled: UNPAID_DELETE,
    renew: (d) => renew(d),   // the renewal's own lock; null when it is not renewable now
    customerCannotPay,
    hooks: { remove: (d) => removeComputer(d) },
    lock: (id, fn) => (hourly ? hourly.locked(id, fn) : fn()),
    isBusy: (id) => isMutating(id),
    record,
    notify: noticeOf,
}) : null;
if (DASHBOARD_ON) finishOpenChanges();
if (accounting) console.log(JSON.stringify({ event: 'billing.unpaid_delete_setting', on: UNPAID_DELETE, after_days: DELETE_AFTER_MS / 86400000 }));
if (accounting) setInterval(() => renewDue()
    .catch(e => console.warn('renewals:', e.message))
    .then(() => (unpaidCleanup ? unpaidCleanup.sweep() : null))
    .catch(e => console.warn('unpaid:', e.message)), 10 * 60 * 1000).unref();
if (hourly) setInterval(() => hourly.sweep().catch((e) => console.warn('hourly:', e.message)), 60 * 1000).unref();
// Owner messages: due ones are sent every minute (a failure is an event and a later retry; billing never waits)
if (accounting) setInterval(() => notices.flush().catch((e) => console.warn('notices:', e.message)), 60 * 1000).unref();
// Code uses whose transfer failed on our side: settled again (same key) every 10 minutes
if (vouchers) setInterval(() => vouchers.settlePending().then((r) => {
    if (r.stuck) reporter.capture(new Error(`${r.stuck} code use(s) still not credited after an hour`), { level: 'error', tags: { source: 'voucher' } });
}).catch(e => console.warn('vouchers:', e.message)), 10 * 60 * 1000).unref();

// The workspace wallet (admins), prices (everyone with a workspace), top-up (platform owner)
const walletApi = express.Router();
walletApi.use(requireSignedIn, (req, res, next) => {
    if (!workspaceOf(req)) return res.status(403).json({ success: false, error: 'no workspace' });
    next();
}, express.json({ limit: '1kb' }));
// boxesOn / boxAddress: whether AI coding boxes are offered here, and the form of a box's address
// (https://box-{name}.<domain>), so the create page can show a name's address before Create
walletApi.get('/prices', (req, res) => res.json({ billing: !!accounting, card: !!ipg && !!accounting, currency: CURRENCY, ...priceTable(PRICES), boxesOn: BOXES_ON, boxAddress: BOXES_ON ? BOX_URL : null, androidOn: ANDROID_ON }));
// The balance alone (the credit in the top bar)
walletApi.get('/balance', async (req, res) => {
    if (!R.can(roleOf(req), 'finance')) return res.status(403).json({ success: false, error: 'finance roles only' });
    if (!accounting) return res.json({ billing: false });
    try { res.json({ billing: true, balance: await accounting.balance(workspaceOf(req)) }); }
    catch (e) { billingError(res, e, 0); }
});
walletApi.get('/', async (req, res) => {
    if (!accounting) return res.json({ billing: false });
    if (!R.can(roleOf(req), 'finance')) return res.status(403).json({ success: false, error: 'finance roles only' });
    const ws = workspaceOf(req);
    try {
        const [balance, transactions] = await Promise.all([accounting.balance(ws), accounting.transactions(ws)]);
        const monthly = store.listWorkspaceDesktops(ws).filter(d => d.paid_until).reduce((s, d) => s + monthlyOf(d), 0);
        res.json({
            billing: true, workspace: ws, balance, monthly,
            // Pay by card on Stripe's page (PAYMENT_LINK), until automatic card payments
            payLink: payLinkFor(process.env.PAYMENT_LINK, ws, req.user.email || ''),
            payLinkUsd: Number(process.env.PAYMENT_LINK_USD) > 0 ? Number(process.env.PAYMENT_LINK_USD) : null,
            transactions: transactions.map(t => ({ uid: t.uid, amount: Number(t.amount), currency: t.currency, at: t.created_at, note: maskedNote(t.description) || t.note || (t.meta_data && t.meta_data.note) || null })),
        });
    } catch (e) { billingError(res, e, 0); }
});
// A code entered before its text was masked (web/vouchers.js textOf) is masked here
const maskedNote = (text) => (typeof text === 'string' ? text.replace(/^Code ([A-Z0-9][A-Z0-9-]{3,31})$/, (_, code) => `Code ${maskedCode(code)}`) : text);
// The owner's manual top-up is in the owner's panel now (POST /api/admin/topup, web/admin.js)
// A credit code (web/vouchers.js): finance roles enter it for their workspace
walletApi.post('/redeem', async (req, res) => {
    if (!vouchers) return res.status(404).json({ success: false, error: 'no billing here' });
    if (!R.can(roleOf(req), 'finance')) return res.status(403).json({ success: false, error: 'finance roles only' });
    const ws = workspaceOf(req);
    try {
        const r = await vouchers.redeem((req.body || {}).code, ws, req.user.id);
        res.json({ ...r, balance: await accounting.balance(ws).catch(() => null) });
    } catch (e) {
        if (e instanceof VoucherRefused) return res.status(e.reason === 'too_many' ? 429 : 400).json({ success: false, error: e.message, reason: e.reason });
        // Ours: the use is kept and settled later; the customer is told so
        M.billingErrors.inc();
        reporter.capture(e, { level: 'warning', tags: { source: 'voucher' }, extra: { workspace: ws, ...vouchers.origin(normalizeCode((req.body || {}).code)) } });
        res.status(502).json({ success: false, error: 'The code is accepted, but the wallet could not be updated yet. It will be added within a few minutes.', reason: 'pending' });
    }
});
// The workspace's card (docs/SPEC.md 9.5): finance roles only. Every page the user is
// sent to is Stripe's; the payment service keeps the card and credits the wallet.
// ev (money moves or the card that moves it changes): { type, result, detail(req) } is recorded
// for the answer the service gave, a failure too. The credit of a card payment is made by the
// payment service later: the panel's events show it started, not credited.
const cardRoute = (fn, ev = null) => async (req, res) => {
    if (!R.can(roleOf(req), 'finance')) return res.status(403).json({ success: false, error: 'finance roles only' });
    if (!ipg) return res.status(404).json({ success: false, error: 'no card payments here' });
    const ws = workspaceOf(req);
    const log = (result, extra = {}) => { if (ev) record(ev.type, { result, workspace: ws, user: req.user.id, detail: { ...ev.detail(req), ...extra } }); };
    try { const out = await fn(req, ws, `${publicBase(req)}/w/${encodeURIComponent(String((req.body || {}).slug || req.query.slug || 'personal'))}/billing/top-up`); log(ev ? ev.result : null); res.json(out); }   // the wallet page itself (/billing redirects and drops ?card=saved)
    catch (e) {
        console.warn('card:', e.message);
        log('failed', { error: String(e.message).slice(0, 200) });
        res.status(e.status && e.status < 500 ? e.status : 502).json({ success: false, error: e.status && e.status < 500 ? e.message : 'payment provider unavailable' });
    }
};
walletApi.get('/card', cardRoute((req, ws) => ipg.card(ws)));
walletApi.post('/card/setup', cardRoute((req, ws, back) => ipg.cardSetup(ws, back, req.user.email || undefined)));
walletApi.delete('/card', cardRoute((req, ws) => ipg.removeCard(ws), { type: 'wallet.card_removed', result: 'done', detail: () => ({}) }));
walletApi.put('/autopay', cardRoute((req, ws) => ipg.setAutopay(ws, !!(req.body || {}).on), { type: 'wallet.autopay', result: 'done', detail: (req) => ({ on: !!(req.body || {}).on }) }));
walletApi.post('/topup-card', cardRoute((req, ws, back) => ipg.topup(ws, Number((req.body || {}).amount), back, req.user.email || undefined), { type: 'wallet.topup_card', result: 'started', detail: (req) => ({ amount: Number((req.body || {}).amount) }) }));
walletApi.post('/portal', cardRoute((req, ws, back) => ipg.portal(ws, back)));
// No wallet pages with BILLING=off (self-host): the routes are not there at all
if (!SELF.billingOff) app.use('/api/wallet', walletApi);

// IP stock (docs/SPEC.md 9.2 D4): the owner adds bought lines, residential (one computer
// each; the create flow sees only countries with free ones) or shared datacenter lines
// ({shared: true}: every computer without its own IP). Proxy sign-ins never leave the server.
// Shared lines from Webshare (web/webshare.js; owner, 2026-10-31): on with WEBSHARE_API_KEY.
// Every 10 minutes, and soon after a purchase so the new proxies come in. WEBSHARE_BUY=0: read
// the list only (a second gateway on the same account does not buy too).
// WEBSHARE_OFF=1 (owner, 2026-11-01: the free plan's 1 GB a month ran out and every
// connection was refused): no sync and no buying, and the Webshare lines leave the stock.
// Computers on them go out directly (the k3s egress IP) from their next start.
const WEBSHARE_OFF = process.env.WEBSHARE_OFF === '1';
if (WEBSHARE_OFF && DASHBOARD_ON) {
    const n = store.syncSharedLines('webshare', []);
    console.log(`webshare: off (WEBSHARE_OFF=1); ${n.removed} line(s) left the stock`);
}
const webshare = (() => {
    const key = process.env.WEBSHARE_API_KEY;
    if (!key || !DASHBOARD_ON || WEBSHARE_OFF) return null;
    const sync = new WebshareSync({
        ws: new Webshare({ apiKey: key }), store,
        perLine: Number(process.env.WEBSHARE_LINE_COMPUTERS) || 10,
        maxMonthly: Number(process.env.WEBSHARE_MAX_MONTHLY_USD) || 20,
        buy: process.env.WEBSHARE_BUY !== '0',
        record,
    });
    const run = () => sync.run().then((st) => { if (st.state === 'bought') setTimeout(run, 2 * 60 * 1000).unref(); });
    setTimeout(run, 15 * 1000).unref();
    setInterval(run, 10 * 60 * 1000).unref();
    return { sync, run };
})();

const ipApi = express.Router();
// The countries: anyone with a workspace (the create flow); the stock itself: the platform owner
ipApi.use(requireSignedIn, (req, res, next) => {
    if (!DASHBOARD_ON) return res.status(404).json({ success: false, error: 'no dashboard here' });
    if (!workspaceOf(req)) return res.status(403).json({ success: false, error: 'no workspace' });
    if (req.path !== '/countries' && !isPlatformAdmin(req)) return res.status(403).json({ success: false, error: 'only the platform owner' });
    next();
}, express.json({ limit: '4kb' }));
ipApi.get('/countries', (req, res) => res.json({ countries: store.ipCountries() }));
ipApi.get('/', (req, res) => res.json({ lines: store.listIpStock(), webshare: webshare ? webshare.sync.status : { on: false } }));
// Sync now (the IP page's button); answers with the new status
ipApi.post('/webshare/sync', async (req, res) => {
    if (!webshare) return res.status(404).json({ success: false, error: 'Webshare is not set up (WEBSHARE_API_KEY)' });
    res.json({ webshare: await webshare.sync.run() });
});
// The line's proxy is never logged (its sign-in is a secret); the country and the line id are
ipApi.post('/', (req, res) => {
    const b = req.body || {};
    const user = req.user.id;
    try {
        const id = store.addIp({ country: b.country, proxy: b.proxy, shared: b.shared === true });
        record('ip_stock.added', { result: 'done', user, detail: { line: id, country: b.country, shared: b.shared === true } });
        res.status(201).json({ id });
    } catch (e) {
        record('ip_stock.added', { result: 'refused', user, detail: { country: b.country ?? null, cause: String(e.message).slice(0, 200) } });
        res.status(400).json({ success: false, error: e.message });
    }
});
ipApi.delete('/:id', (req, res) => {
    try {
        const done = store.removeIp(req.params.id);
        record('ip_stock.removed', { result: done ? 'done' : 'unknown', user: req.user.id, detail: { line: req.params.id } });
        res.json({ success: done });
    } catch (e) {
        record('ip_stock.removed', { result: 'refused', user: req.user.id, detail: { line: req.params.id, cause: String(e.message).slice(0, 200) } });
        res.status(409).json({ success: false, error: e.message });
    }
});
app.use('/api/ip-stock', ipApi);

// Workspace members and invitations (task #61, web/members.js): USSO decides who may do what, with
// the signed-in user's own token. Only the workspace's people are read here, nothing is kept.
app.use('/api/members', (req, res, next) => (DASHBOARD_ON ? next() : res.status(404).json({ success: false, error: 'no dashboard here' })), createMembersApi({
    ussoCall, workspaceOf, requireSignedIn, record, saas: SAAS,
    // removed here: asked at once, so their access ends now and not within the minute
    onRemoved: (ws, uid) => { if (memberships) memberships.check(ws, uid, { now: true }).catch(() => {}); },
}));

// The owner's panel shows each owner's name and e-mail (task #64): read from USSO as the gateway's
// agent, cached briefly (web/members.js). No agent here (not SaaS, or no key): no names.
const personAgent = (() => {
    if (!SAAS || !process.env.USSO_AGENT_ID || !process.env.USSO_AGENT_KEY_FILE) return null;
    try { return new UssoAgent({ ussoUrl: process.env.USSO_BASE_URL, agentId: process.env.USSO_AGENT_ID, privateKeyPem: fs.readFileSync(process.env.USSO_AGENT_KEY_FILE), scopes: ['read:sso/usso/workspace'] }); }
    catch (e) { console.error('owner names and e-mails off: ' + e.message); return null; }
})();
const personOf = createPersonLookup({ ussoUrl: process.env.USSO_BASE_URL, agent: personAgent });

// Current workspace roles for people whose access comes from a role (RC-share r5.1 2.2, 2.6): rooms.resolve
// reads the cached verdict in place of the token's roles. No agent (not SaaS, or no key): the token decides.
// It belongs to the shared screen: with MEDIA_FANOUT off the token's roles decide, as before (Codex round 4)
const roleVerdicts = personAgent && process.env.MEDIA_FANOUT === '1' ? createRoleVerdicts({ ask: Home.ussoMemberRoles({ ussoUrl: process.env.USSO_BASE_URL, agent: personAgent }) }) : null;
rooms.verdicts = roleVerdicts;
// A person's level in a room through one share, as reapplySession reads it (none without a share: they came as an owner)
function levelThroughShare(room, p) {
    const rec = p.via ? store.get(p.via) : null;
    if (!rec || rec.closed_at || (rec.desktop_id || '') !== room.key || rec.owner_id !== room.session.ownerId) return Level.NONE;
    return P.effectiveLevel(rec, p.anonymous ? null : p.userId);
}
// Every desktop connection the person opened in this room as an owner of it ends
function closeAsOwner(room, userId) {
    for (const conn of [...room.clientConnections]) {
        const sh = shareOf(conn);
        if (!sh || sh.userId !== userId || !sh.isOwner) continue;
        conn.noHold = true;
        try { conn.close(); } catch (e) { /* gone */ }
    }
    if (fanoutOpener) fanoutOpener.recheckRoom(room.key);
    else if (mediaOpener && room.screenLink) mediaOpener.recheckRoom(room.key, mediaMayStay.bind(null, room)).catch(() => {});
}
// A demotion (r5.1 2.6): room.members, then the presence tabs, then every desktop connection the person opened as an
// owner is closed (its page reconnects and is resolved again, with the verdict); media re-checks follow the hub.
if (roleVerdicts) roleVerdicts.onDemote((workspaceId, userId) => {
    for (const room of rooms.demote(workspaceId, userId, levelThroughShare)) {
        closeAsOwner(room, userId);
        console.log(JSON.stringify({ event: 'share.demoted', workspace: workspaceId, desktop: room.key, user: userId }));
    }
});

// Members who left (or whose role changed) lose what is open now, not only the next request: asked
// about every minute while they are on a computer, and every 10 minutes for each computer's
// creator, whose share links and agents' access end with them (rooms.js, browser-access.js).
if (personAgent) {
    let silentAt = -Infinity, silent = 0;
    memberships = createMembership({
        ask: Home.ussoMemberRoles({ ussoUrl: process.env.USSO_BASE_URL, agent: personAgent }),
        saved: { list: () => store.listMemberAnswers(), set: (a) => store.setMemberAnswer(a) },
        // no answer: counted, and one line a minute at most
        onAsked: (answer) => {
            M.membership.inc({ answer });
            if (answer !== 'unknown') return;
            silent++;
            if (Date.now() - silentAt < 60 * 1000) return;
            console.warn(JSON.stringify({ event: 'workspace.membership_unknown', result: 'failed', asked: silent }));
            silentAt = Date.now(); silent = 0;
        },
    });
    const workspaceOfRoom = (room) => room.workspaceId || (room.home && room.home.workspaceId) || null;
    memberships.onChange((ws, uid, { gone, roles }) => {
        const role = R.roleFrom(roles);
        const mayUse = !gone && R.can(role, 'computers.use'), mayAll = !gone && R.can(role, 'computers.all');
        let closed = 0;
        // their own computers' rooms, with everyone in them (what they shared ends too)...
        if (!mayUse) for (const room of rooms.all()) if (workspaceOfRoom(room) === ws && room.session.ownerId === uid) { closeRoom(room.key, 'ended'); closed++; }
        // ...and their place, as an admin, on the others' computers
        if (!mayAll) {
            const asAdmin = rooms.all().filter((room) => room.workspaceId === ws && room.session.ownerId !== uid && room.session.isOwnerUser(uid));
            if (asAdmin.length) rooms.demote(ws, uid, levelThroughShare);
            for (const room of asAdmin) { closeAsOwner(room, uid); closed++; }
        }
        if (!mayUse && codeEdge) codeEdge.end(uid);
        if (!mayUse) boxEdge.end(ws, uid);
        if (gone || closed) console.log(JSON.stringify({ event: 'workspace.access_changed', workspace: ws, user: uid, gone, role: gone ? null : role, rooms: closed }));
    });
    const liveMembers = () => {
        for (const room of rooms.all()) {
            const ws = workspaceOfRoom(room);
            if (!ws) continue;
            const here = new Set([...room.session.participants.values()].map((p) => p.userId));
            for (const conn of room.clientConnections) { const sh = shareOf(conn); if (sh) here.add(sh.userId); }
            for (const uid of here) if (room.session.isOwnerUser(uid)) memberships.check(ws, uid).catch(() => {});
        }
    };
    let asking = false;
    const creators = async () => {
        if (asking) return;
        asking = true;
        try {
            const seen = new Set();
            for (const d of store.listAllDesktops()) {
                const key = d.workspace_id + ' ' + d.owner_id;
                if (!d.workspace_id || d.workspace_id === d.owner_id || seen.has(key)) continue;
                seen.add(key);
                await memberships.check(d.workspace_id, d.owner_id);
            }
        } catch (e) { console.warn('members of workspaces:', e.message); } finally { asking = false; }
    };
    // MEMBERSHIP_CHECK_MS is read only with NODE_ENV=test (the gateway-process harness)
    const everyMs = process.env.NODE_ENV === 'test' && Number(process.env.MEMBERSHIP_CHECK_MS) >= 100 ? Number(process.env.MEMBERSHIP_CHECK_MS) : 0;
    setInterval(liveMembers, everyMs || 60 * 1000).unref();
    setInterval(creators, everyMs || 10 * 60 * 1000).unref();
    setTimeout(creators, everyMs || 5000).unref();
}

// The support chat (web/support-chat.js; card #62). The AI provider is not chosen yet: the "none"
// provider hands every conversation to the owner, who is told on Telegram (TELEGRAM_BOT_TOKEN,
// TELEGRAM_CHAT_ID; without them the hand-off only shows in the admin panel).
// SUPPORT_AI_PER_DAY: AI answers one visitor gets in 24 hours, then a person answers (default 30;
// card #69: no overall cap, support never stops; the cost is reported at /api/admin/support/ai-usage)
const aiPerDay = /^\d{1,6}$/.test(process.env.SUPPORT_AI_PER_DAY || '') ? Number(process.env.SUPPORT_AI_PER_DAY) : undefined;
const supportChat = createSupportChat({
    store, provider: chatAi.none, telegram: createFounderTelegram({ token: process.env.TELEGRAM_BOT_TOKEN, chatId: process.env.TELEGRAM_CHAT_ID }), record,
    limits: aiPerDay === undefined ? {} : { aiPerWindow: aiPerDay },
});
// A computer's network check for support (web/device-support.js): no session, strict limits
const founderTelegram = createFounderTelegram({ token: process.env.TELEGRAM_BOT_TOKEN, chatId: process.env.TELEGRAM_CHAT_ID });
const deviceSupport = require('./device-support').deviceSupport({ store, telegram: founderTelegram, log: homeDeps.log, clientOf: limitClient });
// rejections past the limit are counted, and written once a minute (one line and one row)
setInterval(() => deviceSupport.flush(), 60 * 1000).unref();
app.post('/api/device/support', deviceSupport.parse, deviceSupport);
app.use('/api/support', (req, res, next) => (DASHBOARD_ON ? next() : res.status(404).json({ success: false, error: 'no dashboard here' })), createSupportChatApi({ service: supportChat, requireSignedIn }));

// Support makes a computer for a customer (POST /api/admin/computers; owner, 2026-11-25): the
// same steps as the customer's own create (the first month paid before anything is built), in
// the customer's workspace and owned by them. spec.amount: the price the owner sets for the
// first month (else the list price). Errors carry the HTTP status the panel passes on.
async function createComputerFor(spec, by) {
    if (!accounting) throw Object.assign(new Error('no billing here'), { status: 404 });
    // A typo must not make a wallet or a computer nobody owns: the workspace must already have a wallet
    if (!(await accounting.balanceIfAny(spec.workspace).catch(() => null))) throw Object.assign(new Error('workspace: no wallet for it (is the id right?)'), { status: 404 });
    // The same request sent again (its answer was lost) is the same computer
    const formKey = spec.key ? JSON.stringify([spec.workspace, 'support', spec.key]) : null;
    const made = formKey && store.desktopOfForm(formKey);
    if (made) return made;
    let d;
    try {
        // A line held by a customer's IP purchase in flight is not free (same check as POST /api/desktops)
        if (spec.ipCountry) {
            const c = D.validCountry(spec.ipCountry);
            if (store.freeIpCount(c) - (ipReserving.get(c) || 0) <= 0) throw new Error(`no free IP in ${c}`);
        }
        d = store.createDesktop({ ownerId: spec.owner, workspaceId: spec.workspace, name: spec.name, vcpus: spec.vcpus, ramGb: spec.ramGb, diskGb: spec.diskGb, ipCountry: spec.ipCountry || null, formKey });
    } catch (e) {
        throw Object.assign(e, { status: e.message.startsWith('no free IP') ? 409 : 400 });
    }
    // Held until its build takes over, as in the customer's own create
    ipBusy.add(d.id);
    try { return await payAndBuildFor(d, spec, by); }
    finally { ipBusy.delete(d.id); }
}
async function payAndBuildFor(d, spec, by) {
    const needed = checkAmount(spec.amount ?? monthlyOf(d));
    // The customer's wallet only: support never pulls money from their saved card
    const key = monthKey(d), description = `${d.name}: first month`;
    try {
        const q = store.chargeQuote(key, d.workspace_id, needed, description);
        try { await accounting.charge(d.workspace_id, q.amount, { key, description: q.description }); }
        catch (e) { if (customerCannotPay(e)) store.dropChargeQuote(key); throw e; }
    } catch (e) {
        if (customerCannotPay(e)) store.deleteDesktop(d.id);      // nothing charged; frees its IP line too
        else { store.setDesktopStatus(d.id, 'stopped'); console.log(JSON.stringify({ event: 'billing.first_month_pending', desktop: d.id, workspace: d.workspace_id, error: e.message })); reporter.capture(e, { tags: { source: 'owner-create' }, extra: { desktop: d.id, workspace: d.workspace_id } }); }
        record('desktop.create', { result: customerCannotPay(e) ? 'cannot_pay' : 'billing_failed', workspace: d.workspace_id, desktop: d.id, user: by, detail: { amount: needed, by: 'owner', error: String(e.message).slice(0, 200) } });
        // On our side the computer is kept (stopped, unpaid): its id goes back so nobody makes it twice
        throw Object.assign(new Error(customerCannotPay(e) ? 'the wallet cannot pay the first month' : 'billing unavailable; the computer was kept, stopped and unpaid (turn it on to settle the same payment)'), { status: customerCannotPay(e) ? 402 : 502, ...(customerCannotPay(e) ? {} : { desktop: { id: d.id, status: 'stopped' } }) });
    }
    d = store.setPaidUntil(d.id, Date.now() + PERIOD_MS);
    record('desktop.create', { result: 'paid', workspace: d.workspace_id, desktop: d.id, user: by, detail: { amount: needed, kind: d.kind, by: 'owner' } });
    build(d, 'create', by);
    return d;
}

// The platform owner's panel (web/admin.js): only the owner; signed out 401, others 403
app.use('/api/admin', (req, res, next) => (DASHBOARD_ON ? next() : res.status(404).json({ success: false, error: 'no dashboard here' })), createAdminApi({
    store, accounting, vouchers, record, requireSignedIn, isOwner: isPlatformAdmin, version: VERSION, personOf, support: supportChat,
    serverMemory: () => serverAvailable, monthlyOf, resourcesOf: D.resourcesOf, changeConfig, createComputer: createComputerFor,
    // the screen path of a cloud computer (docs/cloud-own-screen.md): a link switch makes the enrolment and applies
    // the computer again; the room is closed, so the next page uses the new path (cloud-screen.js switchScreen)
    screenPath: async (d, path) => {
        if (!cloudScreen) {
            if (path !== 'guacd') throw new Error('the link screen is not set up on this server');
            const changed = store.setDesktopScreenPath(d.id, path);
            if (changed) closeRoom(d.id, 'screen changed');
            return { changed };
        }
        const r = await cloudScreen.switchScreen(d, path, {
            // link accepts only a masked address here (store.js MASKED_ACCOUNT_RE); no person approves a cloud enrolment
            account: 'c•••@abrdesk', workspace: 'Cloud',
            recreate: (x) => orchestrate('POST', `/desktops/${x.id}/start${wsQuery(x)}`, buildSpec(x)),
        });
        if (r.changed) closeRoom(d.id, 'screen changed');
        return r;
    },
    // the owner's "forget the device" (finding 4): a live device is revoked at link, then the computer can enrol again
    forgetDevice: (d) => {
        if (!cloudScreen) throw new Error('the link screen is not set up on this server');
        return cloudScreen.forget(d);
    },
    memoryOf: (d) => { const h = memoryCache.get(d.id); return h && Date.now() - h.at < 180000 ? h.value : null; },
}));

// "I want this" on coming-soon items (any signed-in user); counts for the owner
app.get('/api/interest', requireSignedIn, (req, res) => res.json({ mine: store.interestsOf(req.user.id), ...(isPlatformAdmin(req) ? { counts: store.interestCounts() } : {}) }));
app.post('/api/interest', requireSignedIn, express.json({ limit: '1kb' }), (req, res) => {
    try { store.setInterest(req.user.id, String((req.body || {}).item || ''), !!(req.body || {}).want); res.json({ mine: store.interestsOf(req.user.id) }); }
    catch (e) { res.status(400).json({ success: false, error: e.message }); }
});

// Owner-only 5-protocol launcher for testing the owner's live computer (off unless OWNER_PROTO_* set)
const { createOwnerProtoApi } = require('./owner-proto');
app.use('/api/owner-proto', createOwnerProtoApi({ env: process.env, requireSignedIn, isOwner: isOwnerUser, sameOrigin, authEnabled: AUTH_ENABLED, ownerConfigured: !!(process.env.UDESK_OWNER && process.env.UDESK_OWNER.trim()) }));

// Who is signed in, their workspaces (USSO: GET /workspaces/mine, with their own token)
// and the packages. The current workspace is the one of this session.
const PACKAGES = Object.entries(TIERS).map(([id, t]) => ({ id, cpus: t.cpus, memoryGb: t.memoryGb, diskGb: t.diskGb }));
// The address of a workspace (/w/{slug}): "personal" for the user's own one (owner,
// 2026-11-01: /w/personal-01a1907a-... was a bad link; each user has one personal
// workspace, so the word is never ambiguous). Others: the address chosen in abrdesk
// (owner, 2026-11-01: addresses are chosen and editable; kept in store.workspace_slugs,
// as USSO cannot change a slug), else USSO's slug. Older links (USSO's slug, the uid)
// still lead there (aliases).
const wsOut = (w, current, role, chosen) => ({
    uid: w.uid || w.id,
    slug: w.type === 'personal' ? 'personal' : (chosen || w.slug || w.uid || w.id),
    aliases: [w.slug, w.uid || w.id].filter(Boolean),
    name: w.type === 'personal' ? 'Personal' : (w.name || w.slug || 'Workspace'),
    personal: w.type === 'personal',
    // The role is known for the session's workspace only (from its token)
    role: (w.uid || w.id) === current ? role : null,
});
async function workspacesOf(req) {
    const out = await ussoCall(req.ussoToken, 'GET', '/workspaces/mine?is_active=true');
    const list = Array.isArray(out) ? out : (out.items || out.data || []);
    const chosen = store.workspaceSlugs(list.map(w => w.uid || w.id));
    return list.map(w => wsOut(w, req.user.workspaceId, roleOf(req), chosen[w.uid || w.id]));
}
app.get('/api/me', requireSignedIn, async (req, res) => {
    // id: the user's own USSO id, so the owner can read it here and set the platform
    // owner (ABRDESK_OWNER) without anyone reading USSO's user records (2026-10-30)
    const user = { id: req.user.id, name: req.user.name || 'User', email: req.user.email || null, platformOwner: isPlatformAdmin(req) };
    if (!DASHBOARD_ON) return res.status(404).json({ success: false, error: 'no dashboard here' });
    if (!SAAS) {
        if (!workspaceOf(req)) return res.status(403).json({ success: false, error: 'only the owner' });
        return res.json({ user, current: 'personal', currentId: req.user.id, workspaces: [{ uid: req.user.id, slug: 'personal', name: 'Personal', personal: true, role: 'owner' }], packages: PACKAGES, usso: USSO_PUBLIC_URL, support: SUPPORT });
    }
    try {
        const workspaces = await workspacesOf(req);
        const cur = workspaces.find(w => w.uid === req.user.workspaceId);
        res.json({ user, current: cur ? cur.slug : null, currentId: cur ? cur.uid : null, workspaces, packages: PACKAGES, usso: USSO_PUBLIC_URL, support: SUPPORT });
    } catch (e) {
        console.warn('workspaces:', e.message);
        res.status(502).json({ success: false, error: 'workspaces unavailable' });
    }
});

// Sign out (menu: Sign out); the page then goes to / and so to the sign-in page
app.post('/api/logout', async (req, res) => { if (req.user && codeEdge) codeEdge.end(req.user.id); await logout(req, res); res.json({ success: true }); });

// The user's own settings (web/settings.js), the same in every workspace
app.get('/api/settings', requireSignedIn, (req, res) => res.json(Settings.merge(store.getSettings(req.user.id), {})));
app.put('/api/settings', requireSignedIn, express.json({ limit: '2kb' }), (req, res) => {
    try { res.json(store.setSettings(req.user.id, Settings.merge(store.getSettings(req.user.id), req.body || {}))); }
    catch (e) { res.status(400).json({ success: false, error: e.message }); }
});

// Switch to another of the user's workspaces (USSO issues a session for it)
app.post('/api/workspaces/switch', requireSignedIn, express.json({ limit: '1kb' }), async (req, res) => {
    if (!SAAS) return res.status(404).json({ success: false, error: 'one workspace here' });
    try {
        // by id when given (two workspaces may have the same address: the /link page), else by address
        const uid = (req.body || {}).uid;
        const slug = String((req.body || {}).slug || '');
        const list = await workspacesOf(req);
        const w = typeof uid === 'string' ? list.find(x => x.uid === uid) : list.find(x => x.slug === slug || x.aliases.includes(slug));
        if (!w) return res.status(404).json({ success: false, error: 'no such workspace' });
        if (w.uid !== req.user.workspaceId) await switchWorkspace(req, res, w.uid);
        res.json({ slug: w.slug });
    } catch (e) {
        console.warn('switch workspace:', e.message);
        res.status(e.status === 401 ? 401 : 502).json({ success: false, error: 'switch failed' });
    }
});

const SLUG_RULE = 'slug: 3-32 small letters, digits or "-"';

// A new workspace (the user becomes its admin in USSO), then switch to it
app.post('/api/workspaces', requireSignedIn, express.json({ limit: '1kb' }), async (req, res) => {
    if (!SAAS) return res.status(404).json({ success: false, error: 'one workspace here' });
    const name = String((req.body || {}).name || '').trim();
    if (!name || name.length > 60) return res.status(400).json({ success: false, error: 'name: 1-60 characters' });
    // The address the user picks (/w/{slug}), checked before the workspace is made
    const slug = String((req.body || {}).slug || '').trim().toLowerCase();
    if (slug && !SessionStore.isWorkspaceSlug(slug)) return res.status(400).json({ success: false, error: SLUG_RULE });
    if (slug && !store.isWorkspaceSlugFree(slug)) return res.status(409).json({ success: false, error: 'this address is taken' });
    try {
        const w = await ussoCall(req.ussoToken, 'POST', '/workspaces/mine', { name, type: 'business', is_active: true });
        const uid = w.uid || w.id;
        let out = w.slug || uid;
        // Taken in between (two at once): the workspace stays, with USSO's address
        if (slug) try { out = store.setWorkspaceSlug(uid, slug); } catch (e) { console.warn('workspace address:', e.message); }
        // The page switches at USSO when it opens the new address; the gateway's switch
        // needs a refresh cookie it may not have (it lives on the USSO host)
        let switched = true;
        try { await switchWorkspace(req, res, uid); } catch (e) { switched = false; console.warn('create workspace: switch later:', e.message); }
        res.status(201).json({ slug: out, switched });
    } catch (e) {
        console.warn('create workspace:', e.message);
        res.status(e.status === 403 ? 403 : 502).json({ success: false, error: 'create workspace failed' });
    }
});

// Change the address of this session's workspace (owner and admin). The personal one is
// always /w/personal. Links with the old chosen address stop working.
app.put('/api/workspaces/current/slug', requireSignedIn, express.json({ limit: '1kb' }), async (req, res) => {
    if (!SAAS) return res.status(404).json({ success: false, error: 'one workspace here' });
    if (!R.can(roleOf(req), 'workspace.manage')) return res.status(403).json({ success: false, error: 'owner or admin only' });
    const slug = String((req.body || {}).slug || '').trim().toLowerCase();
    if (!SessionStore.isWorkspaceSlug(slug)) return res.status(400).json({ success: false, error: SLUG_RULE });
    try {
        const w = (await workspacesOf(req)).find(x => x.uid === req.user.workspaceId);
        if (!w) return res.status(404).json({ success: false, error: 'no such workspace' });
        if (w.personal) return res.status(400).json({ success: false, error: 'the personal workspace is always /w/personal' });
        store.setWorkspaceSlug(w.uid, slug);
        console.log(JSON.stringify({ event: 'workspace.slug', workspace: w.uid, by: req.user.id, from: w.slug, to: slug }));
        res.json({ slug });
    } catch (e) {
        if (e.message === 'taken') return res.status(409).json({ success: false, error: 'this address is taken' });
        console.warn('workspace address:', e.message);
        res.status(e.status === 401 ? 401 : 502).json({ success: false, error: 'workspace address failed' });
    }
});

// The dashboard app (dashboard/, React + Minimal, built into web/app) at /w/{workspace}/...
const APP_DIR = path.join(__dirname, 'app');
const appGuard = (req, res, next) => {
    if (!DASHBOARD_ON) return page(res, 404, 'The dashboard is not on here', () => '');
    if (!SAAS && !workspaceOf(req)) return page(res, 403, 'The dashboard is for the owner only', () => '');
    next();
};
app.get('/dashboard', requireSignedIn, appGuard, (req, res) => res.redirect(SAAS ? '/w' : '/w/personal'));
app.use('/w/assets', express.static(path.join(APP_DIR, 'assets'), { index: false, immutable: true, maxAge: '365d' }));
// Browser link (docs/home/PROTOCOL.md 4.4): the page the computer opens, /link?d=CODE. Sign-in
// first (it comes back here); the page asks /api/home/link-requests.
app.get('/link', (req, res) => {
    // The page itself, for anyone: it holds no data. The token is in the address's fragment
    // (/link#t=TOKEN), which no browser sends; the page keeps it in this tab and signs in through
    // /link-signin when /api/me says it must (web/link-page.html).
    res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY' }).sendFile(path.join(__dirname, 'link-page.html'));
});
// The page's sign-in round trip: sign-in comes back here, then to /link in the same tab
app.get('/link-signin', requireSignedIn, (req, res) => res.redirect(302, '/link'));
// Every address the panel's router opens as that page goes through its tap check, by the
// router's own rules (Home.isConnectAndroidPath: decoded segments, any case, trailing slashes;
// Codex reviews of 1.81); any other address goes on to the panel
app.get(['/w', '/w/*'], (req, res, next) => next(Home.isConnectAndroidPath(req.path) ? undefined : 'route'),
    Home.connectAndroidOpen, Home.connectAndroidSignIn(loginUrl, workspaceOf));
// the page before sign-in binds its sign-in tag to the app's request (third Codex review of 1.81)
app.post('/w/connect/android/round', sameOrigin, express.json({ limit: '1kb' }), Home.connectAndroidBind);
app.get(['/w', '/w/*'], requireSignedIn, appGuard, (req, res) => {
    // never inside another site's frame: every panel page, /w/connect/android included (review of 1.78.0-rc1)
    res.set({ 'Cache-Control': 'no-store', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': "frame-ancestors 'none'" }).sendFile(path.join(APP_DIR, 'index.html'), (e) => {
        if (e) page(res, 503, 'The dashboard is not built yet', () => '<p>dashboard/: bun run build</p>');
    });
});

// ---- code-server (VS Code in the browser) at /code/ ---------------------------------
// It runs inside the desktop container on the internal network, without a password of
// its own; this proxy is the only way in, behind the same sign-in as the desktop.
const CODE_SERVER = new URL(CODE_SERVER_ON ? (process.env.CODE_SERVER_URL || 'http://plasma:8443') : 'http://localhost:9');

// The visitor's cookies and sign-in stay here: they would reach the desktop
function proxyHeaders(req) {
    const { cookie, authorization, 'proxy-authorization': _, ...headers } = req.headers;
    return {
        ...headers,
        'x-forwarded-proto': req.headers['x-forwarded-proto'] || 'https',
        'x-forwarded-host': req.headers['x-forwarded-host'] || req.headers.host,
    };
}

app.use('/code', (req, res) => {
    if (!CODE_SERVER_ON) return res.status(404).type('text').send('No VS Code on this desktop');
    // code-server uses relative URLs: the base must end with a slash
    if (req.originalUrl === '/code') return res.redirect(302, '/code/');
    const upstream = http.request({
        hostname: CODE_SERVER.hostname, port: CODE_SERVER.port, method: req.method,
        path: req.url, headers: proxyHeaders(req),
    }, (r) => {
        const { 'set-cookie': _, 'clear-site-data': __, 'service-worker-allowed': ___, ...headers } = r.headers;
        res.writeHead(r.statusCode, headers);
        r.pipe(res);
    });
    upstream.on('error', (e) => {
        console.warn('code-server proxy:', e.message);
        if (!res.headersSent) res.status(502).type('text').send('code-server is not reachable');
        else res.end();
    });
    req.pipe(upstream);
});

// Must match the volume mount in docker-compose.yml (/app/data/downloads)
const DOWNLOADS_DIR = path.join(__dirname, 'data', 'downloads');
if (!fs.existsSync(DOWNLOADS_DIR)) {
    fs.mkdirSync(DOWNLOADS_DIR, { recursive: true });
}

// Multer storage: straight into the deployment desktop's Downloads, or (a dashboard
// computer) a temp file the gateway then streams to the computer's agent
const UPLOAD_TMP = path.join(os.tmpdir(), 'udesk-uploads');
fs.mkdirSync(UPLOAD_TMP, { recursive: true });
const uploadName = (file) => safeName(Buffer.from(file.originalname, 'latin1').toString('utf8')) || 'upload';
const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, req.filesDesktop ? UPLOAD_TMP : DOWNLOADS_DIR),
    filename: (req, file, cb) => {
        // Keep the original (UTF-8) name, but never a path
        cb(null, req.filesDesktop ? crypto.randomBytes(12).toString('hex') : uploadName(file));
    }
});

// A dashboard computer's upload: each temp file to its agent, then gone from here
async function toAgent(req) {
    const names = [];
    try {
        for (const f of req.files || []) {
            const name = uploadName(f);
            await agentFiles.put(req.filesDesktop, name, f.path);
            names.push(name);
        }
    } finally {
        for (const f of req.files || []) fs.rmSync(f.path, { force: true });
    }
    return names;
}
const upload = multer({ storage, limits: { fileSize: 2 * 1024 * 1024 * 1024, files: 50, fields: 20, fieldSize: 64 * 1024 } });
// What one person, and everyone together, may have on this server's disk at once (audit
// 2026-12-27, G7): it is the gateway's own disk, and a full one stops every computer's page.
const UPLOAD_TOTAL = 10 * 1024 ** 3, UPLOADS_PER_USER = 3, UPLOAD_KEEP_FREE = 5 * 1024 ** 3;
const uploading = new Map();       // user id -> { count, bytes } of uploads being received or passed on
let uploadingBytes = 0;
function uploadGate(req, res, next) {
    const no = (status, error) => { res.set('Connection', 'close').status(status).json({ success: false, error }); req.resume(); };
    const size = Number(req.get('content-length'));
    if (!Number.isSafeInteger(size) || size <= 0) return no(411, 'the size of the upload is needed');
    if (size > UPLOAD_TOTAL) return no(413, 'too much at once: send at most 10 GB, 2 GB a file');
    const mine = uploading.get(req.user.id) || { count: 0, bytes: 0 };
    if (mine.count >= UPLOADS_PER_USER || (mine.count && mine.bytes + size > UPLOAD_TOTAL)) return no(429, 'wait for the uploads under way, then send more');
    let free = Infinity;
    try { const f = fs.statfsSync(req.filesDesktop ? UPLOAD_TMP : DOWNLOADS_DIR); free = f.bavail * f.bsize; } catch (e) { /* unknown: not refused */ }
    // small ones pass anyway: a disk that is low already is the monitoring's to tell
    if (size > 16 * 1024 * 1024 && size + uploadingBytes > free - UPLOAD_KEEP_FREE) return no(507, 'no room for this upload right now; try again later');
    mine.count++; mine.bytes += size;
    uploading.set(req.user.id, mine);
    uploadingBytes += size;
    res.once('close', () => {
        uploadingBytes -= size;
        mine.count--; mine.bytes -= size;
        if (!mine.count) uploading.delete(req.user.id);
    });
    next();
}

// A plain file name inside DOWNLOADS_DIR, or null (blocks ../ and absolute paths)
function safeName(name) {
    const base = path.basename(String(name || ''));
    if (!base || base === '.' || base === '..') return null;
    return base;
}

// File Upload endpoint
app.post('/api/upload', uploadGate, upload.array('files'), async (req, res) => {
    if (!req.filesDesktop) return res.json({ success: true, count: req.files ? req.files.length : 0 });
    try { res.json({ success: true, count: (await toAgent(req)).length }); } catch (e) {
        console.error('Upload to computer failed:', e.message);
        if (androidStarting(req, res, e)) return;
        res.status(502).json({ success: false });
    }
});

// Paste of files/images from the browser: save them to Downloads, ask the desktop's
// udesk-clipd to put them on the X clipboard, and answer once it has (it deletes the
// request file), so the client can press Ctrl+V right after.
const CLIP_DIR = path.join(DOWNLOADS_DIR, '.udesk-clip');
const CLIP_REQUEST = path.join(CLIP_DIR, 'request');
app.post('/api/clipboard-files', uploadGate, upload.array('files'), async (req, res) => {
    if (req.filesDesktop) {
        try {
            const names = await toAgent(req);
            if (!names.length) return res.status(400).json({ success: false });
            res.json({ success: true, count: names.length, clipboard: await agentFiles.clip(req.filesDesktop, names) });
        } catch (e) {
            console.error('Clipboard files to computer failed:', e.message);
            if (androidStarting(req, res, e)) return;
            res.status(502).json({ success: false });
        }
        return;
    }
    const names = (req.files || []).map(f => f.filename);
    if (!names.length) return res.status(400).json({ success: false });
    try {
        fs.mkdirSync(CLIP_DIR, { recursive: true });
        fs.writeFileSync(CLIP_REQUEST, names.join('\n') + '\n');
        for (let i = 0; i < 25 && fs.existsSync(CLIP_REQUEST); i++) {
            await new Promise(r => setTimeout(r, 100));
        }
        const ready = !fs.existsSync(CLIP_REQUEST);
        if (!ready) fs.rmSync(CLIP_REQUEST, { force: true });
        res.json({ success: true, count: names.length, clipboard: ready });
    } catch (e) {
        console.error('Clipboard files failed:', e);
        res.status(500).json({ success: false });
    }
});

// File List endpoint
// The screen page's memory notice: the computer this page shows (?desktop=, ?session=), for
// anyone the room lets in. Not a dashboard computer, or not running: nothing measured.
app.get('/api/memory', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const { sid, desktopId } = placeOf(req.query);
    const { room, level } = req.user ? accessFor(req.user, sid, desktopId) : {};
    if (!room || level < Level.VIEW) return res.status(403).json({ success: false, error: 'no access' });
    const d = room.key ? store.getDesktop(room.key) : null;
    if (!DASHBOARD_ON || !d || d.status !== 'running' || building.has(d.id)) return res.json(NO_MEMORY);
    // A member of the computer's workspace gets its dashboard page, where a bigger package
    // is chosen (the workspace's uid leads there: the dashboard turns it into its address)
    const manage = workspaceOf(req) === d.workspace_id ? `/w/${encodeURIComponent(d.workspace_id)}/m/${d.id}#package` : null;
    res.json({ ...(await memoryOf(d).catch(() => NO_MEMORY)), manage });
});

app.get('/api/files', async (req, res) => {
    if (req.filesDesktop) {
        try { return res.json({ success: true, files: await agentFiles.list(req.filesDesktop) }); } catch (e) {
            console.error('List computer files failed:', e.message);
            if (androidStarting(req, res, e)) return;
            return res.status(502).json({ success: false });
        }
    }
    try {
        const files = fs.readdirSync(DOWNLOADS_DIR).filter(n => !n.startsWith('.')).map(name => {
            const stat = fs.statSync(path.join(DOWNLOADS_DIR, name));
            return {
                name,
                size: stat.size,
                mtime: stat.mtime
            };
        });
        res.json({ success: true, files });
    } catch (e) {
        console.error('List files failed:', e);
        res.status(500).json({ success: false });
    }
});

// File Download endpoint
app.get('/api/download/:filename', async (req, res) => {
    const name = safeName(req.params.filename);
    if (req.filesDesktop) {
        try {
            const r = name ? await agentFiles.get(req.filesDesktop, name) : null;
            if (!r || r.status !== 200) return res.status(404).send('Not Found');
            res.attachment(name);
            if (r.headers.get('content-length')) res.set('Content-Length', r.headers.get('content-length'));
            return Readable.fromWeb(r.body).on('error', () => res.destroy()).pipe(res);
        } catch (e) {
            console.error('Download from computer failed:', e.message);
            if (androidStarting(req, res, e)) return;
            return res.status(502).send('The computer did not answer');
        }
    }
    const filePath = name && path.join(DOWNLOADS_DIR, name);
    if (filePath && fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
        res.download(filePath);
    } else {
        res.status(404).send('Not Found');
    }
});

// Secrets come from the environment (.env, never committed). Fail fast if missing.
const SECRET_KEY = process.env.GUAC_SECRET_KEY || '';
if (process.env.NODE_ENV !== 'test' && require('./selfhost').isExampleKey(SECRET_KEY)) {
    console.error('GUAC_SECRET_KEY is the example from the documentation: give it a random value of 32 characters (openssl rand -hex 16)');
    process.exit(1);
}
if (Buffer.byteLength(SECRET_KEY) !== 32) {
    console.error('GUAC_SECRET_KEY must be set (exactly 32 bytes)');
    process.exit(1);
}

function clampSize(value, fallback) {
    const n = parseInt(value, 10);
    return Number.isFinite(n) ? Math.min(Math.max(n, 320), 4096) : fallback;
}

// A browser tab (device) id: every tab joins the one live desktop connection, so tabs and
// devices no longer push each other out (the gateway's join, share.js devices)
const TAB_RE = /^[\w-]{8,64}$/;

// The desktop connection's token: the owner, or anyone who may enter the session given
app.get('/api/token', (req, res) => {
    const { sid, desktopId } = placeOf(req.query);
    const { room, level } = accessFor(req.user || req.guest, sid, desktopId);
    if (!room || level < Level.VIEW) {
        return res.status(req.user ? 403 : 401).json({ success: false, error: req.user ? 'no access' : 'login required' });
    }
    const d = room.key ? store.getDesktop(room.key) : null;
    // A home computer (task G3): this asks link for nothing and wakes nothing (I19); the stream
    // is asked for only when the WebSocket really dials (upgrade handler, Home.createHomeOpener).
    // The token carries the size only: guacd's settings are built from the room there, never
    // from the token.
    const home = !!d && D.isHome(d);
    // An AI coding box has no screen (docs/PLAN-ai-box.md A2): it is opened at its web address
    if (D.isBox(d)) return res.status(409).json({ success: false, error: 'a box has no screen: open it at its web address' });
    if (room.key && !home && (!d || d.status !== 'running')) return res.status(409).json({ success: false, error: 'the desktop is not running' });
    // Sealed (AES-256-GCM), for this computer only (home or cloud), for a short while
    // (desktop.js sealToken)
    // A cloud computer's sign-in is read from its record now, not from the room (made when
    // first entered): a computer built again on another image has another user
    const desktop = d && !home ? dashboardDesktop(d) : room.desktop;
    const connection = guacdConnection(desktop, { width: clampSize(req.query.w, 1920), height: clampSize(req.query.h, 1080) });
    const token = sealToken(SECRET_KEY, connection, { room: room.key });
    // home: the page waits longer and says "Waking your computer…" (public/home-connect.js)
    res.json(home ? { token, home: true } : { token });
});

const clientOptions = {
    // guacamole-lite's own AES-CBC token (no integrity check) is not used: the upgrade handler
    // opens the sealed token and decryptToken (below) hands guacamole-lite its settings
    crypt: {
        cypher: 'AES-256-CBC',
        key: SECRET_KEY
    },
    // NORMAL, not DEBUG: DEBUG logs every instruction, including keystrokes and clipboard
    log: {
        level: 'NORMAL'
    }
};

// guacd: the compose service by default; on k3s its Service, reached from Docker (9.2 D14)
const guacdOptions = {
    host: process.env.GUACD_HOST || 'guacd',
    port: Number(process.env.GUACD_PORT) || 4822
};

// The gateway routes WebSocket upgrades itself (see below): guacamole-lite gets only
// the desktop ones, code-server the /code/ ones.
// port: undefined overrides guacamole-lite's default port (8080), which ws rejects with noServer
// maxPayload: a page's message is a few KB (ws would take 100 MB)
const websocketOptions = { noServer: true, port: undefined, maxPayload: 1024 * 1024 };

const guacServer = new GuacamoleLite(websocketOptions, guacdOptions, clientOptions);
// guacamole-lite emits 'error' when a guacd or browser socket fails; without a listener
// that is an unhandled error and the whole gateway exits (found while testing reconnects)
guacServer.on('error', (connection, error) => console.warn('Connection error:', error && (error.message || error)));

// Home computers (task G3, docs/home/S1-guacd.md): a second server object whose guacd is link's
// pass-through (LINK_PASS_HOST:LINK_PASS_PORT, an IP address checked by homeConfig), chosen per
// upgrade by the room (same WebSocket path). Every patch below is on the shared prototypes, so
// hold, join and the input gate work for both. Only with home computers on.
const homeServer = homeLink ? new GuacamoleLite(websocketOptions, { host: homeCfg.pass.host, port: homeCfg.pass.port }, clientOptions) : null;
if (homeServer) homeServer.on('error', (connection, error) => console.warn('Connection error (home):', error && (error.message || error)));
// The guacd connection id a room's next browser connection would join (live or held): the same
// test as the join patch below (processConnectionOpen)
const homeLiveOf = (room) => room.liveConnectionId() || (room.held && room.held.id) || null;
const homeOpenTotal = metrics.counter('abrdesk_home_open_total', 'Opening a home computer: stream requests by result and word', ['result', 'word']);
const homeOpener = Home.createHomeOpener({
    // Origin and token are checked by the upgrade handler before the opener runs (below): one
    // rule for cloud and home connections, and no stream is asked for a page turned away (I19)
    link: homeLink, token: homeLink ? homeCfg.token : null,
    liveOf: homeLiveOf,
    log: ({ quiet, ...e }) => {
        if (e.event === 'home.stream') homeOpenTotal.inc({ result: e.result, word: e.word || 'none' });
        // the same refusal again within a minute (a page retrying): counted, not another event
        if (!quiet) homeDeps.log(e);
    },
});
// The screen/1 viewer's session (task R3; home.js createMediaOpener): a WebSocket at /media beside the
// guacamole one, the lease and DELETE of its stream at link, and the keep call of the viewer on
// the direct path. Its link is the same client; the pass-through is the same as the desktop's.
const mediaOpener = homeLink ? Home.createMediaOpener({
    link: homeLink, token: homeCfg.token, pass: homeCfg.pass,
    log: (e) => homeDeps.log(e),
}) : null;
// Several viewers of one cloud computer's screen (docs/home/RC-share.md r5.1, phase 2): cloud rooms on link's
// screen go through a media hub when MEDIA_FANOUT=1 (off by default; staging first). Home computers keep the
// raw pass-through above.
const MEDIA_FANOUT = process.env.MEDIA_FANOUT === '1';
const fanoutOpener = homeLink && MEDIA_FANOUT ? createFanoutOpener({
    link: homeLink, token: homeCfg.token, pass: homeCfg.pass,
    log: (e) => homeDeps.log(e),
    // a loan's exact end: the loans past their time end now (not at the next 15 s sweep), then their rooms re-check
    onLoanEnd: () => { for (const uid of invites.expireDue()) reapplySession(uid); },
}) : null;
// What the computer can do, from link (7.1): the page loads the screen/1 viewer only for these
const capsOf = Home.createCaps({ link: homeLink });
// The screen/1 viewer's keep call on the direct path (task R3; home.js keepHandler): the
// same sign-in and dashboard checks as the rest of /api/home, and the same access rule as the page
app.use('/api/home/media', requireSignedIn, (req, res, next) => (DASHBOARD_ON && mediaOpener ? next() : res.status(404).json({ success: false, error: 'no dashboard here' })), Home.keepHandler({ opener: mediaOpener, accessFor }));

// guacamole-lite 0.6.4 sends guacd an empty list of image types in the handshake, so guacd
// never uses WebP (only PNG and JPEG). Pass on the types the browser announces in
// GUAC_IMAGE, as it already does for GUAC_AUDIO. Measured on the test desktop: see the
// commit that added this.
const GuacdClient = require('guacamole-lite/lib/GuacdClient.js');
const sendOpCode = GuacdClient.prototype.sendOpCode;
GuacdClient.prototype.sendOpCode = function (opCode) {
    if (opCode[0] === 'image' && opCode.length === 1) {
        const types = [].concat(this.clientConnection.query.GUAC_IMAGE || []);
        opCode = opCode.concat(types.filter(t => /^image\/[a-z+.-]+$/.test(t)));
    }
    return sendOpCode.call(this, opCode);
};

const ClientConnection = require('guacamole-lite/lib/ClientConnection.js');

// Lengths in code points and only the token the upgrade handler checked, for cloud and home
// connections alike (desktop.js guardGuacamoleLite; docs/security-guacd-connection.md 1, 4)
guardGuacamoleLite({ GuacdClient, ClientConnection });

// ---- Fast reconnect: keep the desktop connection through short drops -----------------
// A reconnect used to build a new RDP connection (seconds, and the RDP clipboard channel
// could get stuck). Now, when the owner's WebSocket closes, the gateway keeps its guacd
// connection for HOLD_MS and answers guacd's frame syncs itself, so guacd keeps it alive.
// The next browser connection joins that guacd connection by its id (guacd's "join"):
// guacd sends it the whole current screen at once, then the held one is closed.
// All of this is per room (rooms.js): room.held = { guacdClient, id, timer }; every guacd
// connection with an id is a user of the same desktop connection (guacd joins), kept in
// room.liveGuacd; any of them can be joined. Guests only ever join: only the owner may open
// the desktop (a new RDP connection).

// Who is on a browser connection, and in which room: set on the upgrade request (see the
// upgrade router)
const upgradeOf = (conn) => (conn && conn.webSocket && conn.webSocket.upgradeReq) || null;
const shareOf = (conn) => (upgradeOf(conn) && upgradeOf(conn).udeskShare) || null;
const roomOf = (conn) => (upgradeOf(conn) && upgradeOf(conn).udeskRoom) || defaultRoom;

function dropHeld(room, why) {
    if (!room.held) return;
    const h = room.held;
    room.held = null;
    clearTimeout(h.timer);
    clearInterval(h.keepAlive);
    h.guacdClient.holding = false;
    console.log(`Held desktop connection closed (${why})`);
    h.guacdClient.close();
}

// The owner's connection id comes in guacd's first instruction: "5.ready,37.$<uuid>;"
const READY = /(?:^|;)5\.ready,\d+\.(\$[\w-]+);/;
const sendBufferForHold = GuacdClient.prototype.sendBufferToWebSocket;
GuacdClient.prototype.sendBufferToWebSocket = function () {
    if (this.holding) {
        // Nobody is watching: drop the drawing, but answer each frame like a browser would
        const syncs = [...this.receivedBuffer.matchAll(/(?:^|;)4\.sync,(\d+\.\d+)/g)];
        const end = this.receivedBuffer.lastIndexOf(';');
        this.receivedBuffer = this.receivedBuffer.slice(end + 1);
        if (syncs.length) this.send('4.sync,' + syncs[syncs.length - 1][1] + ';');
        return;
    }
    if (!this.connectionId) {
        const m = READY.exec(this.receivedBuffer);
        if (m) {
            const room = roomOf(this.clientConnection);
            this.connectionId = m[1];
            this.room = room;
            room.liveGuacd.add(this);
            // guacd may end its side on its own (a held connection it found unresponsive):
            // then nobody calls close() here, and a dead id would be offered for every join
            this.guacdConnection.once('close', () => room.liveGuacd.delete(this));
            // The owner is back on a joined connection: the held one is no longer needed
            const sh = shareOf(this.clientConnection);
            if (this.joining && room.held && (!sh || sh.isOwner)) dropHeld(room, 'reconnected');
        }
    }
    return sendBufferForHold.call(this);
};

// A connection closing forgets only itself: a join that ends before its id came (guacd refused it,
// or the guest was removed) never closes the connection it joined, which other people may be using
// (round 3 review). A dead connection leaves on its own (its guacd socket's close, above and in the
// hold). One exception: the owner's own join to their held connection, which no page uses, when
// guacd ended that join: the held one is dropped, so the next tab dials a fresh connection.
const closeGuacdClient = GuacdClient.prototype.close;
GuacdClient.prototype.close = function (error) {
    const room = this.room || roomOf(this.clientConnection);
    room.liveGuacd.delete(this);
    const sh = shareOf(this.clientConnection);
    if (this.joining && !this.connectionId && this.guacdEnded && (!sh || sh.isOwner) && room.held && room.held.id === this.joinedId) dropHeld(room, 'join failed');
    return closeGuacdClient.call(this, error);
};

// Join the live desktop connection instead of opening a new one. A guest with nothing to
// join is turned away (the page waits for the owner).
const processConnectionOpen = GuacdClient.prototype.processConnectionOpen;
GuacdClient.prototype.processConnectionOpen = function () {
    const room = roomOf(this.clientConnection);
    const live = room.liveConnectionId() || (room.held && room.held.id);
    if (live) {
        this.joining = true;
        this.joinedId = live;
        this.guacdConnection.prependOnceListener('close', () => { this.guacdEnded = true; });
        this.sendOpCode(['select', live]);
        return;
    }
    const sh = shareOf(this.clientConnection);
    // (a person a computer is lent to may open it, home (web/home.js) or cloud; a plain share waits for the owner)
    if (sh && !sh.isOwner && !room.home && !sh.lent) {
        this.clientConnection.close(new Error('guest: the owner has not opened the desktop'));
        return;
    }
    return processConnectionOpen.call(this);
};
// Home computers: the pass-through's first line and the fixed guacd settings (web/home.js);
// installed after the join patch above, so it runs first and decides in the same tick
Home.installHomeLine(GuacdClient, { roomOf, liveOf: homeLiveOf });

// A closed browser connection keeps what it was not given yet until the browser takes it (half a minute
// for one that never does): it has 2 s for that, and counts for the viewers' budget meanwhile (below)
const leavingViewers = new Set();
const closeBrowserSide = ClientConnection.prototype.close;
const closeClientConnection = function (error) {
    const r = closeBrowserSide.call(this, error);
    if (this.webSocket.bufferedAmount && !leavingViewers.has(this)) {
        leavingViewers.add(this);
        setTimeout(() => endViewer(this), 2000).unref();
    }
    return r;
};
function endViewer(conn) {
    leavingViewers.delete(conn);
    try { conn.webSocket.terminate(); } catch (e) { /* gone */ }
}

// Browser gone: hold the owner's guacd connection instead of closing it
ClientConnection.prototype.close = function (error) {
    const room = roomOf(this);
    room.clientConnections.delete(this);
    const g = this.guacdClient;
    const sh = shareOf(this);
    // (a guacd connection whose socket already ended is not held: a join to it would only fail)
    const mayHold = !this.noHold && !room.dropped && (!sh || sh.isOwner);
    if (HOLD_MS && mayHold && g && g.connectionId && g.state !== g.STATE_CLOSED && !g.guacdConnection.destroyed && !g.holding && this.state !== this.STATE_CLOSED) {
        if (room.held && room.held.guacdClient !== g) dropHeld(room, 'replaced');
        g.holding = true;
        room.held = { guacdClient: g, id: g.connectionId, timer: setTimeout(() => dropHeld(room, 'timeout'), HOLD_MS),
            // guacd drops a user it has not heard from for 15 s; the page's 'nop's did this
            keepAlive: setInterval(() => g.send('3.nop;'), 2000) };
        // The desktop session itself ended (logout, guacd restart): nothing left to join
        g.guacdConnection.once('close', () => { const h = room.held; if (h && h.guacdClient === g) { clearTimeout(h.timer); clearInterval(h.keepAlive); room.held = null; } });
        this.guacdClient = null;            // closing the browser side must not close guacd
        const r = closeClientConnection.call(this, error);
        this.guacdClient = g;
        return r;
    }
    return closeClientConnection.call(this, error);
};

// ---- Input gate: only the editor's input reaches the desktop -------------------------
// Each browser message is parsed into Guacamole instructions; a viewer may send only
// keep-alives and acks, and only the owner may resize (share.js allowFromBrowser). Keys
// and mouse buttons the editor holds are tracked, so they can be released when control
// moves on (otherwise a key held during the handoff would stay down on the desktop).
// Registration: a connection whose person was kicked, or lost access, while it was prepared is
// closed here, before guacd's ready reaches the page (no picture, nothing held)
function registerConnection(conn) {
    const room = roomOf(conn);
    const req = upgradeOf(conn);
    const p = req && req.udeskPending;
    if (p) room.pendingOpens.delete(p);
    const lost = p && (p.cancelled || (req.udeskStillAllowed && !req.udeskStillAllowed() ? 'access_lost' : null));
    if (lost) {
        const sh = shareOf(conn);
        console.log(JSON.stringify({ event: 'desktop.connection', result: 'refused', cause: lost, desktop: room.key || null, user: sh ? sh.userId : null }));
        conn.noHold = true;
        try { conn.close(); } catch (e) { /* gone */ }
        return;
    }
    room.clientConnections.add(conn);
}
guacServer.on('open', registerConnection);
if (homeServer) homeServer.on('open', registerConnection);

// ---- Slow and unsteady links --------------------------------------------------------
// The page's tunnel sends an internal ping (opcode "") every 500 ms and gives up after
// receiveTimeout of silence. Guacamole's own server answers those pings; guacamole-lite
// did not, so on a quiet desktop (guacd sends little) the page counted idle time as
// silence and dropped the connection after a 3 s network stall (measured).
// Answered pings make the page's timer measure the link itself. The first internal
// message also carries the tunnel's id, as Guacamole's server sends it.
function answerPing(conn, raw) {
    if (!conn.tunnelIdSent) {
        conn.tunnelIdSent = true;
        conn.send(encodeInstruction('', crypto.randomUUID()));
    }
    conn.send(raw);
}

// guacamole-lite closes a browser connection after 10 s without a message from it; a
// stall a little longer than that is still worth riding out (the page waits 15 s)
const BROWSER_SILENCE_MS = Number(process.env.BROWSER_SILENCE_MS || 20000);
ClientConnection.prototype.checkActivity = function () {
    if (Date.now() > this.lastActivity + BROWSER_SILENCE_MS) this.close(new Error('WS was inactive for too long'));
};

// What a browser may leave unfinished in one instruction (the page's largest is a clipboard piece of a
// few KB), and the keys one person may hold: a sender who never ends an instruction, or presses keys
// without end, must not fill the gateway (access review, second round, N2)
const INPUT_REST_MAX = 64 * 1024, KEYS_HELD_MAX = 256;
ClientConnection.prototype.processReceivedMessage = function (message) {
    this.lastActivity = Date.now();
    const sh = shareOf(this);
    const { session } = roomOf(this);
    let parsed;
    try {
        parsed = parseInstructions((this.inputRest || '') + String(message));
    } catch (e) {
        return this.close(new Error('invalid instruction from the browser'));
    }
    if (parsed.rest.length > INPUT_REST_MAX) {
        this.inputRest = '';
        return this.close(new Error('an instruction from the browser is too long'));
    }
    this.inputRest = parsed.rest;
    const who = { isEditor: !sh || session.isEditor(sh.pid, sh.userId), isSizer: !sh || session.isSizer(sh.pid, sh.userId) };
    // guacd's handshake (select, args, size, connect) is the gateway's own: nothing from the
    // browser reaches guacd before it is done (it could land before link's first line, the
    // gateway's select or its connect, and guacd acts on the first connect), and the browser
    // never selects or connects (docs/security-guacd-connection.md 2; task G3 review: I17).
    // What the page sends before then is dropped (its size is already in the token's settings).
    const handshakeDone = !!(this.guacdClient && this.guacdClient.handshakeReplySent);
    let out = '';
    for (const ins of parsed.instructions) {
        if (ins.opcode === '' && ins.args[0] === 'ping') { answerPing(this, ins.raw); continue; }   // never to guacd
        if (!handshakeDone || ins.opcode === 'select' || ins.opcode === 'connect') continue;
        if (!allowFromBrowser(ins.opcode, who)) continue;
        if (ins.opcode === 'key') {
            const keys = this.pressedKeys || (this.pressedKeys = new Set());
            if (ins.args[1] !== '1') keys.delete(ins.args[0]);
            else if (keys.size < KEYS_HELD_MAX || keys.has(ins.args[0])) keys.add(ins.args[0]);
            else continue;
        } else if (ins.opcode === 'mouse') {
            this.lastMouse = ins.args;
        }
        if (sh && (ins.opcode === 'key' || ins.opcode === 'mouse')) session.touch(sh.pid);   // at work (idle control)
        out += ins.raw;
    }
    if (out && this.guacdClient) this.guacdClient.send(out);
};

function releaseInput(conn) {
    const g = conn.guacdClient;
    if (!g) return;
    for (const keysym of conn.pressedKeys || []) g.send(encodeInstruction('key', keysym, 0));
    if (conn.pressedKeys) conn.pressedKeys.clear();
    if (conn.lastMouse && conn.lastMouse[2] !== '0') {
        g.send(encodeInstruction('mouse', conn.lastMouse[0], conn.lastMouse[1], 0));
        conn.lastMouse = [conn.lastMouse[0], conn.lastMouse[1], '0'];
    }
}


// ---- Desktop -> viewer: no clipboard -------------------------------------------------
// guacd sends the desktop's clipboard to every user. Viewers must not receive it: drop
// the clipboard stream (its "clipboard" instruction and that stream's blobs and end).
// Cheap when there is nothing to drop: most messages are only checked for the opcode.
function withoutClipboard(conn, message) {
    const blocked = conn.blockedStreams || (conn.blockedStreams = new Set());
    if (!blocked.size && message.indexOf('9.clipboard,') === -1) return message;
    let parsed;
    try { parsed = parseInstructions(message); } catch (e) { return ''; } // not readable: not passed on
    let out = '';
    for (const ins of parsed.instructions) {
        const stream = ins.args[0];
        if (ins.opcode === 'clipboard') { blocked.add(stream); continue; }
        if ((ins.opcode === 'blob' || ins.opcode === 'end') && blocked.has(stream)) {
            if (ins.opcode === 'end') blocked.delete(stream);
            continue;
        }
        out += ins.raw;
    }
    return out + parsed.rest;
}

const sendToBrowser = ClientConnection.prototype.send;
ClientConnection.prototype.send = function (message) {
    const sh = shareOf(this);
    if (sh && !roomOf(this).session.mayUseDesktopData(sh.userId)) message = withoutClipboard(this, String(message));
    if (!message) return;
    sendToBrowser.call(this, message);
    lookAtViewers();
};

// What browsers have not taken yet, all computers together (web/viewer-budget.js)
const lookAtViewers = createViewerBudget({
    viewers: () => [...guacServer.activeConnections.values(), ...(homeServer ? homeServer.activeConnections.values() : []), ...leavingViewers],
    heldBy: (conn) => conn.webSocket.bufferedAmount || 0,
    personOf: (conn) => { const sh = shareOf(conn); return sh ? sh.userId : roomOf(conn); },
    cut: (conn, held, total) => {
        const sh = shareOf(conn);
        console.log(JSON.stringify({ event: 'desktop.connection', result: 'closed', cause: 'viewer_too_slow', desktop: roomOf(conn).key || null, user: sh ? sh.userId : null, held, total }));
        try { conn.close(); } finally { endViewer(conn); }
    },
});

// guacamole-lite was written for ws 1.x, which put the HTTP request on the socket as
// `upgradeReq` (it bundles ws 1.1.5 from 2016). Under Bun, require('ws') is Bun's
// built-in WebSocket server, which (like modern ws) passes the request as the second
// argument instead; without this, reading upgradeReq.url crashed the whole process.
guacServer.webSocketServer.prependListener('connection', (socket, req) => {
    if (!socket.upgradeReq) socket.upgradeReq = req;
});
if (homeServer) homeServer.webSocketServer.prependListener('connection', (socket, req) => {
    if (!socket.upgradeReq) socket.upgradeReq = req;
});

// ---- WebSocket upgrades: one sign-in check, then route by path ----------------------
// ---- VS Code of a dashboard computer (owner 2026-11-04, SPEC N5) ----
// code-server runs in the computer; the way in is files-proxy and the computer's agent
// (its token), never directly. Only the computer's owner, or whoever is in control of it
// now, gets in (VS Code is a terminal on the computer). /d/{id}/code/ checks that and sends
// the visitor to the computer's own address (web/code-edge.js), never answers for it here.
function codeComputer(user, id) {
    if (!agentFiles || !user) return null;
    const { room, level } = accessFor(user, null, id);
    if (!room || !room.key || !mayUseData(room, level, user)) return null;
    const d = store.getDesktop(room.key);
    return d && d.kind === 'plasma' && d.status === 'running' && A.idsOf(d.addons).includes('vscode') ? d : null;
}
let codeTemplate = null;
try { codeTemplate = codeUrlTemplate({ codeTemplate: process.env.CODE_URL_TEMPLATE, boxTemplate: BOX_URL }); }
catch (e) { console.error(e.message); process.exit(1); }
if (agentFiles && codeTemplate) {
    codeEdge = createCodeEdge({
        template: codeTemplate, store, files: agentFiles, computerFor: codeComputer, appUrl: process.env.APP_URL || null,
        refresh: (user) => (memberships ? memberships.apply(user) : null),
    });
} else if (agentFiles) console.error('VS Code of the computers is off: set CODE_URL_TEMPLATE (https://code-{id}.example.com, routed to this gateway) or BOX_URL_TEMPLATE');
app.use('/d/:id/code', (req, res) => {
    if (!codeEdge) return res.status(404).type('text').send('VS Code is off here: it needs a web address of its own (CODE_URL_TEMPLATE)');
    if (req.method !== 'GET') return res.status(405).type('text').send('GET only');
    const d = codeComputer(req.user, req.params.id);
    if (!d) return res.status(req.user ? 403 : 401).type('text').send(req.user ? 'VS Code: only the computer\'s owner or whoever is in control, while it is on and has the VS Code add-on' : 'Sign in first');
    res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' }).redirect(303, codeEdge.openUrl(req.user, d, req.url));
});
function proxyUpgradeToCodeServer(req, socket, head) {
    const upstream = net.connect(Number(CODE_SERVER.port), CODE_SERVER.hostname, () => {
        let raw = `${req.method} ${req.url.slice('/code'.length) || '/'} HTTP/1.1\r\n`;
        const headers = proxyHeaders(req);
        for (const [k, v] of Object.entries(headers)) raw += `${k}: ${v}\r\n`;
        upstream.write(raw + '\r\n');
        if (head && head.length) upstream.write(head);
        upstream.pipe(socket);
        socket.pipe(upstream);
    });
    upstream.on('error', () => socket.destroy());
    socket.on('error', () => upstream.destroy());
}

// ---- Presence: who is here, cursors, control requests (JSON over its own WebSocket) ---
// Browser -> gateway: {t:'move',x,y} (desktop pixels), {t:'request'}, {t:'cancel'},
//   {t:'answer',accept}, {t:'release'}, {t:'take'}, {t:'here'} (continue on this device),
//   {t:'resolution',value} (owner), {t:'kick',id}, {t:'ping'}
// The page names its device in the URL (?device=, e.g. "iPhone"), shown to the others.
// Gateway -> browser: {t:'state',you,...session.view()}, {t:'move',id,x,y},
//   {t:'removed',reason}, {t:'refused',reason}, {t:'error',op,reason}
// Cursor moves are relayed as they come (at most ~30 per second per participant) and
// never touch guacd, so they add nothing to the desktop's own traffic.
const PresenceServer = require('ws').WebSocketServer || require('ws').Server;
const presence = new PresenceServer({ noServer: true });
const MOVE_MIN_MS = 33;
const sendJson = (ws, obj) => { try { ws.send(JSON.stringify(obj)); } catch (e) { /* closed */ } };

function broadcastState(room) {
    const view = room.session.view();
    for (const [pid, ws] of room.presenceSockets) sendJson(ws, { t: 'state', you: pid, ...view });
}

// Each room's session events (rooms.js calls this for every room it makes)
function wireRoom(room) {
    const { session, presenceSockets, clientConnections } = room;
    session.on('change', () => broadcastState(room));
    // Control moved on: release what the previous editor held
    session.on('editor', ({ from }) => {
        for (const conn of clientConnections) {
            const sh = shareOf(conn);
            if (sh && sh.pid === from) releaseInput(conn);
        }
        if (mediaOpener && room.key) mediaOpener.controlMoved(room.key);
    });
    // Someone left the session for good (kicked, revoked, session ended): tell their page
    // why, and close their desktop connection without holding it
    session.on('removed', ({ pid, userId, reason, cause }) => {
        const ws = presenceSockets.get(pid);
        if (ws) {
            presenceSockets.delete(pid);
            // cause: why it ended, for the page's words only (owner-left)
            sendJson(ws, { t: 'removed', reason, ...(cause ? { cause } : {}) });
            try { ws.close(); } catch (e) { /* already closed */ }
        }
        for (const conn of [...clientConnections]) {
            const sh = shareOf(conn);
            if (sh && sh.pid === pid) { conn.noHold = true; conn.close(); }
        }
        // ...and their own screen/1 session of a home computer (home.js endUser), when they are out of
        // the room (kicked: every device; ended). 'gone' is only a page that went quiet; 'revoked' is
        // one share's, and reapplySession ends the screen/1 session opened through that share only.
        if ((reason === 'kicked' || reason === 'ended') && !session.isOwnerUser(userId)) {
            // every desktop connection of theirs in this room, whichever tab (one without a presence
            // entry has another pid)
            for (const conn of [...clientConnections]) {
                const sh = shareOf(conn);
                if (sh && sh.userId === userId) { conn.noHold = true; try { conn.close(); } catch (e) { /* gone */ } }
            }
            if ((room.home || room.screenLink) && mediaOpener) mediaOpener.endUser(room.key, userId, reason).catch(() => {});
            // a desktop connection of theirs still being prepared is closed when it is registered
            for (const p of room.pendingOpens) if (p.userId === userId) p.cancelled = reason;
        }
    });
}

// A dashboard desktop was stopped or deleted: everyone in its room leaves, nothing is held
function closeRoom(key, reason) {
    const room = rooms.drop(key);
    if (!room) return;
    // a shared screen (RC-share r5.1 6.2): every connection once (removal 4805, otherwise 1000), the stream at link once
    if (fanoutOpener) {
        const w = closeOfFanout(reason);   // the computer itself gone ('removed', 'deleted'): 4805, as home computers
        fanoutOpener.endRoom(key, String(reason || 'closed').slice(0, 40), w.code, w.reason).catch(() => {});
    }
    // With the fan-out off, a link room's stream is the opener's (review 2, finding 1): it ends with the room
    if (!fanoutOpener && mediaOpener && room.screenLink) mediaOpener.endRoom(key, closeOfFanout(reason)).catch(() => {});
    if (room.held) dropHeld(room, reason);
    for (const [, ws] of room.presenceSockets) { sendJson(ws, { t: 'removed', reason }); try { ws.close(); } catch (e) { /* gone */ } }
    room.presenceSockets.clear();
    for (const conn of [...room.clientConnections]) { conn.noHold = true; try { conn.close(); } catch (e) { /* gone */ } }
}

// One person's access ended (OIDC revoke): their sessions are refused already (oidc-auth.js); here
// what is open closes: their computers' rooms with everyone in them, their own place in other
// people's rooms, their VS Code connections and the answers still being sent. What they gave to others ends too: share links
// and browser access of outside agents (a share link would let them back in, signed out).
const openSockets = new Map();        // user id -> the answers being sent to them
function trackSocket(userId, socket) {
    if (!openSockets.has(userId)) openSockets.set(userId, new Set());
    const mine = openSockets.get(userId);
    mine.add(socket);
    socket.once('close', () => { mine.delete(socket); if (!mine.size && openSockets.get(userId) === mine) openSockets.delete(userId); });
}
function cutUser(userId) {
    for (const s of store.listOwned(userId)) if (!s.closed_at) { store.close(s.uid); reapplySession(s.uid); }
    for (const d of store.listDesktops(userId)) {
        for (const g of store.listBrowserGrants(d.id)) if (!g.revoked_at) store.revokeBrowserGrant(d.id, g.id);
    }
    for (const room of rooms.all()) {
        for (const p of room.pendingOpens) if (p.userId === userId) p.cancelled = 'ended';
        if (mediaOpener) mediaOpener.endUser(room.key, userId, 'ended').catch(() => {});
        if (room.key && room.session.ownerId === userId) { closeRoom(room.key, 'ended'); continue; }
        room.session.demoteUser(userId, () => Level.NONE);
        for (const conn of [...room.clientConnections]) {
            const sh = shareOf(conn);
            if (sh && sh.userId === userId) { conn.noHold = true; try { conn.close(); } catch (e) { /* gone */ } }
        }
        if (fanoutOpener) fanoutOpener.recheckRoom(room.key);
    }
    if (codeEdge) codeEdge.end(userId);
    for (const s of [...(openSockets.get(userId) || [])]) s.destroy();
    record('auth.revoke', { result: 'ok', user: userId });
}

presence.on('connection', (ws, req) => {
    const user = req.udeskUser;                         // null: a signed-out public viewer
    const params = new URL(req.url, 'http://x').searchParams;
    const tab = params.get('tab');
    if (!TAB_RE.test(tab || '')) { sendJson(ws, { t: 'refused', reason: 'bad-tab' }); return ws.close(); }
    const sid = params.get('session') || null;
    const { room, level } = accessFor(user, sid, params.get('desktop') || null);
    if (!room || level < Level.VIEW) { sendJson(ws, { t: 'refused', reason: 'no-access' }); return ws.close(); }
    const { session, presenceSockets } = room;
    const userId = user ? user.id : 'anon:' + tab;
    const isOwner = session.isOwnerUser(userId);
    const name = user ? (user.name || (isOwner ? 'Owner' : 'Guest ' + user.id.slice(0, 4))) : 'Viewer';
    const device = (params.get('device') || '').replace(/[^\w .-]/g, '').trim().slice(0, 24) || null;
    const joined = session.connect({ userId, tab, name, level, anonymous: !user, via: sid, device });
    if (!joined.ok) { sendJson(ws, { t: 'refused', reason: joined.reason }); return ws.close(); }
    const pid = joined.pid;
    const previous = presenceSockets.get(pid);
    presenceSockets.set(pid, ws);
    if (previous && previous !== ws) { try { previous.close(); } catch (e) { /* gone */ } }
    // lent: this person's lending is running (Lend), so the page opens the computer without its owner
    sendJson(ws, { t: 'state', you: pid, lent: !!(sid && user && store.hasInviteAccess(sid, user.id, Date.now())), ...session.view() });

    let lastMove = 0;
    ws.lastSeen = Date.now();
    ws.on('message', (data) => {
        ws.lastSeen = Date.now();
        let m;
        try { m = JSON.parse(String(data)); } catch (e) { return; }
        if (!m || typeof m.t !== 'string') return;
        let r = null;
        // One person's message never stops the gateway for the others: its listeners run in here too
        try { switch (m.t) {
            case 'move': {
                const now = Date.now();
                if (session.levelOf(pid) < Level.POINT) return;      // VIEW: no cursor for the others
                if (now - lastMove < MOVE_MIN_MS || !Number.isFinite(m.x) || !Number.isFinite(m.y)) return;
                lastMove = now;
                const msg = JSON.stringify({ t: 'move', id: pid, x: Math.round(Math.min(8192, Math.max(0, m.x))), y: Math.round(Math.min(8192, Math.max(0, m.y))) });
                for (const [other, s] of presenceSockets) if (other !== pid) { try { s.send(msg); } catch (e) { /* closed */ } }
                return;
            }
            case 'request': r = session.requestControl(pid); break;
            case 'cancel': r = session.cancelRequest(pid); break;
            case 'answer': r = session.answer(pid, m.accept === true); break;
            case 'release': r = session.release(pid); break;
            case 'take': r = session.take(pid); break;
            case 'here': r = session.continueHere(pid); break;
            case 'resolution': r = session.setResolution(pid, String(m.value || '')); break;
            case 'kick': r = session.kick(pid, String(m.id || '')); break;
            default: return;                // 'ping' and unknown: only keep-alive
        } } catch (e) {
            console.error(JSON.stringify({ event: 'presence.error', op: m.t, error: String(e && e.message).slice(0, 200) }));
            reporter.capture(e, { tags: { source: 'presence' } });
            return;
        }
        if (r && !r.ok) sendJson(ws, { t: 'error', op: m.t, reason: r.reason });
    });
    ws.on('close', () => {
        if (presenceSockets.get(pid) !== ws) return;    // replaced by a newer socket
        presenceSockets.delete(pid);
        session.disconnect(pid);
    });
});

// A page that went silent (sleeping phone, dead network) is offline: pages ping every 15 s
setInterval(() => {
    const cutoff = Date.now() - 45000;
    for (const room of rooms.all()) {
        for (const ws of room.presenceSockets.values()) if (ws.lastSeen < cutoff) { try { ws.close(); } catch (e) { /* gone */ } }
    }
}, 15000);

// Nobody watches unseen (rooms.js unseen). UNSEEN_MS is read only with NODE_ENV=test.
const UNSEEN_MS = (process.env.NODE_ENV === 'test' && Number(process.env.UNSEEN_MS)) || 60000;
setInterval(() => {
    const now = Date.now();
    for (const room of rooms.all()) {
        const open = [...room.clientConnections].filter((conn) => shareOf(conn) && !room.session.isOwnerUser(shareOf(conn).userId)).map((conn) => ({ conn, pid: shareOf(conn).pid }));
        for (const conn of unseen(room.session, open, { now, graceMs: UNSEEN_MS })) { conn.noHold = true; try { conn.close(); } catch (e) { /* gone */ } }
        const m = mediaOpener && room.key ? mediaOpener.sessions.get(room.key) : null;
        if (m && m.ws && m.mayInput && unseen(room.session, [{ conn: m, pid: m.pid }], { now, graceMs: UNSEEN_MS }).length) mediaOpener.endUser(room.key, m.userId, 'unseen').catch(() => {});
    }
}, Math.min(10000, UNSEEN_MS)).unref();

// Every WebSocket: who is calling (or nobody), then what they may open. Signed out is
// fine only for the presence and desktop connections of a public share link.
const OPEN_PER_PERSON = 12, OPEN_PER_ROOM = 40;
const REASONS = { 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 429: 'Too Many Requests' };
const refuse = (socket, status) => socket.end(`HTTP/1.1 ${status} ${REASONS[status] || 'Forbidden'}\r\nConnection: close\r\n\r\n`);
// The page's own origins (UDESK_ALLOWED_ORIGINS, comma-separated, e.g. https://app.abrdesk.com),
// on top of the host the page asked for (desktop.js originAllowed)
// and this place's own address (APP_URL): a page of it is this site whatever the proxy in front
// says about the scheme (home D4)
const ALLOWED_ORIGINS = (process.env.UDESK_ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean)
    .concat([homeCfg.appUrl, process.env.APP_URL].filter(Boolean));
// A refused upgrade: one line and a counter (never the token or a cookie)
function refuseUpgrade(socket, status, cause, req, extra = {}) {
    M.upgradeRefused.inc({ cause });
    console.log(JSON.stringify({ event: 'ws.refused', cause, status, path: new URL(req.url, 'http://x').pathname,
        origin: typeof req.headers.origin === 'string' ? req.headers.origin.slice(0, 200) : null, ...extra }));
    return refuse(socket, status);
}
server.on('upgrade', (req, socket, head) => {
    // Any error in the upgrade closes the socket: a socket left open would hang the client
    upgradeConnection(req, socket, head).catch((e) => {
        console.error(JSON.stringify({ event: 'ws.error', error: String(e && e.message).slice(0, 200) }));
        // Hosted keeps its alert: this used to reach the unhandled-rejection report
        Promise.resolve(reporter.capture(e instanceof Error ? e : new Error(String(e)), { tags: { source: 'ws-upgrade' } })).catch(() => {});
        socket.destroy();
    });
});
async function upgradeConnection(req, socket, head) {
    // A box address: its T3 Code's WebSocket, never one of the gateway's (web/box-edge.js)
    if (codeEdge && codeEdge.upgrade(req, socket, head)) return;
    if (boxEdge.upgrade(req, socket, head)) return;
    // Only this gateway's own pages, before anything else (desktop, presence, VS Code)
    if (!originAllowed(req, { allowed: ALLOWED_ORIGINS })) return refuseUpgrade(socket, 403, 'origin', req);
    const { status, user } = await authenticateUpgradeUser(req);
    if (status && status !== 401) return refuse(socket, status);
    if (memberships && user) await memberships.apply(user);
    req.udeskUser = user || null;
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/code' || url.pathname.startsWith('/code/')) {
        if (!user) return refuse(socket, 401);
        if (!session.isOwnerUser(user.id) || !CODE_SERVER_ON) return refuse(socket, 403);
        return proxyUpgradeToCodeServer(req, socket, head);
    }
    // Past VS Code: a lent computer's guest (web/guest.js) is who calls, for presence and the screen only
    const guest = user ? null : Guest.guestOf(req, { secure: guestSecure(null) || String(req.headers['x-forwarded-proto'] || '').startsWith('https') });
    if (guest) req.udeskUser = guest;
    if (url.pathname === '/presence') {
        // The connection itself checks the session (and tells the page why it refuses)
        return presence.handleUpgrade(req, socket, head, (ws) => presence.emit('connection', ws, req));
    }
    // The desktop connection: whose it is (the page's tab id) and through which session
    const tab = url.searchParams.get('udesk_tab');
    const safeTab = TAB_RE.test(tab || '') ? tab : 'no-tab';
    const sid = url.searchParams.get('udesk_session') || null;
    const caller = user || guest;
    const { room, level } = accessFor(caller, sid, url.searchParams.get('udesk_desktop') || null);
    if (!room || level < Level.VIEW) return refuse(socket, user ? 403 : 401);
    // The same check again, after link answered a home computer's open (a revoke may have come meanwhile)
    const stillAllowed = (min) => () => {
        const now = accessFor(caller, sid, url.searchParams.get('udesk_desktop') || null);
        return now.room === room && now.level >= min;
    };
    // The page's token: sealed by this gateway, not expired, and for this very computer
    const opened = openToken(SECRET_KEY, url.searchParams.get('token'), { room: room.key });
    if (!opened.ok) return refuseUpgrade(socket, 400, 'token_' + opened.reason, req, { user: user ? user.id : null, desktop: room.key || null });
    req.udeskConnection = opened.connection;
    const userId = caller ? caller.id : 'anon:' + safeTab;
    req.udeskRoom = room;
    req.udeskShare = { userId, pid: ShareSession.pid(userId, safeTab), isOwner: room.session.isOwnerUser(userId), via: sid,
        // Lent by an invitation still running (Lend): may open the computer while its owner is away
        lent: !!(sid && caller && store.hasInviteAccess(sid, caller.id, Date.now())) };
    // A home computer (task G3): join or dial is decided here, and only a dial asks link for a
    // stream (web/home.js createHomeOpener); its guacd is link's pass-through, never the cloud
    // guacd. A computer that cannot be reached closes the WebSocket with its word.
    // The screen/1 viewer (task R3): the same checks above, then its own opener (home.js createMediaOpener)
    if (url.pathname === '/media') {
        // A home computer, or a cloud computer whose screen is its connector's (docs/cloud-own-screen.md)
        if (!(room.home || room.screenLink) || !mediaOpener) return refuseUpgrade(socket, 403, 'media_not_home', req);
        const d = store.getDesktop(room.key);
        // A shared cloud screen (RC-share phase 2): its own admission (presence, caps, who may open), then the hub
        if (room.screenLink && fanoutOpener) {
            const desktopParam = url.searchParams.get('udesk_desktop') || null;
            return fanoutOpener.upgrade({
                req, socket, head, room, deviceId: d && d.link_device_id, userId, tab: safeTab, pid: req.udeskShare.pid,
                via: sid, lent: req.udeskShare.lent, anonymous: !caller, workspaceId: room.workspaceId,
                // this connection's own level now, through its own share, with the current roles (r5.1 2.2)
                resolveLevel: () => { const r = accessFor(caller, sid, desktopParam); return r.room === room && !room.dropped ? r.level : Level.NONE; },
                loanUntil: () => (sid && caller ? store.inviteAccessUntil(sid, caller.id) : null),
            }).catch((e) => {
                socket.destroy();
                reporter.capture(e, { tags: { source: 'media-fanout' }, extra: { desktop: room.key } });
            });
        }
        return mediaOpener.upgrade({
            req, socket, head, room, deviceId: d && d.link_device_id, userId,
            // With the fan-out off, a cloud computer's link screen is the owner's only (review 2, finding 1): a lent
            // guest would get the raw pass-through, input included, and keep it after the loan. The owner takes the
            // computer back from a guest's stream. (With MEDIA_FANOUT=1 the hub admits lent guests; see above.)
            guest: room.screenLink ? !req.udeskShare.isOwner : (!req.udeskShare.isOwner && level < Level.EDIT),
            // the takeover is for a cloud link screen only: a home computer keeps its one viewer (busy, as before)
            owner: !!(room.screenLink && req.udeskShare.isOwner), via: sid,
            workspaceId: room.home ? room.home.workspaceId : room.workspaceId,
            // asked again once link answered: the screen/1 viewer needs control (a guest is refused above)
            allowed: stillAllowed(Level.EDIT),
            // asked again for each clipboard message: control handed over mid-session stops it at once
            mayUseData: () => room.session.mayUseDesktopData(userId),
            // a person it is lent to uses mouse and keys only in control; the owner always, as before
            pid: req.udeskShare.pid,
            mayInput: req.udeskShare.isOwner ? null : () => room.session.isEditor(req.udeskShare.pid, userId) || room.session.takeIfFree(req.udeskShare.pid),
            inControl: () => room.session.isEditor(req.udeskShare.pid, userId),
        }).catch((e) => {
            socket.destroy();
            reporter.capture(e, { tags: { source: 'home-media' }, extra: { desktop: room.key } });
        });
    }
    // The desktop connection is known to the room from now on, before guacd prepares it: a kick marks
    // it, and when it is registered (guacamole-lite 'open', below) the person's access is asked again
    // How many one person and one computer may hold open at once (audit 2026-12-27, L2). It is well above
    // what the page opens; the owner is never kept out by the others.
    // pendingOpens: being opened; clientConnections: open.
    const mine = [...room.pendingOpens].filter((o) => o.userId === userId).length
        + [...room.clientConnections].filter((c) => shareOf(c) && shareOf(c).userId === userId).length;
    if (mine >= OPEN_PER_PERSON || (!req.udeskShare.isOwner && room.pendingOpens.size + room.clientConnections.size >= OPEN_PER_ROOM)) {
        return refuseUpgrade(socket, 429, 'too_many_open', req, { user: user ? user.id : null, desktop: room.key || null });
    }
    const pendingOpen = { userId, cancelled: null };
    room.pendingOpens.add(pendingOpen);
    socket.once('close', () => room.pendingOpens.delete(pendingOpen));
    req.udeskPending = pendingOpen;
    req.udeskStillAllowed = stillAllowed(Level.VIEW);
    if (room.home) {
        const d = store.getDesktop(room.key);
        return homeOpener.upgrade({
            req, socket, head, wss: homeServer ? homeServer.webSocketServer : guacServer.webSocketServer, room,
            deviceId: d && d.link_device_id, userId, guest: false, workspaceId: room.home.workspaceId,
            allowed: stillAllowed(Level.VIEW),
        }).catch((e) => {
            socket.destroy();
            reporter.capture(e, { tags: { source: 'home-open' }, extra: { desktop: room.key } });
        });
    }
    const wss = guacServer.webSocketServer;
    wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
}

// UDESK_PORT: a second gateway on one machine (local tests); the containers use 3000
const PORT = Number(process.env.UDESK_PORT) || 3000;
// Metrics on their own port, for Prometheus only (never routed by Traefik)
const METRICS_PORT = Number(process.env.METRICS_PORT) || 0;
if (METRICS_PORT) {
    require('http').createServer((req, res) => {
        if (req.method !== 'GET' || req.url !== '/metrics') { res.writeHead(404); return res.end(); }
        res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4' });
        res.end(metrics.render());
    }).listen(METRICS_PORT, () => console.log(`metrics on port ${METRICS_PORT}`));
}
// Last: an error thrown in a route answers 500 and goes to GlitchTip; a browser opening a
// page gets a plain error page, never the error text (errors.js routeErrorHandler)
app.use(routeErrorHandler(reporter));

server.listen(PORT, () => {
    console.log(`udesk RDP Web Gateway listening on port ${PORT}`);
});
