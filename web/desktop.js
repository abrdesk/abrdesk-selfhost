// The desktop this gateway serves: how to reach it (RDP or VNC), how to sign in, and what
// the page may offer on it. One desktop per gateway for now, read from the environment; a
// store of many desktops (the management dashboard) can return the same shape later.
//
// Variables: UDESK_PROTOCOL (rdp | vnc, default rdp), DESKTOP_HOST / DESKTOP_PORT /
// DESKTOP_USERNAME (RDP_HOST / RDP_PORT / RDP_USERNAME still work; default udesk, the user of
// the Plasma images built before 2026-11-16: set abrdesk for an image built after), UDESK_PASSWORD,
// UDESK_DESKTOP_OS (linux | windows | mac), CODE_SERVER_URL (off: no VS Code),
// UDESK_KEYBOARD (layout | unicode: how the page types non-Latin text, see below),
// DESKTOP_SETTINGS (RDP_SETTINGS): extra guacd parameters as JSON, e.g. {"color-depth":16}.
const crypto = require('crypto');

const PROTOCOLS = {
    rdp: { port: 3389, username: 'udesk', code: true },
    // VNC: the desktop keeps its own size, and has no sound or microphone channel in guacd
    vnc: { port: 5900, username: '', code: false },
};
const OS = ['linux', 'windows', 'mac'];
// How the page types Persian: 'layout' = the Latin key with the Persian layout group held
// (the Plasma desktop has us,ir; xrdp and x11vnc both need it: x11vnc finds پ in the ir
// group and sent its key on the us group, "m", measured), 'unicode' = Unicode keysyms
// (Windows, and VNC servers that map any keysym themselves, e.g. TigerVNC)
const KEYBOARDS = ['layout', 'unicode'];
// Extra settings tune the connection; they never change where it goes or who signs in
const FIXED = ['hostname', 'port', 'username', 'password'];

function desktopFromEnv(env = process.env) {
    const protocol = env.UDESK_PROTOCOL || 'rdp';
    const p = PROTOCOLS[protocol];
    if (!p) throw new Error(`UDESK_PROTOCOL must be one of ${Object.keys(PROTOCOLS).join(', ')} (got "${protocol}")`);
    const hostname = env.DESKTOP_HOST || env.RDP_HOST;
    if (!hostname) throw new Error('DESKTOP_HOST (or RDP_HOST) must be set');
    if (!env.UDESK_PASSWORD) throw new Error('UDESK_PASSWORD must be set');
    const rawPort = env.DESKTOP_PORT || env.RDP_PORT;
    const port = rawPort ? Number(rawPort) : p.port;
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`desktop port must be 1-65535 (got "${rawPort}")`);
    let settings;
    try { settings = JSON.parse(env.DESKTOP_SETTINGS || env.RDP_SETTINGS || '{}'); } catch (e) { throw new Error('DESKTOP_SETTINGS (or RDP_SETTINGS) must be JSON: ' + e.message); }
    for (const k of FIXED) delete settings[k];
    if (env.RDP_SECURITY && !('security' in settings)) settings.security = env.RDP_SECURITY;
    const code = env.CODE_SERVER_URL ? env.CODE_SERVER_URL !== 'off' : p.code;
    const os = OS.includes(env.UDESK_DESKTOP_OS) ? env.UDESK_DESKTOP_OS : 'linux';
    const keyboard = env.UDESK_KEYBOARD || (protocol === 'rdp' && os === 'linux' ? 'layout' : 'unicode');
    if (!KEYBOARDS.includes(keyboard)) throw new Error(`UDESK_KEYBOARD must be one of ${KEYBOARDS.join(', ')} (got "${keyboard}")`);
    return {
        protocol, hostname, port,
        username: env.DESKTOP_USERNAME ?? env.RDP_USERNAME ?? p.username,
        password: env.UDESK_PASSWORD,
        os, code, keyboard, settings,
    };
}

// A home computer (kind 'home', docs/PLAN-home-computer.md 4.6): VNC (or RDP, C7) through link. Where it
// is and its screen password are known only when link opens a stream (task G3), so the
// object holds neither; nothing of the stored record's settings is carried (plan 4.4).
function homeDesktop(d) {
    return { home: true, protocol: 'vnc', os: d.home_os === 'windows' ? 'windows' : 'linux', homeOs: d.home_os || null, code: false, keyboard: 'unicode', settings: {} };
}

// What guacd may be told for a home computer: exactly these keys, built here, never spread
// from anything stored (plan 4.4; docs/home/PROTOCOL.md 6.3; invariant I17). No sftp-*,
// enable-drive, recording-*, wol-*, dest-host, reverse-connect, gateway-*.
const HOME_GUACD_KEYS = ['hostname', 'port', 'password', 'disable-display-resize', 'clipboard-encoding', 'width', 'height', 'dpi'];
// An RDP home computer (C7: GNOME Remote Desktop): the same idea, RDP's names. NLA with the
// connector's random user and password; the certificate is GNOME's own self-signed one on the
// person's 127.0.0.1, reached only through link's tunnel, so it is not checked (ignore-cert
// is never set for anything else here). No sound, no microphone, no drive, no printing (all
// off by default in guacd, sound switched off explicitly); no resize (resize-method unset).
const HOME_GUACD_RDP_KEYS = ['hostname', 'port', 'username', 'password', 'security', 'ignore-cert', 'disable-audio', 'width', 'height', 'dpi'];
const STREAM_HOST_RE = /^[A-Za-z0-9.:-]{1,253}$/;
const RDP_USER_RE = /^[a-z][a-z0-9]{0,31}$/;
// stream: link's answer (PROTOCOL 7.3) {host, port, screen_password, protocol, screen_username};
// null before it exists (then VNC's list without the sign-in: the join branch)
function homeGuacdConnection({ width, height }, stream = null) {
    const rdp = !!stream && stream.protocol === 'rdp';
    if (stream && stream.protocol !== undefined && stream.protocol !== 'vnc' && !rdp) throw new Error('stream: bad protocol');
    const settings = rdp
        ? { security: 'nla', 'ignore-cert': true, 'disable-audio': true, width, height, dpi: 96 }
        : { 'disable-display-resize': true, 'clipboard-encoding': 'UTF-8', width, height, dpi: 96 };
    if (stream) {
        const { host, port, screen_password: pw } = stream;
        if (!STREAM_HOST_RE.test(String(host || ''))) throw new Error('stream: bad host');
        if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('stream: bad port');
        if (typeof pw !== 'string' || !pw || pw.length > 256) throw new Error('stream: bad screen password');
        Object.assign(settings, { hostname: host, port, password: pw });
        if (rdp) {
            if (!RDP_USER_RE.test(String(stream.screen_username || ''))) throw new Error('stream: bad user name');
            settings.username = stream.screen_username;
        }
    }
    return { type: rdp ? 'rdp' : 'vnc', settings };
}

// guacd's connection for one browser at `width` x `height` (VNC ignores the size)
function guacdConnection(d, { width, height }) {
    if (d.home) return homeGuacdConnection({ width, height });
    const signIn = { hostname: d.hostname, port: d.port, password: d.password, ...(d.username ? { username: d.username } : {}) };
    // The page offers no resize over VNC, so guacd (1.6+) must not resize the desktop to the
    // browser either; DESKTOP_SETTINGS {"disable-display-resize":false} turns it back on
    if (d.protocol === 'vnc') return { type: 'vnc', settings: { 'disable-display-resize': true, ...d.settings, ...signIn } };
    return {
        type: 'rdp',
        settings: {
            'ignore-cert': true,
            security: 'any',
            'resize-method': 'display-update',
            'enable-wallpaper': false,
            // Audio out is on by default; mic goes over the RDP AUDIO_INPUT channel
            'enable-audio-input': true,
            'enable-theming': true,
            'enable-font-smoothing': true,
            ...d.settings,
            ...signIn,
            width, height, dpi: 96,
        },
    };
}

// What the page shows for this desktop (sent to every visitor: never the sign-in).
// clipboard: VNC's carries Latin-1, unless guacd's clipboard-encoding is UTF-8 and the
// server takes it (x11vnc on the Plasma desktop: Persian both ways, measured; TigerVNC
// does not: mojibake), so the page knows when to type text instead of pasting it
// The systems the page may be told about (anything else is not sent)
const HOME_OS_PAGE = ['macos', 'windows', 'linux', 'android'];
function pageFeatures(d) {
    const rdp = d.protocol === 'rdp';
    // A home computer's guacd connection always asks for UTF-8 (homeGuacdConnection)
    const clipboard = rdp || d.home || d.settings['clipboard-encoding'] === 'UTF-8' ? 'unicode' : 'latin1';
    return { protocol: d.protocol, os: d.os, ...(HOME_OS_PAGE.includes(d.homeOs) ? { homeOs: d.homeOs } : {}), code: d.code, resize: rdp, audio: rdp, mic: rdp, keyboard: d.keyboard, clipboard };
}

// ---- Who may open a desktop connection (docs/security-guacd-connection.md) -----------

// A browser sends Origin on every WebSocket; a page of another site (or of another *.example.com,
// which holds the same USSO cookies) must not open the user's computer or presence channel.
// Allowed: an origin in `allowed` (UDESK_ALLOWED_ORIGINS, e.g. https://app.abrdesk.com), or
// the host the page asked for: Host, or the first X-Forwarded-Host (set by Traefik; a page
// cannot set headers on a WebSocket, so neither is chosen by another site). When the proxy
// says which scheme the page used (X-Forwarded-Proto), the Origin must have it too. No
// Origin: not a browser (it still needs the user's session, which a browser holds).
// Traefik names a WebSocket request's scheme wss (ws); the page it came from is https (http)
const WS_SCHEME = new Map([['wss', 'https'], ['ws', 'http']]);
function originAllowed(req, { allowed = [] } = {}) {
    const o = req.headers.origin;
    if (o === undefined) return true;
    // an origin is a scheme, a host and a port, nothing else ("null", two headers: refused)
    if (typeof o !== 'string' || !/^https?:\/\/[^/?#@\\\s]+$/i.test(o)) return false;
    let u;
    try { u = new URL(o); } catch (e) { return false; }
    if (allowed.some((a) => { try { return new URL(a).origin === u.origin; } catch (e) { return false; } })) return true;
    let proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
    proto = WS_SCHEME.get(proto) || proto;
    if (proto && u.protocol !== proto + ':') return false;
    const hosts = [req.headers.host, String(req.headers['x-forwarded-host'] || '').split(',')[0].trim()].filter(Boolean);
    // through URL on both sides: lower case, and the scheme's default port left out (Host: x:443)
    return hosts.some((h) => { try { return u.host === new URL(`${u.protocol}//${h}`).host; } catch (e) { return false; } });
}

// The page's token for one desktop connection: guacd's settings for it (with the computer's
// sign-in), sealed with AES-256-GCM, so it can be neither read nor changed. It names its
// computer (the room key; '' is the default room) and lives `ttlMs`: the page asks for it
// right before it connects (and again on every reconnect), and the gateway opens it only on
// that computer's connection. The key is derived from GUAC_SECRET_KEY for this use (HKDF).
// Form: base64url(version 1 byte | iv 12 | sealed JSON | tag 16), no padding.
const TOKEN_VERSION = 2;
const TOKEN_TTL_MS = 2 * 60 * 1000;
const tokenKey = (secret) => Buffer.from(crypto.hkdfSync('sha256', Buffer.from(String(secret)), Buffer.alloc(0), 'abrdesk desktop-connection token v2', 32));
function sealToken(secret, connection, { room, ttlMs = TOKEN_TTL_MS, now = Date.now() }) {
    const iv = crypto.randomBytes(12);
    const head = Buffer.from([TOKEN_VERSION]);
    const c = crypto.createCipheriv('aes-256-gcm', tokenKey(secret), iv);
    c.setAAD(head);
    const body = Buffer.concat([c.update(JSON.stringify({ room: String(room), exp: now + ttlMs, connection })), c.final()]);
    return Buffer.concat([head, iv, body, c.getAuthTag()]).toString('base64url');
}
// -> { ok: true, connection } | { ok: false, reason: missing | bad | expired | other_computer }
function openToken(secret, token, { room, now = Date.now() }) {
    // no token: the page had none to send (its computer was not running); not a forged one
    if (token === undefined || token === null || token === '' || token === 'undefined') return { ok: false, reason: 'missing' };
    if (typeof token !== 'string' || token.length > 16384) return { ok: false, reason: 'bad' };
    const raw = Buffer.from(token, 'base64url');
    // one spelling only (base64url without padding), and long enough for its parts
    if (raw.toString('base64url') !== token || raw.length < 1 + 12 + 2 + 16 || raw[0] !== TOKEN_VERSION) return { ok: false, reason: 'bad' };
    let t;
    try {
        const d = crypto.createDecipheriv('aes-256-gcm', tokenKey(secret), raw.subarray(1, 13), { authTagLength: 16 });
        d.setAAD(raw.subarray(0, 1));
        d.setAuthTag(raw.subarray(raw.length - 16));
        t = JSON.parse(Buffer.concat([d.update(raw.subarray(13, raw.length - 16)), d.final()]).toString('utf8'));
    } catch (e) { return { ok: false, reason: 'bad' }; }
    if (!t || typeof t !== 'object' || !t.connection || typeof t.exp !== 'number') return { ok: false, reason: 'bad' };
    if (!(now <= t.exp)) return { ok: false, reason: 'expired' };
    if (t.room !== String(room)) return { ok: false, reason: 'other_computer' };
    return { ok: true, connection: t.connection };
}

// guacamole-lite's own ways in, closed for every server object (cloud guacd and home's link
// pass-through alike: the patches are on the shared prototypes; docs/security-guacd-connection.md):
// - lengths: guacd counts an element's length in characters (code points); guacamole-lite
//   0.6.4 counted UTF-16 units. An element with characters beyond 16 bits (an emoji in the
//   page's GUAC_AUDIO, GUAC_VIDEO or width) then made guacd read past it and run what the page
//   wrote after it as instructions: its own `connect` to a host of its choice (hole 1).
// - token: the page's token was opened (sealed, not expired, for this computer: openToken) by
//   the upgrade handler before the WebSocket was accepted, and put on the request as
//   `udeskConnection`; guacamole-lite gets those settings and nothing else. Its own AES-CBC
//   token (no integrity check) is never decrypted: a connection without checked settings is
//   closed (hole 4).
// The handshake gate (nothing from the page before guacd's handshake is done) is in
// server.js's processReceivedMessage, also on the shared prototype (hole 2).
function guardGuacamoleLite({ GuacdClient, ClientConnection }) {
    GuacdClient.formatOpCode = function (parts) {
        return parts.map((part) => {
            const s = this.stringifyOpCodePart(part);
            return [...s].length + '.' + s;
        }).join(',') + ';';
    };
    ClientConnection.prototype.decryptToken = function () {
        delete this.query.token;
        const req = this.webSocket.upgradeReq;
        const connection = req && req.udeskConnection;
        if (!connection) throw new Error('no checked token');
        delete req.udeskConnection;
        return { connection };
    };
}

module.exports = { desktopFromEnv, guacdConnection, pageFeatures, homeDesktop, homeGuacdConnection, HOME_GUACD_KEYS, HOME_GUACD_RDP_KEYS, originAllowed, sealToken, openToken, TOKEN_TTL_MS, guardGuacamoleLite };
