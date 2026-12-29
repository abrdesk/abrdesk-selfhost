// Owner-only protocol test launcher API (/api/owner-proto).
// Mints short-lived single-use HMAC tickets for the owner's 5-protocol test front;
// disabled unless both OWNER_PROTO_URL (clean https origin) and OWNER_PROTO_SECRET (>=32 chars)
// are configured. Every route requires a signed-in platform owner (isOwner).
const crypto = require('crypto');
const express = require('express');

const METHODS = [
    { id: 'own', label: 'Own protocol', hint: 'VP8 over WebSocket' },
    { id: 'rdp', label: 'Current RDP', hint: 'xrdp via Guacamole' },
    { id: 'vnc', label: 'Direct VNC', hint: 'x11vnc via noVNC' },
    { id: 'vnc_guacd', label: 'Guacamole VNC', hint: 'x11vnc via Guacamole' },
    { id: 'selkies', label: 'Selkies WS', hint: 'H.264 over WebSocket' },
];

const NETWORKS = [
    { id: 'home_wifi', label: 'Home Wi-Fi' },
    { id: 'mobile_4g', label: 'Mobile 4G' },
    { id: 'office', label: 'Office' },
    { id: 'other', label: 'Other' },
];

const METHOD_IDS = new Set(METHODS.map((m) => m.id));
const NETWORK_IDS = new Set(NETWORKS.map((n) => n.id));
const TICKET_TTL_SEC = 90;
const TICKET_DOMAIN = 'ticket:';

function loadOwnerProtoConfig(env = process.env) {
    const rawUrl = String(env.OWNER_PROTO_URL || '').trim().replace(/\/+$/, '');
    const secret = String(env.OWNER_PROTO_SECRET || '').trim();
    if (!rawUrl || secret.length < 32 || !/^[\x21-\x7E]+$/.test(secret)) {
        return { enabled: false };
    }
    let parsed;
    try {
        parsed = new URL(rawUrl);
    } catch {
        return { enabled: false };
    }
    const allowHttp = env.NODE_ENV === 'test' && (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost');
    if (parsed.protocol !== 'https:' && !(allowHttp && parsed.protocol === 'http:')) {
        return { enabled: false };
    }
    if (parsed.username || parsed.password || (parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash) {
        return { enabled: false };
    }
    const targetName = String(env.OWNER_PROTO_TARGET || 'Linux PC 1').trim().slice(0, 64) || 'Linux PC 1';
    const targetMachineId = String(env.OWNER_PROTO_MACHINE_ID || '').trim().slice(0, 64) || null;
    return {
        enabled: true,
        url: parsed.origin,
        secret,
        targetName,
        targetMachineId,
    };
}

function mintTicket({ secret, method, network, vpn = false, userId, nowMs = Date.now(), ttlSec = TICKET_TTL_SEC }) {
    if (!METHOD_IDS.has(method)) throw new Error('unknown method');
    if (!NETWORK_IDS.has(network)) throw new Error('unknown network');
    if (typeof vpn !== 'boolean') throw new Error('invalid vpn flag');
    if (typeof userId !== 'string' || !userId.trim()) throw new Error('missing user');
    const payload = {
        v: 1,
        t: 'ticket',
        m: method,
        n: network,
        vpn,
        u: userId,
        jti: crypto.randomBytes(16).toString('base64url'),
        exp: Math.floor(nowMs / 1000) + ttlSec,
    };
    const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    const sigB64 = crypto.createHmac('sha256', secret).update(TICKET_DOMAIN + payloadB64).digest('base64url');
    return `${payloadB64}.${sigB64}`;
}

function createOwnerProtoApi({ env = process.env, requireSignedIn, isOwner, sameOrigin, authEnabled = true, ownerConfigured = true }) {
    const cfg = authEnabled && ownerConfigured ? loadOwnerProtoConfig(env) : { enabled: false };
    const router = express.Router();
    const configGuard = (_req, res, next) => {
        if (!authEnabled || !ownerConfigured) {
            return res.status(403).json({ success: false, error: 'only the platform owner' });
        }
        next();
    };
    const ownerOnly = (req, res, next) => {
        if (!isOwner(req)) {
            return res.status(403).json({ success: false, error: 'only the platform owner' });
        }
        next();
    };
    const noStore = (_req, res, next) => {
        res.set('Cache-Control', 'no-store');
        next();
    };

    router.get('/', configGuard, requireSignedIn, ownerOnly, noStore, (_req, res) => {
        if (!cfg.enabled) return res.json({ enabled: false });
        res.json({
            enabled: true,
            targetName: cfg.targetName,
            targetMachineId: cfg.targetMachineId,
            methods: METHODS,
            networks: NETWORKS,
        });
    });

    const openChain = [configGuard, requireSignedIn, ownerOnly, noStore];
    if (typeof sameOrigin === 'function') openChain.push(sameOrigin);
    openChain.push(express.json({ limit: '1kb' }));

    router.post('/open', ...openChain, (req, res) => {
        if (!cfg.enabled) return res.status(404).json({ success: false, error: 'not enabled' });
        const body = req.body || {};
        const method = String(body.method || '').trim();
        const network = String(body.network || '').trim();
        const rawVpn = body.vpn === undefined ? false : body.vpn;
        if (!METHOD_IDS.has(method)) return res.status(400).json({ success: false, error: 'unknown method' });
        if (!NETWORK_IDS.has(network)) return res.status(400).json({ success: false, error: 'unknown network' });
        if (typeof rawVpn !== 'boolean') return res.status(400).json({ success: false, error: 'invalid vpn flag' });
        const ticket = mintTicket({ secret: cfg.secret, method, network, vpn: rawVpn, userId: req.user.id });
        res.json({
            url: `${cfg.url}/enter?ticket=${encodeURIComponent(ticket)}`,
            method,
            network,
            vpn: rawVpn,
            expiresIn: TICKET_TTL_SEC,
        });
    });

    return router;
}

module.exports = {
    METHODS,
    NETWORKS,
    TICKET_TTL_SEC,
    loadOwnerProtoConfig,
    mintTicket,
    createOwnerProtoApi,
};
