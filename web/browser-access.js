// Owner-approved external-agent browser access (v1):
//   - Owner management routes (mounted under /api/desktops):
//       GET    /:id/browser-grants
//       POST   /:id/browser-grants
//       DELETE /:id/browser-grants/:grantId
//   - External agent routes (mounted at /api/agent/browser):
//       GET  /info
//       GET  /tabs
//       POST /open
//       POST /read
//
// Security invariants:
//   - Plaintext bearer tokens (abr_ba_...) are shown once on creation and stored only as sha256.
//   - Every agent call re-checks revocation, expiry, scope, and allowed_domains on the gateway
//     AND again inside the computer's agent sidecar (desktop/agent/server.js).
//   - Never exposes raw CDP ports, cookies, localStorage, sessionStorage, or arbitrary JS.
const crypto = require('crypto');
const net = require('net');
const express = require('express');

const TOKEN_PREFIX = 'abr_ba_';
const VALID_SCOPES = new Set(['open', 'read']);
const MIN_TTL_MIN = 5;
const MAX_TTL_MIN = 30 * 24 * 60; // 30 days
const DEFAULT_TTL_MIN = 24 * 60;  // 24 hours

function sha256Hex(s) {
    return crypto.createHash('sha256').update(s).digest('hex');
}

function normalizeDomain(raw) {
    if (typeof raw !== 'string') return null;
    const d = raw.trim().toLowerCase().replace(/\.+$/, '');
    if (!d || d.length > 253 || !d.includes('.')) return null;
    if (!/^[a-z0-9.-]+$/.test(d) || d.includes('..')) return null;
    if (d === 'localhost' || d.endsWith('.localhost') || d.endsWith('.local') || d.endsWith('.internal')) return null;
    if (net.isIP(d)) return null;
    const labels = d.split('.');
    if (labels.some((l) => !l || l.length > 63 || l.startsWith('-') || l.endsWith('-'))) return null;
    return d;
}

function normalizeDomains(list) {
    if (!Array.isArray(list) || list.length === 0 || list.length > 20) return null;
    const out = [];
    for (const item of list) {
        const d = normalizeDomain(item);
        if (!d) return null;
        if (!out.includes(d)) out.push(d);
    }
    return out;
}

function normalizeScopes(list) {
    if (list === undefined || list === null) return ['open', 'read'];
    if (!Array.isArray(list) || list.length === 0) return null;
    const out = [];
    for (const s of list) {
        if (typeof s !== 'string' || !VALID_SCOPES.has(s)) return null;
        if (!out.includes(s)) out.push(s);
    }
    return out;
}

function normalizeTabs(list) {
    if (list === undefined || list === null) return null;
    if (!Array.isArray(list)) return false;
    if (list.length === 0) return null;
    if (list.length > 20) return false;
    const out = [];
    for (const t of list) {
        if (typeof t !== 'string') return false;
        const clean = t.trim();
        if (!clean || clean.length > 128) return false;
        if (!out.includes(clean)) out.push(clean);
    }
    return out;
}

function urlAllowed(rawUrl, allowedDomains) {
    if (typeof rawUrl !== 'string' || !rawUrl || !Array.isArray(allowedDomains) || !allowedDomains.length) return false;
    let u;
    try { u = new URL(rawUrl); } catch { return false; }
    if (u.protocol !== 'https:') return false;
    if (u.port && u.port !== '443') return false;
    if (u.username || u.password) return false;
    const host = u.hostname.toLowerCase().replace(/\.+$/, '');
    if (!host || net.isIP(host)) return false;
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) return false;
    return allowedDomains.some((d) => host === d || host.endsWith('.' + d));
}

// Audit logs keep origin only (never path, query string, or fragment) so secrets in URLs never enter logs.
function auditUrl(rawUrl) {
    if (typeof rawUrl !== 'string' || !rawUrl) return null;
    try {
        const u = new URL(rawUrl);
        if (u.protocol !== 'https:' && u.protocol !== 'http:') return `${u.protocol}//blocked`;
        return u.origin.slice(0, 200);
    } catch {
        return null;
    }
}

function extractBearer(req) {
    const h = String(req.headers.authorization || '');
    if (!h.startsWith('Bearer ')) return null;
    const tok = h.slice(7).trim();
    if (!tok.startsWith(TOKEN_PREFIX) || tok.length < 40 || tok.length > 128) return null;
    return tok;
}

function grantView(g, now = Date.now()) {
    return {
        ...g,
        active: !g.revoked_at && g.expires_at > now,
    };
}

function isCloudLinuxDesktop(d) {
    return Boolean(d && d.kind === 'plasma');
}

function mountOwnerBrowserGrantsRoutes(desktopApi, { store, ownDesktop, sameOrigin, nowFn = () => Date.now() }) {
    const noStore = (_req, res, next) => { res.set('Cache-Control', 'no-store'); next(); };
    // Require an explicit Origin header on cookie-authenticated mutations so sameOrigin always validates it.
    const requireOriginHeader = (req, res, next) => {
        if (!req.get('origin')) {
            return res.status(403).json({ success: false, error: 'missing origin header' });
        }
        next();
    };

    function requireOwnerLinuxDesktop(req, res) {
        const d = ownDesktop(req, res);
        if (!d) return null;
        if (d.owner_id !== req.user.id) {
            res.status(403).json({ success: false, error: 'only the computer owner can manage agent browser access' });
            return null;
        }
        if (!isCloudLinuxDesktop(d)) {
            res.status(409).json({ success: false, error: 'agent browser access is only available for Linux cloud computers' });
            return null;
        }
        return d;
    }

    desktopApi.get('/:id/browser-grants', noStore, (req, res) => {
        const d = requireOwnerLinuxDesktop(req, res);
        if (!d) return;
        const now = nowFn();
        const grants = store.listBrowserGrants(d.id).map((g) => grantView(g, now));
        const events = store.listBrowserAudit(d.id, 50);
        res.json({ grants, events });
    });

    desktopApi.post('/:id/browser-grants', requireOriginHeader, sameOrigin, noStore, (req, res) => {
        const d = requireOwnerLinuxDesktop(req, res);
        if (!d) return;
        const b = req.body || {};
        const agentName = String(b.agent_name || '').trim();
        if (!agentName || agentName.length > 64) {
            return res.status(400).json({ success: false, error: 'agent_name must be 1 to 64 characters' });
        }
        const domains = normalizeDomains(b.allowed_domains);
        if (!domains) {
            return res.status(400).json({ success: false, error: 'allowed_domains must be 1 to 20 valid public domains' });
        }
        const scopes = normalizeScopes(b.scopes);
        if (!scopes) {
            return res.status(400).json({ success: false, error: 'scopes must be a non-empty subset of open, read' });
        }
        const tabs = normalizeTabs(b.allowed_tabs);
        if (tabs === false) {
            return res.status(400).json({ success: false, error: 'invalid allowed_tabs' });
        }
        let ttlMin = DEFAULT_TTL_MIN;
        if (b.ttl_minutes !== undefined && b.ttl_minutes !== null) {
            ttlMin = Number(b.ttl_minutes);
        } else if (b.ttl_hours !== undefined && b.ttl_hours !== null) {
            ttlMin = Number(b.ttl_hours) * 60;
        }
        if (!Number.isFinite(ttlMin) || ttlMin < MIN_TTL_MIN || ttlMin > MAX_TTL_MIN) {
            return res.status(400).json({ success: false, error: `expiry must be between ${MIN_TTL_MIN} minutes and 30 days` });
        }
        const now = nowFn();
        const expiresAt = now + Math.round(ttlMin * 60 * 1000);
        const token = TOKEN_PREFIX + crypto.randomBytes(32).toString('base64url');
        const tokenHash = sha256Hex(token);
        const grant = store.createBrowserGrant({
            desktopId: d.id,
            workspaceId: d.workspace_id,
            ownerId: req.user.id,
            agentName,
            tokenHash,
            allowedDomains: domains,
            allowedTabs: tabs,
            scopes,
            expiresAt,
        }, now);
        res.status(201).json({ grant: grantView(grant, now), token });
    });

    desktopApi.delete('/:id/browser-grants/:grantId', requireOriginHeader, sameOrigin, noStore, (req, res) => {
        const d = requireOwnerLinuxDesktop(req, res);
        if (!d) return;
        const now = nowFn();
        const grant = store.revokeBrowserGrant(d.id, req.params.grantId, now);
        if (!grant) return res.status(404).json({ success: false, error: 'no such grant' });
        res.json({ grant: grantView(grant, now) });
    });
}

// ownerLeft(grant): the person who gave this access is no longer in the computer's workspace
function createAgentBrowserApi({ store, getAgentFiles, ownerLeft = () => false, nowFn = () => Date.now() }) {
    const router = express.Router();
    router.use((_req, res, next) => {
        res.set('Cache-Control', 'no-store');
        res.set('X-Robots-Tag', 'noindex, nofollow');
        next();
    });
    router.use(express.json({ limit: '8kb' }));

    function verifyActive(tokenHash, res) {
        const fresh = store.getBrowserGrantByHash(tokenHash);
        const now = nowFn();
        if (!fresh) {
            res.status(401).json({ success: false, error: 'invalid_token' });
            return null;
        }
        if (fresh.revoked_at || ownerLeft(fresh)) {
            store.addBrowserAudit({
                grantId: fresh.id,
                desktopId: fresh.desktop_id,
                agentName: fresh.agent_name,
                action: 'denied_revoked',
                targetUrl: null,
                allowed: false,
                reason: 'revoked',
            }, now);
            res.status(401).json({ success: false, error: 'revoked' });
            return null;
        }
        if (fresh.expires_at <= now) {
            store.addBrowserAudit({
                grantId: fresh.id,
                desktopId: fresh.desktop_id,
                agentName: fresh.agent_name,
                action: 'denied_expired',
                targetUrl: null,
                allowed: false,
                reason: 'expired',
            }, now);
            res.status(401).json({ success: false, error: 'expired' });
            return null;
        }
        return fresh;
    }

    function authenticate(req, res, next) {
        const token = extractBearer(req);
        if (!token) return res.status(401).json({ success: false, error: 'invalid_token' });
        const tokenHash = sha256Hex(token);
        const grant = verifyActive(tokenHash, res);
        if (!grant) return;
        const desktop = store.getDesktop(grant.desktop_id);
        if (!desktop || !isCloudLinuxDesktop(desktop)) {
            return res.status(404).json({ success: false, error: 'computer_not_found' });
        }
        req.browserTokenHash = tokenHash;
        req.browserGrant = grant;
        req.browserDesktop = desktop;
        next();
    }

    router.use(authenticate);

    router.get('/info', (req, res) => {
        const g = req.browserGrant;
        const now = nowFn();
        store.touchBrowserGrant(g.id, now);
        store.addBrowserAudit({ grantId: g.id, desktopId: g.desktop_id, agentName: g.agent_name, action: 'grant_info', allowed: true }, now);
        res.json({
            grant: {
                id: g.id,
                desktop_id: g.desktop_id,
                agent_name: g.agent_name,
                allowed_domains: g.allowed_domains,
                allowed_tabs: g.allowed_tabs,
                scopes: g.scopes,
                expires_at: g.expires_at,
            },
            computer: {
                id: req.browserDesktop.id,
                name: req.browserDesktop.name,
                status: req.browserDesktop.status,
            },
        });
    });

    router.get('/tabs', async (req, res) => {
        const g = req.browserGrant;
        const d = req.browserDesktop;
        const now = nowFn();
        if (!g.scopes.includes('read')) {
            store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'tabs_list', allowed: false, reason: 'scope_denied' }, now);
            return res.status(403).json({ success: false, error: 'scope_denied' });
        }
        if (d.status !== 'running') {
            store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'tabs_list', allowed: false, reason: 'computer_not_running' }, now);
            return res.status(409).json({ success: false, error: 'computer_not_running' });
        }
        const agent = getAgentFiles();
        if (!agent) {
            store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'tabs_list', allowed: false, reason: 'agent_unavailable' }, now);
            return res.status(503).json({ success: false, error: 'agent_unavailable' });
        }
        try {
            const r = await agent.browser(d, 'tabs', { allowed_domains: g.allowed_domains, allowed_tabs: g.allowed_tabs });
            if (!verifyActive(req.browserTokenHash, res)) return;
            const doneNow = nowFn();
            store.touchBrowserGrant(g.id, doneNow);
            if (r.status !== 200) {
                store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'tabs_list', allowed: false, reason: String(r.body.error || 'agent_error') }, doneNow);
                return res.status(r.status).json({ success: false, error: r.body.error || 'browser_error' });
            }
            const safeTabs = (Array.isArray(r.body.tabs) ? r.body.tabs : [])
                .filter((t) => t && urlAllowed(t.url, g.allowed_domains))
                .map((t) => ({ id: String(t.id), url: String(t.url) }));
            store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'tabs_list', allowed: true, reason: `count:${safeTabs.length}` }, doneNow);
            res.json({ tabs: safeTabs });
        } catch {
            store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'tabs_list', allowed: false, reason: 'agent_unreachable' }, nowFn());
            res.status(502).json({ success: false, error: 'agent_unreachable' });
        }
    });

    router.post('/open', async (req, res) => {
        const g = req.browserGrant;
        const d = req.browserDesktop;
        const now = nowFn();
        const rawUrl = String((req.body && req.body.url) || '').trim();
        const tabId = req.body && req.body.tab_id ? String(req.body.tab_id).trim() : null;
        if (!g.scopes.includes('open')) {
            store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'page_open', targetUrl: auditUrl(rawUrl), allowed: false, reason: 'scope_denied' }, now);
            return res.status(403).json({ success: false, error: 'scope_denied' });
        }
        if (!urlAllowed(rawUrl, g.allowed_domains)) {
            store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'page_open', targetUrl: auditUrl(rawUrl), allowed: false, reason: 'domain_not_allowed' }, now);
            return res.status(403).json({ success: false, error: 'domain_not_allowed' });
        }
        if (d.status !== 'running') {
            store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'page_open', targetUrl: auditUrl(rawUrl), allowed: false, reason: 'computer_not_running' }, now);
            return res.status(409).json({ success: false, error: 'computer_not_running' });
        }
        const agent = getAgentFiles();
        if (!agent) {
            store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'page_open', targetUrl: auditUrl(rawUrl), allowed: false, reason: 'agent_unavailable' }, now);
            return res.status(503).json({ success: false, error: 'agent_unavailable' });
        }
        try {
            const r = await agent.browser(d, 'open', {
                url: rawUrl,
                ...(tabId ? { tab_id: tabId } : {}),
                allowed_domains: g.allowed_domains,
                allowed_tabs: g.allowed_tabs,
            });
            if (!verifyActive(req.browserTokenHash, res)) return;
            const doneNow = nowFn();
            store.touchBrowserGrant(g.id, doneNow);
            if (r.status !== 200) {
                store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'page_open', targetUrl: auditUrl(rawUrl), allowed: false, reason: String(r.body.error || 'agent_error') }, doneNow);
                return res.status(r.status).json({ success: false, error: r.body.error || 'browser_error' });
            }
            if (!urlAllowed(r.body.url, g.allowed_domains)) {
                store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'page_open', targetUrl: auditUrl(rawUrl), allowed: false, reason: 'redirect_outside_scope' }, doneNow);
                return res.status(403).json({ success: false, error: 'redirect_outside_scope' });
            }
            store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'page_open', targetUrl: auditUrl(r.body.url), allowed: true }, doneNow);
            res.json({ tab_id: String(r.body.tab_id), url: String(r.body.url) });
        } catch {
            store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'page_open', targetUrl: auditUrl(rawUrl), allowed: false, reason: 'agent_unreachable' }, nowFn());
            res.status(502).json({ success: false, error: 'agent_unreachable' });
        }
    });

    router.post('/read', async (req, res) => {
        const g = req.browserGrant;
        const d = req.browserDesktop;
        const now = nowFn();
        const tabId = String((req.body && req.body.tab_id) || '').trim();
        if (!g.scopes.includes('read')) {
            store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'page_read', allowed: false, reason: 'scope_denied' }, now);
            return res.status(403).json({ success: false, error: 'scope_denied' });
        }
        if (!tabId) {
            store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'page_read', allowed: false, reason: 'missing_tab_id' }, now);
            return res.status(400).json({ success: false, error: 'missing_tab_id' });
        }
        if (d.status !== 'running') {
            store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'page_read', allowed: false, reason: 'computer_not_running' }, now);
            return res.status(409).json({ success: false, error: 'computer_not_running' });
        }
        const agent = getAgentFiles();
        if (!agent) {
            store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'page_read', allowed: false, reason: 'agent_unavailable' }, now);
            return res.status(503).json({ success: false, error: 'agent_unavailable' });
        }
        try {
            const r = await agent.browser(d, 'read', {
                tab_id: tabId,
                allowed_domains: g.allowed_domains,
                allowed_tabs: g.allowed_tabs,
            });
            if (!verifyActive(req.browserTokenHash, res)) return;
            const doneNow = nowFn();
            store.touchBrowserGrant(g.id, doneNow);
            if (r.status !== 200) {
                store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'page_read', allowed: false, reason: String(r.body.error || 'agent_error') }, doneNow);
                return res.status(r.status).json({ success: false, error: r.body.error || 'browser_error' });
            }
            if (!urlAllowed(r.body.url, g.allowed_domains)) {
                store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'page_read', allowed: false, reason: 'tab_outside_scope' }, doneNow);
                return res.status(403).json({ success: false, error: 'tab_outside_scope' });
            }
            store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'page_read', targetUrl: auditUrl(r.body.url), allowed: true }, doneNow);
            res.json({
                tab_id: String(r.body.tab_id),
                url: String(r.body.url),
                title: String(r.body.title || '').slice(0, 300),
                text: String(r.body.text || '').slice(0, 32768),
            });
        } catch {
            store.addBrowserAudit({ grantId: g.id, desktopId: d.id, agentName: g.agent_name, action: 'page_read', allowed: false, reason: 'agent_unreachable' }, nowFn());
            res.status(502).json({ success: false, error: 'agent_unreachable' });
        }
    });

    return router;
}

module.exports = {
    mountOwnerBrowserGrantsRoutes,
    createAgentBrowserApi,
    normalizeDomain,
    normalizeDomains,
    urlAllowed,
    auditUrl,
};
