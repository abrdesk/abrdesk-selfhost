// A computer's network check sent to support (abrdesk-connect support send; the device window's
// "Send to support"). POST /api/device/support, no session: the computer may not be linked yet
// (it cannot reach the server through a proxy, say). It sends the check's result, its version and
// its system's name; never a step's text, an address, a password, a
// proxy, or anything from the screen.
// The owner sees it in the admin panel (GET /api/admin/support/reports) and is told on Telegram,
// at most notifyPerHour times an hour. Strict limits, as anyone can call it: 3 an hour per client
// address, 60 an hour in all.
const crypto = require('crypto');
const express = require('express');

const STEP_IDS = new Set(['internet', 'dns', 'reach', 'proxy']);
// a version of any connector (older ones send this report too), and the system's name only, as
// the problem reports have it (device-reports.schema.json)
const VERSION_RE = /^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(-(rc|beta|alpha)[0-9]{1,2})?$/;
const OS_NAMES = new Set(require('./device-reports.schema.json').top.os.enum);
const DEVICE_ID_RE = /^d_[A-Za-z0-9_-]{21}[AQgw]$/;
// printable text without control or direction characters (as PROTOCOL 2.4)
const PLAIN_RE = /^[^\u0000-\u001F\u007F-\u009F‪-‮⁦-⁩]+$/;
const REF_ALPHABET = '23456789ABCDEFGHJKMNPQRSTVWXYZ';
const LIMITS = { perAddressPerHour: 3, perHour: 60, notifyPerHour: 10, keepMs: 30 * 24 * 3600 * 1000 }; // kept 30 days (the privacy page)

const plain = (v, max) => typeof v === 'string' && v.length >= 1 && [...v].length <= max && PLAIN_RE.test(v);

// The report as sent, checked; null when it breaks a rule. Only fixed words are kept (third
// privacy review, item 1): each step's id and result, never its text (an older connector sends
// one, which names the server or the proxy: checked, then dropped), and the system's name only
// (an older connector's "linux Ubuntu 24.04" is kept as "linux").
function checkReport(b) {
    if (!b || typeof b !== 'object' || Array.isArray(b)) return null;
    const keys = Object.keys(b);
    if (keys.some((k) => !['version', 'system', 'steps', 'device_id'].includes(k))) return null;
    if (typeof b.version !== 'string' || !VERSION_RE.test(b.version)) return null;
    if (!plain(b.system, 64)) return null;
    if (b.device_id !== undefined && (typeof b.device_id !== 'string' || !DEVICE_ID_RE.test(b.device_id))) return null;
    if (!Array.isArray(b.steps) || b.steps.length < 1 || b.steps.length > 8) return null;
    const steps = [];
    for (const s of b.steps) {
        if (!s || typeof s !== 'object' || Array.isArray(s)) return null;
        const k = Object.keys(s).sort().join();
        if (k !== 'id,ok' && k !== 'id,ok,text') return null;
        if (!STEP_IDS.has(s.id) || typeof s.ok !== 'boolean' || (s.text !== undefined && !plain(s.text, 300))) return null;
        steps.push({ id: s.id, ok: s.ok });
    }
    return { version: b.version, system: systemName(b.system), deviceId: b.device_id || null, steps };
}

// A system as one of the fixed names (its first word), else "unknown"; also for rows an older
// gateway kept (store.deviceReports)
function systemName(text) {
    const name = ((String(text).match(/^[A-Za-z]+/) || [''])[0]).toLowerCase().replace('darwin', 'macos');
    return OS_NAMES.has(name) ? name : 'unknown';
}
// A step as a known id and its result
const fixedStep = (s) => ({ id: s && STEP_IDS.has(s.id) ? s.id : 'unknown', ok: !!s && s.ok === true });

const newRef = (n = 4) => 'AD-' + Array.from(crypto.randomBytes(n * 2)).filter((x) => x < 240).slice(0, n).map((x) => REF_ALPHABET[x % 30]).join('');

// deps: store, telegram ({ send(text) }), log (events: ids and results only), now, limits,
// clientOf(req): the address the limit counts by
function deviceSupport({ store, telegram = null, log = () => {}, now = Date.now, limits = {}, clientOf = (req) => req.ip || '' }) {
    const L = { ...LIMITS, ...limits };
    const byAddress = new Map();
    const all = [];
    const notices = [];
    const within = (list, ms) => { const t = now(); while (list.length && t - list[0] >= ms) list.shift(); return list; };
    const take = (list, limit) => { if (within(list, 3600000).length >= limit) return false; list.push(now()); return true; };
    // Rejections past the limit are only counted here: a flood must not write a log line and an
    // event row per request. flush() writes the count once (server.js runs it every minute).
    let rejected = 0;
    const handler = async (req, res) => {
        res.set('Cache-Control', 'no-store');
        const client = clientOf(req); // the real client behind Cloudflare (client-address.js)
        const mine = byAddress.get(client) || [];
        if (within(mine, 3600000).length >= L.perAddressPerHour || within(all, 3600000).length >= L.perHour) {
            rejected++;
            return res.status(429).json({ error: 'Too many reports from this network. Try again in an hour.' });
        }
        const r = checkReport(req.body);
        if (!r) { rejected++; return res.status(400).json({ error: 'The report is not valid.' }); }
        mine.push(now()); all.push(now()); byAddress.set(client, mine);
        if (byAddress.size > 10000) for (const [k, v] of byAddress) if (!within(v, 3600000).length) byAddress.delete(k);
        let row = null;
        for (let i = 0; i < 8 && !row; i++) {
            try { row = store.addDeviceReport({ ref: newRef(i < 5 ? 4 : 6), ...r, now: now() }); }
            catch (e) { if (!/UNIQUE/.test(String(e && e.message))) throw e; }
        }
        if (!row) return res.status(503).json({ error: 'Support could not take the report now. Try again.' });
        log({ event: 'support.device_report', result: 'ok', ref: row.ref, failed: r.steps.filter((s) => !s.ok).map((s) => s.id).join(',') });
        if (telegram && take(notices, L.notifyPerHour)) {
            Promise.resolve().then(() => telegram.send(`Network report ${row.ref} from a computer — open the admin panel`)).catch(() => {});
        }
        return res.json({ ref: row.ref });
    };
    // The body parser of the route: a body that is not JSON, or too large, is answered here and
    // counted with the rejections, never passed to the error logger (one line per request).
    const json = express.json({ limit: '8kb' });
    handler.parse = (req, res, next) => json(req, res, (err) => {
        if (!err) return next();
        rejected++;
        res.set('Cache-Control', 'no-store');
        return res.status(err.status === 413 ? 413 : 400).json({ error: 'The report is not valid.' });
    });
    handler.flush = () => {
        if (!rejected) return;
        const count = rejected;
        rejected = 0;
        log({ event: 'support.device_report', result: 'refused', cause: 'rate_limited_or_malformed', count });
    };
    return handler;
}

module.exports = { deviceSupport, checkReport, systemName, fixedStep, LIMITS };
