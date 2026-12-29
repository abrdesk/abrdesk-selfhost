// Share by link, "ask me each time" (owner, 2026-12-17; docs/home/A1-android.md 7c). A person
// who opens a link that asks waits (web/invites.js, status 'asking'); the Android app on the
// shared phone asks its user and answers here. No answer within ASK_MS is a no. The owner can
// still let them in from the panel (Allow), as on a computer whose program cannot ask yet.
//
// The app signs in with its own device key: POST /session with the header of PROTOCOL 3.4,
// purpose `session` over a control nonce from link, which link checks (session-check). It gets a
// random token for an hour, kept here only as its SHA-256, never logged. With it:
//   GET  /asks[?wait=s]        the people waiting on this phone's links; with wait (at most 25 s)
//                              it answers as soon as there is one, or empty at the end
//   POST /asks/{id} {answer}   accept | reject
// Sessions are in memory: a restart signs the app in again. The deadline of each person waiting
// is stored (share_ask_deadlines) and checked at every accept (web/invites.js allow), so neither
// a restart nor a late answer before the sweep lets anyone in after it.
const crypto = require('crypto');
const express = require('express');
const { UserRate } = require('./home');
const { Level } = require('./permissions');

const ASK_MS = 2 * 60_000;
const MAX_ASKS = 5;
const SESSION_MS = 60 * 60_000;
const MAX_WAIT_S = 25;
const DEVICE_AUTH_RE = /^AbrdeskLink v=1, device=(d_[A-Za-z0-9_-]{21}[AQgw]), nonce=([A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]), sig=([A-Za-z0-9_-]{1,128})$/;
const BEARER_RE = /^Bearer ([A-Za-z0-9_-]{43})$/;
const INVITE_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

function createDeviceAsks({ store, invites, link, clientOf = (req) => req.ip || '', log = () => {}, reapply = () => {}, now = Date.now, pollMs = 1000,
    rate = new UserRate({ limit: 30, windowMs: 60_000 }) }) {
    const sessions = new Map();   // sha(token) -> { deviceId, until }
    const levelOf = (n) => (n >= Level.EDIT ? 'control' : 'view');

    const asking = () => {
        return store.homeAskingInvites();
    };
    // No stored deadline (asking since before migration 37, time unknown): already past it
    const left = (row) => (row.ask_until == null ? 0 : Math.max(0, Math.ceil((row.ask_until - now()) / 1000)));
    // The app and the computer read at most 4 KB (connector enrol maxAnswer, LinkClient
    // MAX_ANSWER): the name is shown text only, without control characters and at most 64
    // characters, and the list holds the MAX_ASKS who waited longest. The others come as these
    // are answered or run out of time (the owner also sees all of them in the panel).
    const whoOf = (label) => {
        const w = [...String(label || '').replace(/[\u0000-\u001f\u007f-\u009f]/g, '')].slice(0, 64).join('').trim();
        return w || 'Someone';
    };
    const askOut = (row) => ({ id: row.id, who: whoOf(row.accepted_label), level: levelOf(row.level), expires_in: left(row) });

    // The people who waited too long are refused. -> the session uids that changed
    function sweep() {
        const uids = [];
        for (const row of asking()) {
            if (left(row) > 0) continue;
            const rec = store.get(row.session_uid);
            if (!rec) continue;
            try {
                invites.revoke(rec, row.id, 'timeout');
                log({ event: 'share.device_ask', result: 'timeout', invite: row.id, device: row.link_device_id, desktop: row.desktop_id });
                uids.push(rec.uid);
            } catch (e) { /* answered meanwhile */ }
        }
        return uids;
    }

    const router = express.Router();
    router.use(express.json({ limit: '1kb' }));
    const client = clientOf;

    router.post('/session', async (req, res) => {
        const auth = req.get('authorization') || '';
        const m = auth.length <= 512 ? DEVICE_AUTH_RE.exec(auth) : null;
        if (!m) return res.status(401).json({ error: 'unauthorized' });
        if (!rate.take(client(req))) return res.status(429).json({ error: 'too_many_requests' });
        let who;
        try { who = await link.checkSession(m[1], { nonce: m[2], sig: m[3], requestId: crypto.randomBytes(9).toString('base64url') }); }
        catch (e) { return res.status(503).json({ error: 'link_unavailable' }); }
        const d = who && !who.revoked ? store.getHomeDesktopByDevice(m[1]) : null;
        if (!d || d.owner_id !== who.user_id) {
            log({ event: 'share.device_session', result: 'refused', device: m[1] });
            return res.status(401).json({ error: 'unauthorized' });
        }
        const token = crypto.randomBytes(32).toString('base64url');
        const t = now();
        for (const [k, s] of sessions) if (s.until <= t) sessions.delete(k);
        sessions.set(sha(token), { deviceId: m[1], until: t + SESSION_MS });
        log({ event: 'share.device_session', result: 'ok', device: m[1], desktop: d.id });
        res.json({ token, expires_in: SESSION_MS / 1000 });
    });

    // The phone of this bearer token, and its computer; null when it does not hold
    function phoneOf(req) {
        const m = BEARER_RE.exec(req.get('authorization') || '');
        const s = m && sessions.get(sha(m[1]));
        if (!s || s.until <= now()) return null;
        const d = store.getHomeDesktopByDevice(s.deviceId);
        return d ? { deviceId: s.deviceId, desktop: d } : null;
    }
    const mine = (p) => asking()
        .filter((r) => r.link_device_id === p.deviceId && r.desktop_id === p.desktop.id && left(r) > 0)
        .sort((x, y) => left(x) - left(y))
        .slice(0, MAX_ASKS);

    router.get('/asks', async (req, res) => {
        const p = phoneOf(req);
        if (!p) return res.status(401).json({ error: 'unauthorized' });
        res.set('Cache-Control', 'no-store');
        const wait = Math.min(MAX_WAIT_S, Math.max(0, parseInt(req.query.wait, 10) || 0));
        const until = Date.now() + wait * 1000;
        let gone = false;
        req.on('close', () => { gone = true; });
        for (;;) {
            const list = mine(p);
            if (list.length || Date.now() >= until || gone) return gone ? undefined : res.json({ asks: list.map(askOut) });
            await new Promise((r) => setTimeout(r, pollMs));
        }
    });

    router.post('/asks/:id', (req, res) => {
        const p = phoneOf(req);
        if (!p) return res.status(401).json({ error: 'unauthorized' });
        const answer = req.body && req.body.answer;
        if (answer !== 'accept' && answer !== 'reject') return res.status(400).json({ error: 'malformed' });
        const id = String(req.params.id);
        const row = INVITE_ID_RE.test(id) ? store.inviteById(id) : null;
        const rec = row && store.get(row.session_uid);
        if (!row || !rec || rec.desktop_id !== p.desktop.id) return res.status(404).json({ error: 'not_found' });
        if (row.status !== 'asking') return res.status(409).json({ error: 'answered' });
        const by = 'device:' + p.deviceId;
        try {
            if (answer === 'accept') invites.allow(rec, id, by); else invites.revoke(rec, id, by);
        } catch (e) { return res.status(e.status || 409).json({ error: 'answered' }); }
        reapply(rec.uid);
        log({ event: 'share.device_ask', result: answer === 'accept' ? 'accepted' : 'refused', invite: id, device: p.deviceId, desktop: p.desktop.id });
        res.json({ state: answer === 'accept' ? 'accepted' : 'refused' });
    });

    // the device signed in with this request's bearer token (web/device-reports.js), or null
    const deviceOf = (req) => { const p = phoneOf(req); return p ? p.deviceId : null; };

    return { router, sweep, deviceOf, ASK_MS };
}

// For Invites (askMs): a person asking on a home computer's link is refused after ASK_MS
function homeAskMs(store) {
    return (rec) => {
        const d = rec && rec.desktop_id ? store.getDesktop(rec.desktop_id) : null;
        return d && d.kind === 'home' ? ASK_MS : null;
    };
}

module.exports = { createDeviceAsks, homeAskMs, ASK_MS };
