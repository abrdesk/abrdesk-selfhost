// The screen of a cloud computer on link's screen, shared by several viewers (docs/home/RC-share.md r5.1,
// phase 2): one media hub per room (media-hub.js) around one link media stream at a time. Behind
// MEDIA_FANOUT=1 (server.js); home computers keep the raw pass-through of home.js createMediaOpener.
//
// Admission of a /media upgrade, in order (r5.1 2.3, 4.1, 6.3 item 9, 9.1):
//   link not set up: 4807 | the computer removed: 4805 | a guest not online on presence: HTTP 403 before
//   any count | a resume with no hub: `state ended stale`, 1000 | below VIEW: 1000 home:removed |
//   an owner's 4th connection: 4804 | 20 opens a minute per person: 4804 | 30 joins a minute per hub:
//   4804 (join_rate) | no hub and not the owner or a lent person: 4807 (guest_no_session) | a new guest of
//   a hub while no owner is online (a member of the hub may come back): 4807.
// Then the connection joins the hub (it may wait for the device's hello or for a reopen).
//
// Each connection's level is cached and re-resolved by the caller's resolveLevel(): at the upgrade, after
// every await of an open, in one sweep per hub every 5 s, at a loan's end, and when recheckRoom() is
// called (a share's ACL changed, a kick, a demotion). The share session's `removed` event drops that tab's
// level at once. The hub reads only the cached level (levelOf), so a verdict is wrong for at most 5 s.
//
// Paths (r5.1 1.2, 6.3, 6.4): each open is a link stream; its pass-through, lease (20 s), first-hello wait
// (10 s), pause and close are bound to its stream id. A pass-through that closes asks link the stream's
// state: held -> the hub awaits a reopen (4812); otherwise the hub ends. During a hold link is asked every
// 5 s with jitter, its raw answer kept (a transport error keeps the hold; only a confirmed 404 or another
// state ends it). The hub's end is ended at link once (DELETE with the cause), then the pass-through closes.
//
// Logged: ids, counters and words, never a ticket, token, frame or clipboard text (N7).
const net = require('net');
const crypto = require('crypto');
const WS = require('ws');
const { createMediaHub, LIMITS: HUB } = require('./media-hub');
const { Level } = require('./permissions');
const H = require('./home');

const WebSocketServer = WS.WebSocketServer || WS.Server;
const LEASE_MS = 20 * 1000;
const DIAL_MS = 2000;
const FIRST_HELLO_MS = 10 * 1000;
const SWEEP_MS = 5000;
const SWEEP_JITTER_MS = 500;
const PAUSE_POLL_MS = 250;
const PAUSE_CUT_MS = 15 * 1000;
const BUFFER_LOW = 1024 * 1024;     // the paused device read resumes once the reference holds this much or less
const OWNER_MAX = 3;
const BUDGET_BYTES = 256 * 1024 * 1024;   // all hubs together (r5.1 9.1): above it new joins get 4804 gateway_full
const JOINS_PER_MINUTE = 30;
const DELETE_HOLD_MS = 2000;
const MAX_PAYLOAD = 65536;
const newId = (p) => p + crypto.randomBytes(12).toString('base64url');
const gone = (socket) => socket.destroyed || !socket.readable || !socket.writable;

function createFanoutOpener({ link, token, pass, log = () => {}, now = Date.now, setTimeoutFn = setTimeout, clearTimeoutFn = clearTimeout,
    random = Math.random, connect = (o) => net.connect(o), streamsPerMinute = 20, joinsPerMinute = JOINS_PER_MINUTE,
    onLoanEnd = () => {}, budgetBytes = BUDGET_BYTES }) {
    // onLoanEnd(): a loan reached its end; the caller ends the loans past their time (invites.expireDue, then
    // reapplySession of those shares) before the connection is re-checked, so the level really falls (review B3)
    const rate = new H.UserRate({ limit: streamsPerMinute, windowMs: 60000, now });
    const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_PAYLOAD });
    const hubs = new Map();       // room key -> hub entry { hub, room, deviceId, ..., path }
    const later = (fn, ms) => { const t = setTimeoutFn(fn, ms); if (t && typeof t.unref === 'function') t.unref(); return t; };
    const clear = (t) => { if (t) clearTimeoutFn(t); return null; };

    // ---- link ----
    async function deleteAtLink(e, streamId, requestId, cause) {
        try {
            await link.endMediaStream(streamId, { requestId });
            log({ event: 'home.media', desktop: e.room.key, stream: streamId, request_id: requestId, result: 'ended', cause });
        } catch (err) {
            log({ event: 'home.media', desktop: e.room.key, stream: streamId, request_id: requestId, result: 'failed', cause: 'delete_' + (err && err.code ? err.code : 'error') });
        }
    }
    // A path's timers and socket go; link is asked to end it first (link must see the DELETE before the socket's end)
    function dropPath(e, p, cause) {
        if (!p || p.dropped) return;
        p.dropped = true;
        p.lease = clear(p.lease);
        p.helloWait = clear(p.helloWait);
        p.pausePoll = clear(p.pausePoll);
        p.dial = clear(p.dial);
        const sock = p.sock;
        const done = cause ? deleteAtLink(e, p.streamId, p.requestId, cause) : Promise.resolve();
        if (sock) {
            // the pass-through closes once link has the DELETE, or after DELETE_HOLD_MS at most
            let t = null;
            const bound = new Promise((r) => { t = later(r, DELETE_HOLD_MS); });
            Promise.race([done, bound]).then(() => { clear(t); sock.destroy(); });
        }
        return done;
    }

    // Opens a link stream and its pass-through, then hands it to the hub. -> resolves when settled.
    async function openPath(e, { reopen }) {
        const requestId = e.requestId;
        let s;
        try { s = await link.openMediaStream(e.deviceId, { requestId }); } catch (err) {
            const w = H.wordOf(err);
            log({ event: 'home.media', desktop: e.room.key, request_id: requestId, result: w.result, word: w.word, cause: w.cause });
            // the traffic cap lasts to the 1st: the viewers get 4809 now, not a 1001 that makes them retry into it again
            if (reopen && w.word !== 'traffic_cap') e.hub.reopenFailed(w.word);
            else e.hub.endRoom('open_' + w.word, H.HOME_CLOSE[w.word] || H.HOME_CLOSE.unavailable, 'home:' + w.word);
            return;
        }
        const p = { streamId: s.stream_id, requestId, sock: null, lease: null, helloWait: null, pausePoll: null, pauseCheck: null, dial: null, pausedAt: 0, dropped: false };
        // ended, or a new path, while link answered: this stream is not used
        if (e.ended || e.room.dropped || (!reopen && e.path) || (reopen && e.hub.phase !== 'awaiting')) {
            await deleteAtLink(e, p.streamId, requestId, 'cancelled');
            return;
        }
        // permission again after the await: the connections are re-checked before anything is attached
        recheck(e);
        if (e.ended) { await deleteAtLink(e, p.streamId, requestId, 'cancelled'); return; }
        const sock = connect({ host: pass.host, port: pass.port });
        p.sock = sock;
        e.path = p;
        sock.setNoDelay(true);
        let ready = false;
        const dial = p.dial = later(() => {
            p.dial = null;
            if (ready || p.dropped) return;
            log({ event: 'home.media', desktop: e.room.key, stream: p.streamId, request_id: requestId, result: 'failed', cause: 'pass_timeout' });
            failPath(e, p, reopen, 'unavailable');
        }, DIAL_MS);
        sock.on('error', () => {});
        sock.once('connect', () => {
            p.dial = clear(dial);
            if (p.dropped || e.ended || e.path !== p) { sock.destroy(); return; }
            ready = true;
            sock.write(H.mediaLine(token, s.ticket));
            if (!e.hub.openPath(p.streamId, (b) => sock.write(b))) { dropPath(e, p, 'cancelled'); return; }
            log({ event: 'home.media', desktop: e.room.key, stream: p.streamId, request_id: requestId, result: reopen ? 'reopened' : 'ok' });
            startLease(e, p);
            p.helloWait = later(() => {
                if (e.path === p && !e.hub.hasHello) e.hub.endRoom('no_hello', H.HOME_CLOSE.timeout, 'home:timeout');
            }, FIRST_HELLO_MS);
        });
        sock.on('drain', () => { if (e.path === p) e.hub.deviceDrained(p.streamId); });
        sock.on('data', (d) => {
            if (e.path !== p) return;
            e.hub.fromDevice(p.streamId, d);
            if (e.path === p && !p.pausePoll && e.hub.shouldPause()) pauseRead(e, p);
        });
        sock.on('close', () => {
            p.dial = clear(dial);
            if (e.path !== p || p.dropped) return;
            if (!ready) { failPath(e, p, reopen, 'unavailable'); return; }
            pathClosed(e, p);
        });
    }
    function failPath(e, p, reopen, word) {
        e.path = null;
        dropPath(e, p, 'no_pass_through');
        if (reopen) e.hub.reopenFailed(word);
        else e.hub.endRoom('no_pass_through', H.HOME_CLOSE.unavailable, 'home:unavailable');
    }
    // The pass-through closed under the hub: link holds the session (the device's path went silent) or it is over
    async function pathClosed(e, p) {
        let held = false;
        try { held = (await link.mediaStreamState(p.streamId, { requestId: p.requestId })) === 'held'; } catch (err) { held = false; }
        if (e.path !== p) return;
        p.dropped = true;
        p.lease = clear(p.lease);
        p.helloWait = clear(p.helloWait);
        p.pausePoll = clear(p.pausePoll);
        e.path = null;
        e.hub.linkGone(p.streamId, { held });
    }
    function startLease(e, p) {
        const tick = async () => {
            if (e.path !== p) return;
            let alive = true;
            try { alive = await link.refreshMediaLease(p.streamId, { requestId: p.requestId }); } catch (err) {
                log({ event: 'home.media', desktop: e.room.key, stream: p.streamId, result: 'failed', cause: 'lease_refresh' });
            }
            if (e.path !== p) return;
            if (!alive) { e.hub.endRoom('lease', 1000, 'home:ended'); return; }
            p.lease = later(tick, LEASE_MS);
        };
        p.lease = later(tick, LEASE_MS);
    }
    // The reference's socket is full: the device is not read until it drains; 15 s without draining cuts it (r5.1 5.3)
    function pauseRead(e, p) {
        try { p.sock.pause(); } catch (err) { return; }
        p.pausedAt = now();
        const ref = e.hub.reference;
        const poll = () => {
            p.pausePoll = null;
            if (e.path !== p) return;
            const r = e.hub.reference;
            const drained = !r || r !== ref || r.sock.buffered() <= BUFFER_LOW;
            if (!drained && now() - p.pausedAt >= PAUSE_CUT_MS) {
                log({ event: 'home.media', desktop: e.room.key, stream: p.streamId, result: 'slow', cause: 'reference_paused' });
                e.hub.cutReference();
            } else if (!drained) { p.pausePoll = later(poll, PAUSE_POLL_MS); return; }
            p.pauseCheck = null;
            try { p.sock.resume(); } catch (err) { /* gone */ }
        };
        p.pauseCheck = poll;
        p.pausePoll = later(poll, PAUSE_POLL_MS);
    }
    // The reference changed or left: a paused read is looked at now, not at the next poll tick (review)
    function repoll(e) {
        const p = e.path;
        if (!p || !p.pausePoll || !p.pauseCheck) return;
        p.pausePoll = clear(p.pausePoll);
        p.pauseCheck();
    }

    // What the hubs may hold, worst case (r5.1 9.1): per hub one picture's reassembly and the upstream queue, plus
    // what its pass-through holds unwritten; per connection the watcher gate (or more, if its socket holds more)
    // and the frame it is reading
    const HUB_RESERVE = HUB.PICTURE_MAX + HUB.QUEUE_MAX;
    const connReserve = (x, c) => {
        let b = 0;
        try { b = c.sock.buffered() || 0; } catch (err) { b = 0; }
        return Math.max(HUB.WATCHER_MAX, b) + (c.h ? x.hub.viewerMemory(c.h) : 0);
    };
    function memoryCommitted() {
        let n = 0;
        for (const x of hubs.values()) {
            n += HUB_RESERVE;
            if (x.path && x.path.sock) n += x.path.sock.writableLength || 0;
            for (const c of x.conns) n += connReserve(x, c);
        }
        return n;
    }

    // ---- permission ----
    // Each connection's level, re-resolved with its own caller (its own token: two tabs of one person may carry
    // different roles), then the hub re-checks. USSO calls are shared by the verdict cache, not here.
    function recheck(e) {
        if (e.ended) return;
        for (const c of e.conns) {
            let l = Level.NONE;
            try { l = c.resolveLevel(); } catch (err) { l = Level.NONE; }
            c.sock.level = l;
        }
        e.hub.recheck();
        repoll(e);   // the reference may have changed or gone: a paused read is looked at now
    }
    function sweep(e) {
        e.sweep = later(() => { if (e.ended) return; recheck(e); sweep(e); }, SWEEP_MS + Math.floor(random() * SWEEP_JITTER_MS));
    }

    // ---- the hub of a room ----
    function makeHub(room, deviceId, requestId, workspaceId) {
        const session = room.session;
        const e = { room, deviceId, requestId, workspaceId, conns: new Set(), path: null, ended: false, joins: [], sweep: null, listeners: [] };
        // someone is on presence (online or within their grace): then no editor means no reference
        const presenceActive = () => session.participants.size > 0;
        e.hub = createMediaHub({
            roomKey: room.key, hubId: newId('h'),
            levelOf: (sock) => sock.level,
            ownerOf: (sock) => (session.isOwnerUser(sock.user) ? (sock.user === session.ownerId ? 'creator' : 'admin') : null),
            presenceActive,
            // the desktop's clipboard: the hub's own rule, per connection: an owner's, or the reference (EDIT or above on
            // this very connection); mayUseDesktopData would pass a VIEW media tab of the editor's person (review)
            onControllerActivity: (sock) => session.touch(sock.pid),
            onReopen: () => { openPath(e, { reopen: true }).catch(() => e.hub.reopenFailed('error')); },
            askHoldState: (streamId) => {
                Promise.resolve().then(() => link.mediaStreamState(streamId, { requestId: e.requestId }))
                    .then((st) => e.hub.holdAnswer(streamId, st === null ? { status: 404 } : { state: st }),
                        (err) => e.hub.holdAnswer(streamId, { error: (err && err.code) || 'error' }));
            },
            onEnd: (cause, streamId) => endEntry(e, cause, streamId),
            log: (ev) => log({ ...ev, desktop: room.key, workspace: workspaceId }),
            now, setTimeoutFn: later, clearTimeoutFn, random,
        });
        const on = (name, fn) => { session.on(name, fn); e.listeners.push([name, fn]); };
        // control follows the session's editor as it is (a presence drop keeps it through its grace); with nobody
        // on presence the hub's own rule picks the owner
        const follow = () => { if (!e.ended) { e.hub.setEditor(session.editor, session.epoch); repoll(e); } };
        on('editor', follow);
        on('change', follow);
        // a tab removed from presence (kick, revoked share, gone, ended): its media goes in the same tick
        const drop = (pids) => {
            for (const p of pids) e.hub.forget(p);   // no longer a member: it cannot come back while the owner is away, nor on its token
            let hit = false;
            for (const c of e.conns) if (pids.has(c.pid)) { c.sock.level = Level.NONE; hit = true; }
            if (hit) e.hub.recheck();
        };
        on('removed', ({ pid, userId, reason }) => {
            if (e.ended) return;
            drop(new Set([pid]));
            // A kick or the session's end takes the person out of the room: any connection of theirs still here (one
            // whose tab is not on presence) goes too. Once the session has removed all their tabs (the same tick, after
            // it): while it moves control between their tabs, each tab must still count as on the shared screen, or the
            // successor rule (share.js _editorAfter, _successor) would fall back to the creator's device or to nobody.
            if ((reason === 'kicked' || reason === 'ended') && userId && !session.isOwnerUser(userId)) {
                queueMicrotask(() => {
                    if (e.ended) return;
                    const rest = new Set([...e.conns].filter((c) => c.userId === userId).map((c) => c.pid));
                    if (rest.size) drop(rest);
                });
            }
        });
        follow();
        hubs.set(room.key, e);
        sweep(e);
        return e;
    }
    function endEntry(e, cause, streamId) {
        if (e.ended) return;
        e.ended = true;
        e.sweep = clear(e.sweep);
        for (const [name, fn] of e.listeners) e.room.session.removeListener(name, fn);
        if (hubs.get(e.room.key) === e) hubs.delete(e.room.key);
        for (const c of e.conns) { c.loanTimer = clear(c.loanTimer); e.room.mediaConns.delete(c); }
        e.conns.clear();
        const p = e.path;
        e.path = null;
        if (p && p.streamId === streamId) { dropPath(e, p, cause); return; }
        // a reopen in flight is not the hub's stream: both go (the held one would otherwise stay at link)
        if (p) dropPath(e, p, 'cancelled');
        if (streamId) deleteAtLink(e, streamId, e.requestId, cause);
    }

    // ---- the upgrade ----
    // args: req, socket, head, room, deviceId, userId, tab, pid, via, lent, anonymous, workspaceId,
    // resolveLevel() -> this connection's level now, loanUntil() -> the end of its loan (ms) or null
    async function upgrade({ req, socket, head, room, deviceId, userId, tab, pid, via = null, lent = false, anonymous = false, workspaceId = null,
        resolveLevel, loanUntil = () => null }) {
        const q = new URL(req.url, 'http://x').searchParams;
        const asked = q.get('udesk_request');
        const requestId = H.BROWSER_REQUEST_RE.test(asked || '') ? asked : newId('gw');
        const base = { event: 'home.media.viewer', workspace: workspaceId, desktop: room.key, user: userId, tab, request_id: requestId };
        const closeWith = (code, reason, cause, before = null) => {
            log({ ...base, result: 'refused', cause });
            if (gone(socket)) return;
            try {
                wss.handleUpgrade(req, socket, head, (ws) => {
                    if (before) { try { ws.send(before); } catch (err) { /* gone */ } }
                    ws.close(code, reason);
                });
            } catch (err) { socket.destroy(); }
        };
        const word = (w, cause) => closeWith(H.HOME_CLOSE[w], 'home:' + w, cause);
        const session = room.session;
        const isOwner = session.isOwnerUser(userId);
        if (!link || !token || !pass || !deviceId) return word('unavailable', 'link_off');
        if (room.dropped) return word('revoked', 'removed');
        // A guest starts only after presence confirms it, refused before the WebSocket and before any count (r5.1 2.3)
        if (!isOwner) {
            const p = session.participants.get(pid);
            if (!p || !p.online) {
                log({ ...base, result: 'refused', cause: 'no_presence' });
                return socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
            }
        }
        let e = hubs.get(room.key);
        const resume = q.get('udesk_resume') === '1';
        // A resume never opens a new device session (r5.1 6.3 item 9)
        if (resume && !e) return closeWith(1000, 'home:stale', 'resume_no_hub', F_STALE());
        let level = Level.NONE;
        try { level = resolveLevel(); } catch (err) { level = Level.NONE; }
        if (level < Level.VIEW) return closeWith(1000, 'home:removed', 'level');
        if (isOwner && e) {
            const mine = [...e.conns].filter((c) => session.isOwnerUser(c.userId));
            if (mine.length >= OWNER_MAX && !mine.some((c) => c.pid === pid)) return word('busy', 'owner_max');
        }
        // a socket already gone spends nothing (neither the person's rate nor the hub's join count)
        if (gone(socket)) { log({ ...base, result: 'refused', cause: 'socket_gone' }); return; }
        if (!rate.take(userId)) return word('busy', 'user_limit');
        if (e) {
            const t = now();
            e.joins = e.joins.filter((x) => t - x < 60000);
            if (e.joins.length >= joinsPerMinute) return word('busy', 'join_rate');
        }
        // this join's own share: a connection, and a hub's reserve if it opens one
        if (memoryCommitted() + HUB.WATCHER_MAX + (e ? 0 : HUB_RESERVE) > budgetBytes) return word('busy', 'gateway_full');
        if (!e && !(isOwner || lent)) return word('unavailable', 'guest_no_session');
        // a new guest of a hub joins while an owner is online; a member of the hub may come back without one
        if (e && !isOwner && !lent && !e.hub.members.has(pid) && ![...session.participants.values()].some((p) => p.online && session.isOwnerUser(p.userId))) {
            return word('unavailable', 'owner_away');
        }
        if (e) e.joins.push(now());
        // The hub is made only once the WebSocket exists: ws aborts a bad handshake without calling back, and a hub
        // made before would stay with no connection, its sweep and its listeners (review B2)
        try {
            wss.handleUpgrade(req, socket, head, (ws) => attachConn(ws));
        } catch (err) {
            socket.destroy();
        }
        function attachConn(ws) {
            let cur = hubs.get(room.key);
            if (!cur) {
                // still nobody's: only the owner or a lent person opens it (another join may have made it meanwhile)
                if (!(isOwner || lent) || room.dropped) { try { ws.close(H.HOME_CLOSE.unavailable, 'home:unavailable'); } catch (err) { /* gone */ } return; }
                cur = makeHub(room, deviceId, requestId, workspaceId);
                cur.joins.push(now());
            }
            joinHub(cur, ws);
            // a first open only while the hub has never had a path (a hold reopens through the hub's onReopen)
            if (cur.hub.phase === 'idle' && !cur.path && !cur.opening) {
                cur.opening = true;
                openPath(cur, { reopen: false })
                    .catch(() => { log({ ...base, result: 'failed', cause: 'open_error' }); cur.hub.endRoom('open_error'); })
                    .finally(() => { cur.opening = false; });
            }
        }
        function joinHub(cur, ws) {
            // A connection leaves the hub's and the room's lists, and its loan timer stops, the moment it is closed
            // (by the hub or by its socket), not only on the ws close event
            const drop = () => {
                c.loanTimer = clear(c.loanTimer);
                cur.conns.delete(c);
                room.mediaConns.delete(c);
            };
            const sock = {
                id: newId('c'), pid, user: userId, tab, requestId, lent: !!lent, resume, level,
                send: (b) => ws.send(b, { binary: true }),
                close: (code, reason) => { drop(); try { ws.close(code, reason); } catch (err) { /* gone */ } },
                buffered: () => ws.bufferedAmount,
            };
            const c = { sock, pid, userId, via, lent: !!lent, anonymous, resolveLevel, loanTimer: null, h: null };
            if (cur.ended) { sock.close(1000, 'home:ended'); return; }
            cur.conns.add(c);
            room.mediaConns.add(c);
            c.h = cur.hub.addViewer(sock);
            // a loan's exact end re-checks this connection then, not at the next sweep (r5.1 2.2 item 3)
            const until = loanUntil();
            // A timer may fire before the clock reaches `until`: then it is armed again for what is left (as _armIdle)
            const loanTick = () => {
                c.loanTimer = null;
                if (cur.ended || !cur.conns.has(c)) return;
                const left = until - now();
                if (left > 0) { c.loanTimer = later(loanTick, left); return; }
                try { onLoanEnd(); } catch (err) { /* the caller's fault */ }
                recheck(cur);
            };
            if (until) c.loanTimer = later(loanTick, Math.max(0, until - now()));
            ws.on('message', (data) => cur.hub.fromViewer(c.h, Buffer.isBuffer(data) ? data : Buffer.from(data)));
            ws.on('error', () => {});
            ws.on('close', () => {
                drop();
                cur.hub.removeViewer(c.h);
                repoll(cur);
            });
        }
    }
    const F_STALE = () => Buffer.from(require('./public/screen-framing.js').encode('session', 'device', 'state', { state: 'ended', reason: 'stale' }));

    // A permission may have changed for this room (a share's ACL, a kick, a demotion): every connection now
    function recheckRoom(roomKey) { const e = hubs.get(roomKey); if (e) recheck(e); }
    // The room ends (closeRoom, the computer's removal): every connection once, the stream at link once
    async function endRoom(roomKey, cause = 'closed', code = 1000, reason = 'home:ended') {
        const e = hubs.get(roomKey);
        if (!e) return false;
        e.hub.endRoom(cause, code, reason);
        return true;
    }

    // Is this tab on the shared screen (its control rules are the hub's)? A tab with a live media connection is. A tab
    // without one is not, unless it is gone, which only the share session knows: its presence closed and the disconnect
    // timeout passed (gone); then it counts while the room's hub is still live. A media connection alone never decides
    // that a tab is gone: a brief drop leaves it on the old rules (round 7).
    function onSharedScreen(room, pid, gone = false) {
        if ([...room.mediaConns].some((c) => c.pid === pid)) return true;
        return !!gone && hubs.has(room.key);
    }

    return { upgrade, recheckRoom, endRoom, onSharedScreen, hubs: { get: (k) => (hubs.get(k) ? hubs.get(k).hub : undefined), has: (k) => hubs.has(k), get size() { return hubs.size; } }, rate };
}

// How a closed room's shared screen closes (closeRoom's reason): the computer gone is revoked, as home computers
const closeOf = (reason) => (reason === 'removed' || reason === 'deleted' ? { code: 4805, reason: 'home:revoked' } : { code: 1000, reason: 'home:ended' });

module.exports = { createFanoutOpener, closeOf };
