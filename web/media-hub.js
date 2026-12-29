// The media hub of a cloud room: one device session (screen/1) fanned out to several viewer
// connections at the gateway (docs/home/RC-share.md r5.1, phase 1). Pure code: no sockets, no link, no
// timers of its own (they are passed in). It is not wired to /media yet; web/home.js still pipes one
// viewer's raw bytes.
//
// Paths. The hub talks to the device over one path at a time (a link media stream), named by its
// streamId. Everything that comes from a path (bytes, its end, link's answers about its hold) carries
// that id and is ignored once the path is no longer current; every timer is bound to the path or hold
// it was started for. The hub writes its own viewer_hello first on each path: codecs firstCodec then
// the first connection's list, unique, at most 3; session "" on the first path, the device's token on
// a reopen. Then the releases kept from a hold, then the upstream queue.
//
// Connections. Each gets a viewer token of its own (16 random bytes, base64url) in its hello, bound to
// this room, this hub and its pid (user:tab); the device's token never leaves the hub. A connection
// is active once it has its hello; a newer active connection of the same pid replaces the older one
// (1000 home:replaced). The pids that were active are members until the hub ends.
//
// Control (r5.1 2.5, 2.6). The reference is the newest active connection of the editor's pid; with no
// editor and nobody on presence, the oldest active connection of the creator, else of an admin (ownerOf,
// read at each use); with no editor while people are on presence, none; none below EDIT. Input is written
// only for the reference at EDIT or above, checked when it is written. Held keys and buttons come from
// what was written; on a change of reference the old one's queued input is dropped, then its releases
// are written (kept for the next path while the path is down), then the new one's input passes.
//
// Hold (4812). When link holds the session after the device's path went silent, the hub awaits a
// reopen, if it knows the device's token (else it ends). Connections with a token are closed 4812,
// those without 1001. The hub asks link the held path's state every 5 s (with jitter) and ends the hold
// only on a confirmed 404 or a state other than held, or at 60 s; then waiting connections get
// `state ended stale` and 1000. A member back with its token, or with "" a member, the owner or a lent
// person, starts one reopen (onReopen); a failure closes the waiting ones 1001 and the hub keeps
// awaiting. With no connection, a live hub keeps its path for a 10 s grace; a hold cancels the grace;
// a reopen that succeeds with nobody waiting starts it.
//
// Pictures. A chunked picture is collected whole, then sent whole or not at all to each connection. A
// watcher gets a picture only if its socket then holds at most WATCHER_MAX, or it is a key picture and
// the socket is empty. A dropped connection waits for a key picture, asked for once its socket drained.
// It is cut (1001 home:slow) after SLOW_MS behind while the state is live and pictures flow (a gap of
// 1 s or more is not counted) and at least SLOW_DROPS drops.
//
// Logged: ids and counters only, never a frame, a key, a position, clipboard text or a token (N7).
const crypto = require('crypto');
const F = require('./public/screen-framing.js');
const { Level } = require('./permissions');

const FRAME_HDR = 5;
const CHUNK_HDR = FRAME_HDR + 1;
const LOGICAL_MAX = FRAME_HDR + F.MAX_LOGICAL;
const PIECES_MAX = Math.ceil(LOGICAL_MAX / F.PIECE_MAX);
const LIMITS = {
    WATCHER_MAX: 1024 * 1024,         // a watcher's socket may hold this much after a picture
    VIEWER_LOW: 128 * 1024,           // a waiting connection asks for a key picture at or below this
    MEDIA_BUFFER_MAX: 4 * 1024 * 1024, // the reference's socket above this: the caller pauses the device read
    SLOW_MS: 30 * 1000,
    SLOW_DROPS: 30,
    FLOW_GAP_MS: 1000,                // a gap this long between pictures is not counted as flowing
    KEY_GAP_MS: 1500,                 // at most one want keyframe per 1.5 s (the device's own gap is 1 s)
    KEY_POLL_MS: 250,
    HELLO_MS: 5000,                   // a connection's viewer_hello within this, else 4806
    BEFORE_ACTIVE_MAX: 16,            // messages from a connection before it is active, then 4400
    QUEUE_MAX: 256 * 1024,            // upstream queue bytes; past it the reference is cut 1001
    ACK_QUEUE_MAX: 4096,
    HELD_MAX: 256,
    GRACE_MS: 10 * 1000,              // the last connection left a live hub: its path stays this long
    HOLD_POLL_MS: 5000,
    HOLD_JITTER_MS: 1000,
    HOLD_MAX_MS: 60 * 1000,
    PICTURE_MAX: (LOGICAL_MAX + PIECES_MAX * CHUNK_HDR) + LOGICAL_MAX + F.MAX_FRAME,
};
const CLOSE = { normal: 1000, away: 1001, violation: 4400, timeout: 4806, reconnect: 4812 };
const INPUT = new Set(['pointer', 'key', 'clipboard']);
const CODE_CHUNK = 0x30;
const vEncode = (name, fields) => F.encode('session', 'viewer', name, fields);
const dEncode = (name, fields) => F.encode('session', 'device', name, fields);
const popcount = (n) => { let c = 0; for (; n; n &= n - 1) c++; return c; };
const newToken = () => crypto.randomBytes(16).toString('base64url');
const sameToken = (a, b) => {
    const x = Buffer.from(String(a));
    const y = Buffer.from(String(b));
    return x.length === y.length && crypto.timingSafeEqual(x, y);
};

// opts:
//   roomKey, hubId: what a viewer token is bound to (with the pid)
//   levelOf(sock): the connection's own level now (permissions.js Level); none given: no input, no clipboard
//   onEnd(cause, streamId): once ('ended', 'violation', 'link_gone', 'held_expired', 'left', or endRoom's)
//   onReopen(): start one reopen; answer with openPath(newId, send) or reopenFailed(word)
//   askHoldState(streamId): ask link the held path's state; answer with holdAnswer(streamId, answer)
//   onControllerActivity(sock): each pointer or key written (presence records the editor as active)
//   ownerOf(sock): 'creator' | 'admin' | null, read at each use, never snapshotted (r5.1 2.6:
//     room.session.isOwnerUser); none given: nobody is an owner
//   presenceActive(): someone is on presence (then no editor means no reference, r5.1 2.5)
//   mayReadClipboard(sock, isReference): default the owner's connections and the reference
//   firstCodec (default 'vp8'), log(event), now(), setTimeoutFn / clearTimeoutFn, random()
// sock (a connection): { id, pid, user, tab, requestId, lent, resume, send(bytes), close(code, reason), buffered() }
// send of a path: (bytes) -> false when the pass-through is full (the hub queues until deviceDrained)
function createMediaHub({
    roomKey = null, hubId = null, levelOf = () => Level.NONE, onEnd = () => {}, onReopen = () => {}, askHoldState = () => {},
    ownerOf = () => null, presenceActive = () => false,
    onControllerActivity = () => {}, mayReadClipboard = null, firstCodec = 'vp8',
    log = () => {}, now = Date.now, setTimeoutFn = setTimeout, clearTimeoutFn = clearTimeout, random = Math.random,
} = {}) {
    if (firstCodec && !F.CODECS.includes(firstCodec)) throw new Error('unknown codec');
    const conns = [];                // in arrival order
    const members = new Set();       // pids that were active on this hub
    const tokens = new Map();        // pid -> viewer token
    let phase = 'idle';              // idle (no path yet) | live | awaiting | ended
    let path = null;                 // { id, send, reopen, helloWritten, congested, splitter, decoder, chunks, chunkBytes }
    let hold = null;                 // { streamId, since, poll, cap }
    let reopening = false;
    let editor = null;
    let reference = null;
    let deviceToken = null;
    let offer = null;                // the codecs of the hub's viewer_hello
    let hello = null;                // the current path's hello: { fields, codec, width, height }
    let stateFrame = null;
    let lastState = '';
    let size = null;
    let queue = [];                  // [{frame, from, msg}] while the path is not writable
    let queueBytes = 0;
    let keptReleases = [];           // releases written first on the next path
    let pictures = 0;
    let devBytes = 0;
    let lastPictureAt = 0;
    let lastWant = -Infinity;
    let helloAt = -Infinity;
    let keyTimer = null;
    let graceTimer = null;
    let ackSent = 0;

    const streamId = () => (path ? path.id : hold ? hold.streamId : null);
    const viewerEv = (h, result, extra = {}) => ({ event: 'home.media.viewer', result, viewer: h.sock.id, user: h.sock.user, tab: h.sock.tab, request_id: h.sock.requestId, stream: streamId(), ...extra });
    const counters = (h) => ({ sent: h.sent, dropped: h.dropped, keys_asked: h.keysAsked, input_dropped: h.inputDropped, ms: now() - h.joinedAt });
    const levelNow = (h) => { try { return levelOf(h.sock); } catch (e) { return Level.NONE; } };
    const active = () => conns.filter((h) => h.state === 'active');
    const clear = (t) => { if (t) clearTimeoutFn(t); return null; };
    const safe = (fn) => { try { fn(); } catch (e) { /* a hook's fault */ } };
    // One frame to one viewer. A send that throws closes only that connection (1001: the browser retries);
    // -> false then, so the caller stops sending to it and goes on with the others.
    function sendTo(h, frame) {
        if (h.state === 'closed') return false;
        try { h.sock.send(frame); return true; } catch (e) {
            closeConn(h, CLOSE.away, 'home:retry', 'left', { cause: 'send_failed' });
            return false;
        }
    }
    const ownerKind = (h) => { try { return ownerOf(h.sock) || null; } catch (e) { return null; } };
    const onPresence = () => { try { return !!presenceActive(); } catch (e) { return false; } };
    const readsClipboard = (h) => {
        try { return mayReadClipboard ? !!mayReadClipboard(h.sock, h === reference) : ownerKind(h) !== null || h === reference; } catch (e) { return false; }
    };

    // ---- writing to the device ----
    const writable = () => !!path && path.helloWritten && !path.congested;
    function applyHeld(h, msg) {
        if (!h || !msg) return;
        if (msg.name === 'key') {
            if (!msg.fields.down) h.held.delete(msg.fields.keysym);
            else if (h.held.size < LIMITS.HELD_MAX) h.held.add(msg.fields.keysym);
        } else if (msg.name === 'pointer') {
            h.pointer = { x: msg.fields.x, y: msg.fields.y, buttons: msg.fields.buttons };
        }
    }
    // A connection that declared its grant of control (ping c<epoch>, round 7) writes only under the current grant: a
    // late input (a release) sent under an earlier grant is dropped; the hub released that grant itself. A connection
    // that never declared one (an older page) is written as before.
    // stamp: the grant the input was sent under, the connection's declared epoch when it arrived (queued input carries it,
    // so a declaration that comes after it cannot let it through at the flush: round 8)
    const epochOK = (stamp) => stamp === undefined || grantEpoch === undefined || stamp === grantEpoch;
    function mayWrite(h, stamp = h && h.epoch) {
        return !!h && h.state === 'active' && h === reference && levelNow(h) >= Level.EDIT && epochOK(stamp);
    }
    // Writes one frame now. Input is checked here, at the moment of writing (r5.1 2.4).
    function write(frame, from, msg, release, stamp = from ? from.epoch : undefined) {
        const input = !release && msg && INPUT.has(msg.name);
        if (input && !mayWrite(from, stamp)) { from.inputDropped++; return; }
        if (path.send(frame) === false) path.congested = true;
        applyHeld(from, msg);
        // presence counts pointer and key as activity, as the Guacamole path does (server.js:3184); not clipboard
        if (input && msg.name !== 'clipboard') safe(() => onControllerActivity(from.sock));
    }
    function toDevice(frame, from = null, msg = null) {
        if (phase === 'ended') return;
        if (writable() && !queue.length) { write(frame, from, msg, false); return; }
        // Nothing more is queued once the queue is full: a viewer's message cuts its sender (the reference,
        // r5.1 9.2), the hub's own message is dropped. A want already waiting serves a second one.
        if (queueBytes >= LIMITS.QUEUE_MAX) {
            if (from) closeConn(from, CLOSE.away, 'home:slow', 'slow', { cause: 'queue_full' });
            return;
        }
        if (msg && msg.name === 'want' && queue.some((e) => e.msg && e.msg.name === 'want')) return;
        queue.push({ frame, from, msg, stamp: from ? from.epoch : undefined });
        queueBytes += frame.length;
    }
    function flush() {
        while (writable() && queue.length) {
            const e = queue.shift();
            queueBytes -= e.frame.length;
            write(e.frame, e.from, e.msg, false, e.stamp);
        }
    }
    // The hub's own viewer_hello, then the releases kept from a hold, then the queue
    function startPath() {
        if (!path || path.helloWritten || !offer) return;
        const session = path.reopen ? deviceToken : '';
        if (path.send(vEncode('viewer_hello', { protocol: 1, codecs: offer, session })) === false) path.congested = true;
        path.helloWritten = true;
        const kept = keptReleases;
        keptReleases = [];
        for (const r of kept) write(r.frame, r.from, r.msg, true);
        flush();
    }
    function deviceDrained(id) {
        if (!path || path.id !== id) return;
        path.congested = false;
        flush();
    }

    // ---- control ----
    function releaseFrames(h) {
        const out = [];
        for (const k of h.held) {
            const fields = { keysym: k, down: false };
            out.push({ frame: vEncode('key', fields), from: h, msg: { name: 'key', fields } });
        }
        if (h.pointer && h.pointer.buttons) {
            const fields = { x: h.pointer.x, y: h.pointer.y, buttons: 0, wheel: 0 };
            out.push({ frame: vEncode('pointer', fields), from: h, msg: { name: 'pointer', fields } });
        }
        return out;
    }
    // A reference that loses control: its queued input goes, then its releases are written (or kept)
    function release(h) {
        const before = queue.length;
        queue = queue.filter((e) => !(e.from === h && e.msg && (INPUT.has(e.msg.name) || e.msg.name === 'pong')));
        if (queue.length !== before) queueBytes = queue.reduce((n, e) => n + e.frame.length, 0);
        const rel = releaseFrames(h);
        const counts = { keys_released: h.held.size, buttons_released: h.pointer ? popcount(h.pointer.buttons) : 0 };
        const waited = !(path && path.helloWritten);
        for (const r of rel) {
            if (waited) keptReleases.push(r);
            else write(r.frame, r.from, r.msg, true); // releases go before anything still queued
        }
        return { ...counts, waited };
    }
    function computeReference() {
        const act = active();
        let r = null;
        if (editor !== null) r = act.filter((h) => h.sock.pid === editor).at(-1) || null;
        else if (!onPresence()) r = act.find((h) => ownerKind(h) === 'creator') || act.find((h) => ownerKind(h) === 'admin') || null;
        if (r && levelNow(r) < Level.EDIT) r = null;
        return r;
    }
    function recompute() {
        if (phase === 'ended') return;
        const r = computeReference();
        if (r === reference) return;
        const old = reference;
        const counts = old ? release(old) : { keys_released: 0, buttons_released: 0, waited: false };
        reference = r;
        log({ event: 'home.media.control', stream: streamId(), from: old ? old.sock.id : null, to: r ? r.sock.id : null, ...counts });
        flush();
    }
    // epoch: the share session's number of this grant of control (round 7), or undefined (no epochs)
    let grantEpoch;
    function setEditor(pid, epoch) { editor = pid == null ? null : pid; grantEpoch = epoch; recompute(); }
    // Below VIEW a connection is closed 1000 home:removed (r5.1 2.2); its pid is no longer a member
    function removed(h) {
        const pid = h.sock.pid;
        closeConn(h, CLOSE.normal, 'home:removed', 'removed');
        if (!conns.some((o) => o.sock.pid === pid)) { members.delete(pid); tokens.delete(pid); }
    }
    const revoked = (h) => levelNow(h) < Level.VIEW;
    // A permission may have changed: every connection in every state is re-checked, then the reference
    function recheck() {
        if (phase === 'ended') return;
        for (const h of conns.slice()) {
            if (phase === 'ended') return; // a close callback ended the hub
            if (h.state !== 'closed' && revoked(h)) removed(h);
        }
        recompute();
    }

    // ---- key pictures ----
    function keyCheck() {
        keyTimer = clear(keyTimer);
        if (phase !== 'live' || !path || !hello || lastState !== 'live') return;
        const need = active().filter((h) => h.needKey);
        if (!need.length) return;
        const ready = need.filter((h) => h.sock.buffered() <= LIMITS.VIEWER_LOW);
        let wait = LIMITS.KEY_POLL_MS;
        if (ready.length) {
            const since = now() - (pictures === 0 ? Math.max(lastWant, helloAt) : lastWant);
            if (since >= LIMITS.KEY_GAP_MS) {
                const w = size || { max_width: hello.width, max_height: hello.height };
                const fields = { max_width: w.max_width, max_height: w.max_height, keyframe: true };
                toDevice(vEncode('want', fields), null, { name: 'want', fields });
                lastWant = now();
                for (const h of ready) h.keysAsked++;
                wait = LIMITS.KEY_GAP_MS;
            } else wait = LIMITS.KEY_GAP_MS - since;
        }
        keyTimer = setTimeoutFn(keyCheck, wait);
    }

    // ---- connections ----
    function addViewer(sock) {
        const h = {
            sock, state: 'waiting', helloIn: false, codecs: [], token: null, held: new Set(), pointer: null,
            needKey: true, acks: [], bytes: 0, behindMs: 0, behindDrops: 0, before: 0,
            sent: 0, dropped: 0, keysAsked: 0, inputDropped: 0, joinedAt: now(), helloTimer: null,
        };
        if (phase === 'ended') { safe(() => sock.close(CLOSE.normal, 'home:ended')); h.state = 'closed'; return h; }
        conns.push(h);
        graceTimer = clear(graceTimer);
        h.helloTimer = setTimeoutFn(() => { if (h.state === 'waiting' && !h.helloIn) closeConn(h, CLOSE.timeout, 'home:timeout', 'refused', { cause: 'no_hello' }); }, LIMITS.HELLO_MS);
        log(viewerEv(h, 'joined'));
        return h;
    }
    function stale(h) {
        safe(() => h.sock.send(dEncode('state', { state: 'ended', reason: 'stale' })));
        closeConn(h, CLOSE.normal, 'home:stale', 'refused', { cause: 'stale' });
    }
    function mayReopen(h) {
        return !!h.token || members.has(h.sock.pid) || ownerKind(h) !== null || !!h.sock.lent;
    }
    function viewerHello(h, msg) {
        h.helloIn = true;
        h.helloTimer = clear(h.helloTimer);
        h.codecs = msg.fields.codecs.split(',');
        const session = msg.fields.session;
        if (session !== '' || h.sock.resume) {
            const mine = tokens.get(h.sock.pid);
            if (!h.sock.resume || session === '' || !mine || !sameToken(mine, session)) return stale(h);
            h.token = mine;
        }
        if (revoked(h)) return removed(h); // before it can set the offer or start the path
        if (!offer) {
            offer = [...new Set([...(firstCodec ? [firstCodec] : []), ...h.codecs])].slice(0, 3).join(',');
            startPath();
        }
        if (phase === 'awaiting') {
            if (!reopening && mayReopen(h)) { reopening = true; log(viewerEv(h, 'reopen')); safe(() => onReopen()); }
            return;
        }
        if (hello) activate(h);
    }
    // The connection gets the hello (with its own token) and the state, and is active
    function activate(h) {
        if (revoked(h)) return removed(h);
        if (!h.codecs.includes(hello.codec)) {
            safe(() => h.sock.send(dEncode('state', { state: 'ended', reason: 'error' })));
            closeConn(h, CLOSE.violation, 'home:codec', 'refused', { cause: 'codec' });
            return;
        }
        const pid = h.sock.pid;
        // A resume's token may have been replaced meanwhile by a fresh join of the same pid: it is stale then
        if (h.token && !sameToken(h.token, tokens.get(pid) || '')) return stale(h);
        // The token is committed only once the hello and the state went out: a failed send leaves the pid's
        // current token (an earlier tab's) as it was
        const token = h.token || newToken();
        if (!sendTo(h, dEncode('hello', { ...hello.fields, session: token }))) return;
        if (stateFrame && !sendTo(h, stateFrame)) return;
        h.token = token;
        tokens.set(pid, token);
        h.state = 'active';
        h.needKey = true;
        members.add(pid);
        log(viewerEv(h, h.sock.resume ? 'resumed' : 'active'));
        for (const o of conns.slice()) if (o !== h && o.sock.pid === pid && o.state === 'active') closeConn(o, CLOSE.normal, 'home:replaced', 'replaced');
        recompute();
        keyCheck();
    }
    // The connection leaves the registry first (closed, out of conns, logged once); only then does its socket
    // close, whose callback may re-enter the hub (removeViewer, endRoom, recheck) and find it already gone.
    function detach(h, result, extra) {
        h.state = 'closed';
        h.helloTimer = clear(h.helloTimer);
        const i = conns.indexOf(h);
        if (i >= 0) conns.splice(i, 1);
        log(viewerEv(h, result, { ...counters(h), ...extra }));
    }
    function closeConn(h, code, reason, result, extra) {
        if (!h || h.state === 'closed') return;
        detach(h, result, extra);
        safe(() => h.sock.close(code, reason));
        gone(h);
    }
    function removeViewer(h, result = 'left', extra = {}) {
        if (!h || h.state === 'closed') return;
        detach(h, result, extra);
        gone(h);
    }
    // After a connection left: the reference and the grace, unless the hub has ended
    function gone(h) {
        if (phase === 'ended') return; // end() is closing everyone: no handover, no grace
        if (h === reference) recompute();
        if (conns.length === 0) {
            if (phase === 'live') graceTimer = clear(graceTimer) || setTimeoutFn(() => end('left'), LIMITS.GRACE_MS);
            else if (phase === 'idle') end('left');
            // awaiting: the hold decides (r5.1 4.4)
        }
    }

    // ---- paths ----
    function openPath(id, send) {
        if (phase === 'ended' || phase === 'live') return false; // one path at a time; a new one comes only after a hold
        if (phase === 'awaiting') {
            hold.poll = clear(hold.poll);
            hold.cap = clear(hold.cap);
            hold = null;
            reopening = false;
        }
        const reopen = phase === 'awaiting' || !!deviceToken;
        path = { id, send, reopen, helloWritten: false, congested: false, splitter: new F.Splitter(), decoder: new F.Decoder('session', 'device'), chunks: [], chunkBytes: 0 };
        phase = 'live';
        hello = null;
        stateFrame = null;
        lastState = '';
        pictures = 0;
        devBytes = 0;
        ackSent = 0;
        lastWant = -Infinity;
        helloAt = -Infinity;
        for (const h of conns) h.acks = [];
        log({ event: 'home.media', result: reopen ? 'reopened' : 'opened', stream: id });
        startPath();
        // fourth review S3 (r5.1 6.3): a reopen that succeeds with nobody waiting starts the grace
        if (conns.length === 0) graceTimer = clear(graceTimer) || setTimeoutFn(() => end('left'), LIMITS.GRACE_MS);
        return true;
    }
    function reopenFailed(word) {
        if (phase !== 'awaiting' || !reopening) return;
        reopening = false;
        log({ event: 'home.media', result: 'failed', stream: streamId(), cause: String(word || 'error').slice(0, 40) });
        for (const h of conns.slice()) closeConn(h, CLOSE.away, 'home:retry', 'left', { cause: 'reopen_failed' });
    }
    // Link's end of the current path. held: link holds the session (the device's path went silent).
    function linkGone(id, { held = false } = {}) {
        if (phase !== 'live' || !path || path.id !== id) return;
        // fourth review S1 (r5.1 6.3): never await a reopen without the device's token
        // (the browser retries a 1001 as after a dropped network and joins anew)
        if (held && !deviceToken) { end('held_no_token', CLOSE.away, 'home:retry'); return; }
        if (!held) { end('link_gone'); return; }
        enterHold();
    }
    function enterHold() {
        const id = path.id;
        phase = 'awaiting';
        graceTimer = clear(graceTimer); // fourth review S3
        keyTimer = clear(keyTimer);
        // the reference's releases are kept for the next path
        if (reference) {
            const old = reference;
            path = null;
            const counts = release(old);
            reference = null;
            log({ event: 'home.media.control', stream: id, from: old.sock.id, to: null, ...counts });
        }
        path = null;
        queue = [];
        queueBytes = 0;
        hello = null;
        stateFrame = null;
        hold = { streamId: id, since: now(), poll: null, cap: null };
        const myHold = hold;
        log({ event: 'home.media', result: 'held', stream: id });
        for (const h of conns.slice()) {
            if (h.token) closeConn(h, CLOSE.reconnect, 'home:reconnect', 'held');
            else closeConn(h, CLOSE.away, 'home:retry', 'held');
        }
        if (hold !== myHold) return; // a close ended the hub meanwhile: no timers for a dead hold
        const poll = () => {
            if (hold !== myHold) return;
            safe(() => askHoldState(myHold.streamId));
            if (hold !== myHold) return; // the answer (or a hook) ended the hold meanwhile
            myHold.poll = setTimeoutFn(poll, LIMITS.HOLD_POLL_MS + Math.floor(random() * LIMITS.HOLD_JITTER_MS));
        };
        myHold.poll = setTimeoutFn(poll, LIMITS.HOLD_POLL_MS + Math.floor(random() * LIMITS.HOLD_JITTER_MS));
        myHold.cap = setTimeoutFn(() => { if (hold === myHold) endHold('cap'); }, LIMITS.HOLD_MAX_MS);
    }
    // Link's answer about a held path: {status: 404}, {state}, or {error}. Only a confirmed end ends the hold.
    function holdAnswer(id, answer = {}) {
        if (phase !== 'awaiting' || !hold || hold.streamId !== id) return;
        if (answer.status === 404 || (typeof answer.state === 'string' && answer.state !== 'held')) endHold('link');
    }
    // fourth review S2 (r5.1 6.3): the waiting connections hear `stale` first, so a browser retrying 4812 stops
    function endHold(cause) {
        log({ event: 'home.media', result: 'held_expired', stream: streamId(), cause });
        const stale = dEncode('state', { state: 'ended', reason: 'stale' });
        for (const h of conns.slice()) safe(() => h.sock.send(stale));
        end('held_expired');
    }

    // ---- device to viewers ----
    function picture(msg, frames) {
        const t = now();
        const len = msg.payload.length;
        const raw = frames.reduce((n, f) => n + f.length, 0);
        const gap = pictures === 0 ? 0 : t - lastPictureAt;
        const flowing = lastState === 'live' && gap < LIMITS.FLOW_GAP_MS;
        pictures++;
        lastPictureAt = t;
        devBytes += len;
        const key = msg.fields.key;
        for (const h of active()) {
            if (h.state !== 'active') continue; // closed during this fan-out
            const isRef = h === reference;
            const b = h.sock.buffered();
            const full = !isRef && !(b + raw <= LIMITS.WATCHER_MAX || (key && b === 0));
            if ((h.needKey && !key) || full) {
                if (full) h.needKey = true;
                h.dropped++;
                pushAck(h, { dev: devBytes, dropped: true });
                if (!isRef && b > LIMITS.VIEWER_LOW) {
                    if (flowing) h.behindMs += gap;
                    h.behindDrops++;
                    if (h.behindMs >= LIMITS.SLOW_MS && h.behindDrops >= LIMITS.SLOW_DROPS) closeConn(h, CLOSE.away, 'home:slow', 'slow');
                }
                continue;
            }
            if (!frames.every((f) => sendTo(h, f))) continue;
            h.sent++;
            h.bytes += len;
            h.behindMs = 0;
            h.behindDrops = 0;
            if (key) h.needKey = false;
            pushAck(h, { dev: devBytes, view: h.bytes });
        }
        if (!keyTimer && active().some((h) => h.needKey)) keyCheck();
    }
    function deviceMsg(msg, frames) {
        const f = frames[0];
        switch (msg.name) {
            case 'hello':
                deviceToken = msg.fields.session;
                hello = { fields: msg.fields, codec: msg.fields.codec, width: msg.fields.width, height: msg.fields.height };
                // The device starts a session (and a join) with a key picture: until a first picture comes, the hello
                // counts as an ask, so the first want goes one gap later (the device may swallow that key picture
                // inside its KeyframeGap, and then nothing else would ask)
                helloAt = now();
                for (const h of conns.slice()) if (h.state === 'waiting' && h.helloIn) activate(h);
                return;
            case 'state': {
                const was = lastState;
                lastState = msg.fields.state;
                if (msg.fields.state === 'ended') {
                    for (const h of conns.slice()) safe(() => h.sock.send(f));
                    end('ended');
                    return;
                }
                stateFrame = f;
                for (const h of active()) sendTo(h, f);
                if (lastState === 'live' && was !== 'live' && was !== '') lastWant = -Infinity; // live again: ask at once
                keyCheck();
                return;
            }
            case 'video':
                picture(msg, frames);
                return;
            case 'clipboard':
                for (const h of active()) if (h.state === 'active' && levelNow(h) >= Level.VIEW && readsClipboard(h)) sendTo(h, f);
                return;
            case 'ping':
            case 'stats':
                for (const h of active()) sendTo(h, f);
                return;
            default: // pong, path, signal: dropped
        }
    }
    function fromDevice(id, bytes) {
        if (phase !== 'live' || !path || path.id !== id) return;
        const p = path;
        let frames;
        let err = null;
        try { frames = p.splitter.push(bytes); } catch (e) { frames = e.frames || []; err = e; }
        for (const f of frames) {
            if (path !== p) return;
            let msg;
            try { msg = p.decoder.push(f); } catch (e) { return deviceViolation(e); }
            if (f[0] === CODE_CHUNK) { p.chunks.push(f); p.chunkBytes += f.length; }
            if (!msg) continue;
            const whole = p.chunks.length ? p.chunks : [f];
            p.chunks = [];
            p.chunkBytes = 0;
            deviceMsg(msg, whole);
        }
        if (err && path === p) deviceViolation(err);
    }
    function deviceViolation(e) {
        log({ event: 'screen.violation', role: 'device', stream: streamId(), word: e.word || 'error' });
        end('violation', CLOSE.violation, 'home:violation');
    }
    // The hub ends once. Its state goes first (ended, no path, no hold, no reference, no timers), so the
    // closes below cannot re-enter, hand control over or write to the dead path. Then every connection left
    // is closed once (removal: 4805; a device violation: 4400; otherwise 1000 home:ended).
    function end(cause, code = CLOSE.normal, reason = 'home:ended') {
        if (phase === 'ended') return;
        const id = streamId();
        phase = 'ended';
        keyTimer = clear(keyTimer);
        graceTimer = clear(graceTimer);
        if (hold) { hold.poll = clear(hold.poll); hold.cap = clear(hold.cap); hold = null; }
        if (path) { path.chunks = []; path.chunkBytes = 0; }
        path = null;
        reference = null;
        reopening = false;
        queue = [];
        queueBytes = 0;
        keptReleases = [];
        tokens.clear();
        members.clear();
        for (const h of conns.slice()) closeConn(h, code, reason, 'ended', { cause, stream: id });
        log({ event: 'home.media', result: 'ended', stream: id, cause });
        safe(() => onEnd(cause, id));
    }

    // ---- acks ----
    function pushAck(h, e) {
        h.acks.push(e);
        if (h.acks.length > LIMITS.ACK_QUEUE_MAX) h.acks.shift();
    }
    function finished(h, r) {
        let out = -1;
        while (h.acks.length && (h.acks[0].dropped || h.acks[0].view <= r)) out = h.acks.shift().dev;
        return out;
    }

    // ---- viewers to device ----
    function viewerMsg(h, msg, f) {
        if (msg.name === 'viewer_hello') return viewerHello(h, msg);
        if (h.state !== 'active') {
            if (++h.before > LIMITS.BEFORE_ACTIVE_MAX) viewerViolation(h, { word: 'limit' });
            return;
        }
        // the page's declaration of the grant it holds (ping c<epoch>; consumed here, never forwarded)
        if (msg.name === 'ping') {
            const m = /^c([0-9]{1,15})$/.exec(msg.fields.id);
            if (m) h.epoch = Number(m[1]);
            return;
        }
        const isRef = h === reference;
        switch (msg.name) {
            case 'pointer':
            case 'key':
            case 'clipboard':
                if (!isRef) { h.inputDropped++; return; }
                toDevice(f, h, msg);
                return;
            case 'want':
                if (isRef) size = { max_width: msg.fields.max_width, max_height: msg.fields.max_height };
                if (msg.fields.keyframe) { h.needKey = true; keyCheck(); }
                return;
            case 'stats': {
                const r = finished(h, msg.fields.bytes_relay);
                if (!isRef || r <= ackSent) return;
                ackSent = r;
                toDevice(vEncode('stats', { frames: msg.fields.frames, dropped: msg.fields.dropped, bytes_relay: r, bytes_direct: 0 }), h, msg);
                return;
            }
            case 'pong':
                if (isRef) toDevice(f, h, msg);
                return;
            default: // path, signal, ping: dropped
        }
    }
    function fromViewer(h, bytes) {
        if (phase === 'ended' || h.state === 'closed') return;
        let frames;
        let err = null;
        try { frames = h.splitter.push(bytes); } catch (e) { frames = e.frames || []; err = e; }
        for (const f of frames) {
            if (h.state === 'closed') return;
            let msg;
            try { msg = h.decoder.push(f); } catch (e) { return viewerViolation(h, e); }
            if (msg) viewerMsg(h, msg, f);
        }
        if (err && h.state !== 'closed') viewerViolation(h, err);
    }
    function viewerViolation(h, e) {
        log({ event: 'screen.violation', role: 'viewer', viewer: h.sock.id, stream: streamId(), word: e.word || 'error' });
        closeConn(h, CLOSE.violation, 'home:violation', 'violation');
    }
    // A connection is given its own splitter and decoder when it is added
    const add = (sock) => { const h = addViewer(sock); h.splitter = new F.Splitter(); h.decoder = new F.Decoder('session', 'viewer'); return h; };

    return {
        openPath, fromDevice, linkGone, holdAnswer, reopenFailed, deviceDrained,
        addViewer: add, fromViewer, removeViewer, setEditor,
        recheck,
        endRoom: (cause, code = CLOSE.normal, reason = 'home:ended') => end(cause, code, reason),
        isCurrent: (id) => !!path && path.id === id,
        shouldPause: () => !!reference && reference.sock.buffered() > LIMITS.MEDIA_BUFFER_MAX,
        // The reference stayed over the bound too long (the caller's 15 s rule, r5.1 5.3): it is cut 1001 and
        // released like any reference that closes. -> whether there was one
        cutReference: () => {
            if (!reference) return false;
            closeConn(reference, CLOSE.away, 'home:slow', 'slow', { cause: 'paused' });
            return true;
        },
        // the current path's device hello has come (the caller's 10 s wait for the first hello, r5.1 9.2)
        get hasHello() { return !!hello; },
        memory: () => (path ? path.chunkBytes + (path.decoder.whole ? path.decoder.whole.length : path.decoder.head ? path.decoder.head.length : 0) + (path.splitter.cur ? path.splitter.cur.length : 0) : 0),
        viewerMemory: (h) => (h.state === 'closed' ? 0 : h.splitter.cur ? h.splitter.cur.length : h.splitter.hdrHave),
        get phase() { return phase; },
        get reference() { return reference; },
        get members() { return new Set(members); },
        tokenFor: (pid) => tokens.get(pid) || null, // tests and the wiring's resume check; never logged
        // the share session removed this pid (kick, revoked share, gone): it is no member and its token is void
        forget: (pid) => { members.delete(pid); tokens.delete(pid); },
        roomKey, hubId,
    };
}

module.exports = { createMediaHub, LIMITS, CLOSE };
