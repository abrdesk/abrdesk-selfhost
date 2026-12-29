// The screen/1 viewer in the browser (R4, D1; docs/home/SCREEN-PROTOCOL.md; docs/home/R4-viewer.md,
// docs/home/D1-direct.md). It opens the media endpoint (the relay), sends viewer_hello with the codecs
// this browser can decode, splits and checks the device's frames (screen-framing.js), decodes video
// with WebCodecs onto a canvas, and sends pointer, wheel, keys, typed text and clipboard text
// (screen-input.js). When the device and this browser reach each other directly, the picture moves to
// a WebRTC data channel (screen-direct.js rules): the relay is then closed by the gateway, and the
// lease is kept with keep calls. When the direct path fails, the viewer joins its session again on a
// new relay with the session token (udesk_resume=1), without a reload.
//
// Page use:  var v = ScreenViewer.start({ url, stage, status, keep, reopen, pathEl })
//   url:     the media endpoint (WebSocket, ws:// or wss://); the gateway's route is R3's
//   stage:   the element the picture is drawn in (its size is the room)
//   status:  an element that shows the state in plain words
//   keep:    { url, desktop }: the keep route and the computer's id (the lease on the direct path)
//   reopen:  (resume) => Promise<url>: a new media URL, with a new token, for the fallback
//   pathEl:  (optional) an element that shows "Direct" or "Via server"
//   os:      (optional) the computer's system ('macos', ...): the words say what to switch on
//   takeBack: (optional) called when the person taps "Take it back" after 4808; default: reload the page
// v.stats() -> { frames, dropped, state, path }; v.close() ends the viewer and releases input.
//
// The pure parts (codec detection, words, rules) need no browser and are tested in
// web/test/screen-viewer-support.test.js and web/test/screen-direct.test.js; the browser wiring is
// tested in web/test/e2e (own-screen.e2e.mjs, screen-viewer.e2e.mjs).
(function () {
'use strict';

const dep = typeof module !== 'undefined' && module.exports
    ? { F: require('./screen-framing.js'), I: require('./screen-input.js'), D: require('./screen-direct.js'), T: require('./screen-touch.js') }
    : { F: (typeof window !== 'undefined' ? window : globalThis).ScreenFraming, I: (typeof window !== 'undefined' ? window : globalThis).ScreenInput, D: (typeof window !== 'undefined' ? window : globalThis).ScreenDirect, T: (typeof window !== 'undefined' ? window : globalThis).ScreenTouch };
const F = dep.F;
const I = dep.I;
const D = dep.D;
const T = dep.T;

// Codec strings in this viewer's order of preference (SCREEN-PROTOCOL 2.2): H.264 High first
const CODECS = ['avc1.640028', 'avc1.42E01F', 'vp8'];
const KEYFRAME_GAP_MS = 1000;   // at most one key frame request a second (open question 9)
const DIRECT_WAIT_MS = 15000;   // the data channel must open within this, else the relay stays
const RECONNECT_WAIT_MS = 10000; // a fallback relay must join within this, else the session is over
const RESUME_HOLD_MS = 45000;   // link and the device hold the session this long after the computer's path went silent (4812)
const TOUCH_MODE_KEY = 'abrdesk.touchMode';
const KEEP_EVERY_MS = 20000;    // the lease is 60 s; the gateway refreshes every 20 s (SCREEN-PROTOCOL 7.7)

// The codecs this browser can decode, in CODECS order. decoderClass is VideoDecoder (or undefined).
async function supportedCodecs(decoderClass) {
    const out = [];
    if (!decoderClass || typeof decoderClass.isConfigSupported !== 'function') return out;
    for (const codec of CODECS) {
        try {
            const r = await decoderClass.isConfigSupported({ codec });
            if (r && r.supported) out.push(codec);
        } catch (e) { /* a codec the browser cannot even check is not offered */ }
    }
    return out;
}

// N8: the plain message when this browser cannot show the screen, else null
function supportWords({ hasDecoder, codecs }) {
    if (!hasDecoder) return "This browser cannot show this computer's screen: it has no video decoder (WebCodecs). Try a current Chrome, Edge, Firefox or Safari.";
    if (!codecs || codecs.length === 0) return "This browser cannot show this computer's screen: it has no codec for it that this page can play.";
    return null;
}

// The viewer checks the codec the device chose against the list it offered (SCREEN-PROTOCOL 2.2)
const deviceChoiceOK = (choice, offered) => Array.isArray(offered) && offered.includes(choice);

// The state words of the page (plain English; web/test/screen-viewer-support.test.js)
const ENDED_WORDS = {
    user_ended: 'The person at the computer ended the session.',
    left: 'You left the session.',
    swept: 'The server closed the session.',
    removed: 'This computer was removed from your account.',
    revoked: 'This computer was disconnected from your account.',
    time_limit: 'The session reached its time limit.',
    error: 'The session ended because of an error.',
    no_helper: "The screen helper is not running on the computer.",
    denied: 'The person at the computer did not allow the screen.',
    stale: 'The session is out of date. Start it again.',
};
// A Mac asks for two permissions in System Settings; without them the screen or the input stays off
const MAC_STEPS = 'On the Mac, open abrdesk from the menu bar > Permissions and follow the steps there. On an older abrdesk: open System Settings > Privacy & Security and switch on abrdesk-screen under Screen & System Audio Recording and under Accessibility.';
function stateWords(state, reason, os) {
    const mac = os === 'macos';
    if (state === 'waiting_permission') return mac ? 'This Mac is waiting for permission. ' + MAC_STEPS : 'Waiting for the person at the computer to allow the screen…';
    if (state === 'ended' && reason === 'denied' && mac) return 'The Mac did not allow the screen. ' + MAC_STEPS + ' Then start again.';
    if (state === 'live') return 'Connected';
    if (state === 'paused') return 'Paused on the computer';
    if (state === 'ended') return ENDED_WORDS[reason] || 'The session ended.';
    return 'Unknown state of the computer.';
}

// The words of the path (plain English): the picture comes direct, through the server, or not at all for a moment
function pathWords(path) {
    if (path === 'direct') return 'Direct';
    if (path === 'lost') return 'Reconnecting…';
    return 'Via server';
}

// The gateway's close codes the viewer words (web/home.js HOME_CLOSE; SCREEN-PROTOCOL 7.12)
const CLOSE_WORDS = {
    4801: 'The computer is offline.',
    4802: 'Paused on the computer.',
    4803: "The computer's screen server is not running.",
    4805: 'This computer was removed.',
    4806: 'The computer took too long to answer. Try again.',
    4807: 'The computer is not available right now.',
    4804: 'Someone else is using this computer right now.',
    4808: 'Opened on another device. Tap to take it back.',
    4809: 'This computer reached its monthly traffic limit (50 GB). It works again on the 1st of next month (UTC).',
};
const closeWords = (code) => CLOSE_WORDS[code] || null;
// After 4808 the viewer must not reconnect by itself: two devices would take the screen from each other (4809 also not: the cap lasts)
const reconnectsAfter = (code) => code !== 4808 && code !== 4809; // 4809: over the monthly cap, a retry only refuses again
// A relay of a held session (4812) that closes before its hello joins the held session again, unless the gateway's
// word is final: 4809 (over the cap: a retry only refuses again) and 4808 (taken over). Those show their words now.
const rejoinsHeld = (code, heldSince, hasHello) => code === 4812 || (!!heldSince && !hasHello && reconnectsAfter(code));

// What the person can and cannot do: null when the device allows pointer and keys. An Accessibility
// refusal on a Mac shows up here as both flags false (the helper reports no input).
function controlWords(hello) {
    if (!hello) return null;
    if (!hello.pointer && !hello.keys) return 'Control is off: the person at the computer must allow it. On a Mac: System Settings, Privacy & Security, Accessibility, turn on abrdesk-screen.';
    if (!hello.pointer) return 'The mouse is off on this computer, so you can type but not click.';
    if (!hello.keys) return 'The keyboard is off on this computer, so you can click but not type.';
    return null;
}

// A key frame request is sent at most once per KEYFRAME_GAP_MS
const mayAskKeyframe = (lastMs, nowMs) => nowMs - lastMs >= KEYFRAME_GAP_MS;

// The viewer's `stats` is the device's delivery signal (docs/home/RC1-rate-control.md 4, SCREEN-PROTOCOL
// 2.2). Each carrier (one relay WebSocket, one data channel) has its own byte counter: the video payloads
// of the longest *finished* prefix of its pictures, in arrival order. A picture is finished when the
// decoder output it, the viewer skipped it, or a decoder reset discarded it. The one decoder outputs in
// order, so the bytes include the decoder's queue across carriers. frames and dropped are the page's
// totals (information only). A picture given to decode() is recorded by timestamp in the decoder's
// generation; a reset raises the generation. Pure: web/test/screen-stats.test.js.
const DECODER_STALL_MS = 1000;  // pictures held and nothing output this long: the viewer resets the decoder
// What to do with a video picture (Codex review of 883d676, item 3): the device sends a frame on both
// carriers for a moment at the switch. 'dup': an older or the same picture of the other carrier, skipped;
// 'dup-key': the same key picture the other carrier showed first, skipped but it starts this carrier's
// chain (the decoder has it; without this the direct carrier waited for the next key picture and dropped
// every delta); 'need-key': a delta before this carrier's key picture; 'show'.
function pictureVerdict({ lastTs, needKey, waitKey, key, ts }) {
    if (lastTs !== null && ts < lastTs) return 'dup';
    if (lastTs !== null && ts === lastTs) return key && needKey && !waitKey ? 'dup-key' : 'dup';
    if ((needKey || waitKey) && !key) return 'need-key';
    return 'show';
}

// The reset only for VP8 (RC-min review, item 3): its decoder outputs each picture at once, which the
// slow-path rig checked; an H.264 decoder (Windows, macOS helpers) may hold a picture over a pause, and
// was not checked, so it is left as before.
const stallResets = (codec) => codec === 'vp8';
class ViewerStats {
    constructor() { this.gen = 0; this.pending = new Map(); this.frames = 0; this.dropped = 0; this.since = 0; }
    carrier() { return { bytes: 0, queue: [] }; }
    // a video message received complete on carrier c -> its picture (finish it with skipped or submitted)
    received(c, len) { const p = { c, len, done: false }; c.queue.push(p); return p; }
    skipped(p) { this.dropped++; this.finish(p); }
    submitted(p, ts, nowMs) {
        if (this.pending.size === 0) this.since = nowMs;
        this.pending.set(ts, p);
    }
    // gen: the generation of the decoder that output it (an old decoder's late picture counts nothing)
    output(ts, gen, nowMs) {
        if (gen !== this.gen || !this.pending.has(ts)) return;
        this.since = nowMs;
        // pictures are decoded in timestamp order: the ones before ts that were not output were passed over
        for (const [t, p] of this.pending) {
            this.pending.delete(t);
            if (t === ts) { this.frames++; this.finish(p); return; }
            this.dropped++;
            this.finish(p);
        }
    }
    reset() {
        for (const p of this.pending.values()) { this.dropped++; this.finish(p); }
        this.pending.clear();
        this.gen++;
    }
    stalled(nowMs) { return this.pending.size > 0 && nowMs - this.since >= DECODER_STALL_MS; }
    pendingCount() { return this.pending.size; }
    finish(p) {
        p.done = true;
        const q = p.c.queue;
        while (q.length && q[0].done) p.c.bytes += q.shift().len;
    }
    fields(relay, direct) {
        return { frames: this.frames, dropped: this.dropped, bytes_relay: relay ? relay.bytes : 0, bytes_direct: direct ? direct.bytes : 0 };
    }
}
// A `stats` goes out when a picture finished and ACK_GAP_MS passed since the last one (else after the
// rest of the gap), and every ACK_IDLE_MS when nothing finishes. -> ms to wait, 0 = now.
const ACK_GAP_MS = 30, ACK_IDLE_MS = 200;
const ackDelay = (nowMs, lastMs) => Math.max(0, lastMs + ACK_GAP_MS - nowMs);

// The media WebSocket of the gateway (R3, web/server.js upgradeConnection): /media with the page's
// token, the tab, the computer (udesk_desktop) or the shared session (udesk_session), and the
// request id of this try, which follows the session to link (plan A7). resume: this viewer takes
// its held session back after the direct path failed (udesk_resume=1, SCREEN-PROTOCOL 7.8).
function mediaUrl({ base, token, tab, desktop, session, request, resume = false }) {
    const q = [['token', token], ['udesk_tab', tab]];
    if (session) q.push(['udesk_session', session]);
    else if (desktop) q.push(['udesk_desktop', desktop]);
    if (request) q.push(['udesk_request', request]);
    if (resume) q.push(['udesk_resume', '1']);
    return base + '/media?' + q.map(([k, v]) => k + '=' + encodeURIComponent(v)).join('&');
}

// The lease is kept by the viewer on the direct path (R3, POST /api/home/media/keep). The device
// says which carrier the picture comes on (path): use_direct starts the keep calls, use_relay
// stops them. -> 'start' | 'stop' | null (nothing to do)
function keepAction(op, running) {
    if (op === 'use_direct' && !running) return 'start';
    if (op === 'use_relay' && running) return 'stop';
    return null;
}
const keepBody = (desktop) => ({ desktop, direct: true });

const NOT_UNDERSTOOD = 'The computer sent something this page does not understand, so the session was ended.';
const isPrintable = (ks) => (ks >= 0x20 && ks < 0x7f) || (ks >= 0xa0 && ks <= 0xff) || ks >= 0x01000000;

// mayInput: () => whether this page may send input now (a shared screen: the page passes amEditor; RC-share r5.1
// 10). While false nothing is sent and the typing box stays closed; when it turns false the page calls
// handle.controlChanged(), which clears what this page holds (keys, buttons, a gesture, a drag) without sending:
// the gateway has released them at the computer. No hook (an old page): input is sent and dropped at the gateway.
function start({ url, stage, status, keep = null, reopen = null, pathEl = null, takeBack = null, os = null, mayInput = null }) {
    const say = (t) => { if (status) status.textContent = t; };
    const handle = { frames: 0, dropped: 0, state: '', path: 'relay', closed: false, ready: null, controlChanged: () => {}, grant: null };
    // The page's grant of control (the share session's epoch, round 7): kept until the viewer connects, then declared
    handle.setEpoch = (n) => { if (mayInput && Number.isInteger(n) && n >= 0) handle.grant = n; };
    const mayNow = () => { if (!mayInput) return true; try { return !!mayInput(); } catch (e) { return false; } };
    handle.stats = () => ({ frames: handle.frames, dropped: handle.dropped, state: handle.state, path: handle.path });
    function setPath(p) {
        handle.path = p;
        if (pathEl) { pathEl.textContent = pathWords(p); pathEl.dataset.path = p === 'direct' ? 'direct' : 'relay'; }
    }

    // closed before it connects (presence removed or refused during the browser check): it never connects;
    // connect() puts the full close in place
    handle.close = () => { handle.closed = true; };
    const hasDecoder = typeof VideoDecoder !== 'undefined';
    handle.ready = supportedCodecs(hasDecoder ? VideoDecoder : undefined).then((codecs) => {
        if (handle.closed) return;
        const words = supportWords({ hasDecoder, codecs });
        if (words) { say(words); handle.closed = true; return; }
        connect(codecs);
    });

    function connect(codecs) {
        const canvas = document.createElement('canvas');
        canvas.style.position = 'absolute';
        stage.appendChild(canvas);
        const ctx = canvas.getContext('2d');
        const held = new I.HeldInput();
        const IS_TOUCH = 'ontouchstart' in window || (navigator.maxTouchPoints || 0) > 0;
        let relay = null;            // { ws, splitter, dec, needKey }: the relay carrier
        let direct = null;           // { pc, dc, open, splitter, dec, needKey }: the direct carrier
        let mode = 'relay';          // 'relay' | 'direct' | 'lost' (the direct path failed; joining again)
        let token = '';              // the session token of the device's hello (5)
        let hello = null;            // the device's hello: codec, size, input flags
        let decoder = null;
        let waitKey = true;          // no picture until a key frame (a decoder that failed starts again)
        let lastTs = null;           // the newest picture shown: older frames of the other carrier are dropped
        let live = false;
        let box = null;
        let lastAsk = -Infinity;
        const acks = new ViewerStats(); // the delivery signal (RC1 4): per-carrier finished bytes, sent as `stats`
        let lastAck = -Infinity;
        let ackTimer = null;           // a `stats` due after the rest of ACK_GAP_MS
        let idleTimer = null;          // the heartbeat when no picture finishes
        let typer = null;
        let bar = null;              // the touch toolbar (Keyboard, mode, Fit screen), touch devices only
        let cursorEl = null;         // the trackpad pointer, drawn on the picture
        let kb = null;
        let mouse = null;
        let directTried = false;
        let directTimer = null;
        let reconnectTimer = null;
        const reconnectTimes = [];   // when this page reconnected (reconnectAllowed)
        let dropFailures = 0;        // relay drops in a row with no device hello in between
        let dropStarted = 0;         // when the first drop of this outage was seen (0: none)
        const outageOver = () => dropStarted > 0 && Date.now() - dropStarted >= DROP_GIVE_UP_MS;
        let heldSince = 0;           // when link held the session (4812); 0 when it is not held
        let heldFailures = 0;        // tries to join a held session that failed since
        let resuming = false;        // a relay is being opened to join the held session with its token
        let readySent = false;       // direct_ready went to the device (after a keep was answered)
        let keepTimer = null;        // the keep calls, while the picture is on the direct path
        const keepRunning = () => keepTimer !== null;
        // Local zoom and pan of the picture (the computer's resolution does not change)
        const view = { zoom: 1, panX: 0, panY: 0, moved: false };
        let touchMode = 'direct';
        try { touchMode = T.parseMode(localStorage.getItem(TOUCH_MODE_KEY)); } catch (e) { /* no storage: direct */ }
        const gest = new T.TouchGestures({ mode: touchMode });
        let cursor = null;           // the trackpad pointer, in frame pixels
        let drawBase = null;         // the first picture drawn after the relay's hello: the size of every point
        let pinch0 = null;           // the picture when two fingers touched it
        let longTimer = null;
        let lastSpecialKey = -Infinity;   // a Backspace or Enter keydown just sent: its input event is not sent again

        // keep: the lease of the session (7.7). true when the call was answered 'ok' (or there is no keep route)
        function keepNow() {
            if (!keep || typeof fetch !== 'function') return Promise.resolve(true);
            return fetch(keep.url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(keepBody(keep.desktop)), credentials: 'same-origin', cache: 'no-store' })
                .then((r) => { if (r.status === 404) { keepStop(); return false; } return r.ok; }, () => false);
        }
        function keepStart() {
            keepNow().then((ok) => { if (ok) sayReady(); });
            keepTimer = setInterval(() => { keepNow(); }, KEEP_EVERY_MS);
        }
        function keepStop() {
            if (keepTimer !== null) clearInterval(keepTimer);
            keepTimer = null;
        }
        // direct_ready (7.6): the lease is held at the gateway, so the device may close the relay
        function sayReady() {
            if (readySent || !direct || !direct.open || mode !== 'direct') return;
            readySent = true;
            sendDirect('path', { op: 'direct_ready' });
        }

        // ---- the input gate (a shared screen: mayInput given; RC-share r5.1 10, Codex rounds 3 and 4) ----
        // Two gates, one per kind of input, each the one choke point of its paths: pointers (mouse, wheel, direct touch,
        // trackpad): inputOn(); keys (keys, typing, IME, paste): keysOn(). On any change of control each gate is
        // unarmed and sends nothing. A gate arms only when the person holds nothing of its kind, as the page's own DOM
        // events say: buttons from event.buttons on every mouse event (a release while watching counts), fingers from the
        // touch list, keys from real (trusted) key downs and ups. Arming happens after the event that let go was handled,
        // so only gestures that start after it are sent. At the start nothing can be held: a page with control arms at
        // once. An IME composition begun while the key gate was unarmed is never sent, even when it ends after.
        // Without the hook (an old page, the setting off) both gates are always armed: input as before.
        const gated = !!mayInput;
        let armedP = !gated;         // pointers
        let armedK = !gated;         // keys
        const act = { buttons: 0, touches: 0, keys: new Set() };
        let composing = false;       // an IME composition is open
        let composeDrop = false;     // ... and it began while the key gate was unarmed: its text is never sent
        let keysHeldBack = false;    // the end of such a composition is being handled: no key goes out
        let composeTimer = null;
        const gateOff = [];          // the gate's listeners, removed when the viewer closes
        const listen = (target, type, fn, capture) => { target.addEventListener(type, fn, capture); gateOff.push(() => target.removeEventListener(type, fn, capture)); };
        function tryArm() {
            if (!gated || !mayNow()) return;
            if (!armedP && act.buttons === 0 && act.touches === 0) {
                armedP = true;
                gest.reset();        // a gesture begun before arming never completes after it
                clearTimeout(longTimer);
            }
            if (!armedK && act.keys.size === 0) armedK = true;
        }
        // DOM event buttons (1 left, 2 right, 4 middle) as the protocol's mask (1 left, 2 middle, 4 right)
        const maskOf = (b) => (b & 1) | (b & 4 ? 2 : 0) | (b & 2 ? 4 : 0);
        const inputBase = () => !handle.closed && live && hello !== null && mayNow();
        const inputOn = () => inputBase() && armedP;
        const keysOn = () => inputBase() && armedK && !keysHeldBack && !(composing && composeDrop);
        // Control changed (either way): both gates unarmed; what this page held is forgotten without sending (the
        // gateway released it at the computer); an open composition is dropped; the typing box closes without control
        // Guacamole's own input state goes too: its key repeat timers stop and its mouse buttons are up, so no input
        // can come from a timer or an old state while unarmed
        const resetDevices = () => {
            if (kb && typeof kb.reset === 'function') kb.reset();
            if (mouse && mouse.currentState) { mouse.currentState.left = false; mouse.currentState.middle = false; mouse.currentState.right = false; }
        };
        handle.controlChanged = () => {
            if (!gated) return;
            armedP = false;
            armedK = false;
            if (composing) composeDrop = true;
            // what this tab sent down goes up first (the hub releases it too when control moves: twice is harmless)
            sendAll(held.releaseAll());
            resetDevices();
            gest.reset();
            clearTimeout(longTimer);
            if (!mayNow() && typer && document.activeElement === typer) typer.blur();
            tryArm();
        };
        if (gated) {
            // what is held, from the real events, before the page's handlers (capture) ...
            const onButtons = (e) => { if (typeof e.buttons === 'number') act.buttons = e.buttons; };
            const onTouches = (e) => { act.touches = e.touches ? e.touches.length : 0; };
            for (const t of ['mousedown', 'mouseup', 'mousemove', 'pointerdown', 'pointerup', 'pointermove', 'pointercancel']) listen(window, t, onButtons, true);
            for (const t of ['touchstart', 'touchmove', 'touchend', 'touchcancel']) listen(window, t, onTouches, true);
            // only real key presses count (a simulated key down may never get its key up); a phone keyboard's keys
            // (Unidentified, composing) may never send their key up either
            listen(window, 'keydown', (e) => {
                if (e.isComposing === false) { composing = false; composeDrop = false; }   // not part of a composition
                if (!e.isTrusted || e.key === 'Unidentified' || e.key === 'Process' || e.isComposing) return;
                act.keys.add(e.code || e.key);
            }, true);
            // text that is not part of a composition (isComposing false) ends any composition before the page reads it:
            // only the events of the dropped composition are ever dropped
            const notComposing = (e) => { if (e.isComposing === false) { composing = false; composeDrop = false; } };
            listen(window, 'beforeinput', notComposing, true);
            listen(window, 'input', notComposing, true);
            listen(window, 'keyup', (e) => { act.keys.delete(e.code || e.key); }, true);
            // A composition's end is not always reported (the typing box clears its value as it types), so it also ends
            // at the next composition, a real key or a blur; the gate never waits for it to arm
            listen(window, 'compositionstart', () => { composing = true; composeDrop = !(inputBase() && armedK); }, true);
            listen(window, 'compositionend', () => {
                composing = false;
                if (!composeDrop) return;
                composeDrop = false;
                // the page's own handlers turn the ended composition into keys in this task: none goes out
                keysHeldBack = true;
                if (typer) typer.value = '';
                composeTimer = setTimeout(() => { composeTimer = null; if (handle.closed) return; keysHeldBack = false; if (typer) typer.value = ''; tryArm(); }, 0);
            }, true);
            // ... and the arming after them (bubble on window: the page's handlers on the stage and document ran first)
            for (const t of ['mouseup', 'mousemove', 'pointerup', 'pointercancel', 'touchend', 'touchcancel', 'keyup']) listen(window, t, tryArm, false);
            // a drag that ends outside the viewer: its release still reaches the computer
            listen(window, 'mouseup', (e) => {
                if (held.buttons === 0 || !inputOn() || !hello.pointer) return;
                const still = held.buttons & maskOf(e.buttons);
                if (still !== held.buttons) sendAll(held.pointer(held.x, held.y, still, 0));
            }, false);
            // what is let go elsewhere is not seen: keys and fingers are forgotten when the page loses focus or hides
            // on a blur or a hide, what this tab sent down is released at the computer first, then everything is reset
            const forget = () => { sendAll(held.releaseAll()); act.keys.clear(); act.touches = 0; composing = false; composeDrop = false; resetDevices(); tryArm(); };
            listen(window, 'blur', forget, false);
            listen(document, 'visibilitychange', () => { if (document.hidden) forget(); }, false);
            tryArm();   // at the start nothing can be held: a page with control arms at once
        }
        handle.held = () => ({ keys: held.keys.size, buttons: held.buttons });
        // The grant this page holds is declared on its connection (ping c<epoch>; the hub consumes it) before any input
        // under it: the hub drops input sent under an earlier grant, a late release included (round 7). Declared again
        // after each new hello (a new connection).
        let grantSent = null;
        function declareGrant() {
            if (!gated || handle.grant === null || !hello || grantSent === handle.grant || !activeSocket()) return;
            send('ping', { id: 'c' + handle.grant });
            grantSent = handle.grant;
        }
        handle.setEpoch = (n) => {
            if (!mayInput || !Number.isInteger(n) || n < 0) return;
            handle.grant = n;
            declareGrant();
        };
        // the gate's state, for tests and support (no key or text, only counts and flags)
        handle.gate = () => ({ pointers: armedP, keys: armedK, keysHeld: act.keys.size, buttons: act.buttons, touches: act.touches, composing, composeDrop, keysHeldBack });

        // The active carrier: the direct data channel in direct mode, else the relay
        function activeSocket() {
            if (mode === 'direct' && direct && direct.open) return { kind: 'direct', send: (b) => direct.dc.send(b) };
            if (relay && relay.ws.readyState === 1) return { kind: 'relay', send: (b) => relay.ws.send(b) };
            return null;
        }
        function send(name, fields) {
            const s = activeSocket();
            if (!s) return;
            try { s.send(F.encode('session', 'viewer', name, fields)); } catch (e) { /* a field the codec refuses: not sent */ }
        }
        function sendDirect(name, fields) {
            if (!direct || !direct.open) return;
            try { direct.dc.send(F.encode('session', 'viewer', name, fields)); } catch (e) { /* not sent */ }
        }
        function sendRelay(name, fields) {
            if (!relay || relay.ws.readyState !== 1) return;
            try { relay.ws.send(F.encode('session', 'viewer', name, fields)); } catch (e) { /* not sent */ }
        }
        const sendAll = (msgs) => { for (const m of msgs) send(m.name, m.fields); };

        // ---- picture ----
        // The part of the stage the person sees. An open phone keyboard covers the bottom: the visual
        // viewport excludes it, so the picture sits above it (as in the older viewer).
        function visibleArea(r) {
            const v = IS_TOUCH ? window.visualViewport : null;
            if (!v) return { x: 0, y: 0, w: r.width, h: r.height };
            const y = Math.max(0, v.offsetTop - r.top);
            return { x: 0, y, w: r.width, h: Math.max(0, Math.min(v.height, r.height - y)) };
        }
        function layout() {
            if (!canvas.width || !canvas.height) return;
            const r = stage.getBoundingClientRect();
            box = T.viewBox(canvas.width, canvas.height, visibleArea(r), view);
            view.panX = box.panX;
            view.panY = box.panY;
            placeCursor();
            canvas.style.left = box.left + 'px';
            canvas.style.top = box.top + 'px';
            canvas.style.width = box.width + 'px';
            canvas.style.height = box.height + 'px';
        }
        function askKeyframe() {
            const now = performance.now();
            if (!hello || !mayAskKeyframe(lastAsk, now)) return;
            lastAsk = now;
            send('want', { max_width: hello.width, max_height: hello.height, keyframe: true });
        }
        // `stats` on the carrier in use (activeSocket: never a pending data channel), from the decoder's
        // output and the message handler when ACK_GAP_MS passed, else by a short timer; every ACK_IDLE_MS
        // when nothing finishes. The heartbeat also checks the decoder: pictures held and nothing output
        // for DECODER_STALL_MS -> a new decoder (the held pictures are finished) and a key frame request.
        function sendAck() {
            clearTimeout(ackTimer); ackTimer = null;
            clearTimeout(idleTimer); idleTimer = null;
            if (handle.closed || !hello) return;
            if (decoder && stallResets(hello.codec) && acks.stalled(performance.now())) {
                reportScreenError(new Error('the decoder output nothing for 1 s: reset'));
                try { decoder.close(); } catch (e) { /* closed */ }
                waitKey = true;
                newDecoder();
                askKeyframe();
            }
            const s = activeSocket();
            if (s) {
                try { s.send(F.encode('session', 'viewer', 'stats', acks.fields(relay && relay.stats, direct && direct.stats))); } catch (e) { /* not sent */ }
                lastAck = performance.now();
            }
            idleTimer = setTimeout(sendAck, ACK_IDLE_MS);
        }
        // a picture finished: a `stats` now or after the rest of the gap
        function ackOnPicture() {
            if (ackTimer !== null) return;
            const wait = ackDelay(performance.now(), lastAck);
            if (wait === 0) sendAck();
            else ackTimer = setTimeout(sendAck, wait);
        }
        // a new decoder: the old generation's pictures that were not output are dropped (RC1 4.1)
        function newDecoder() {
            acks.reset();
            decoder = makeDecoder();
            configure(decoder);
        }
        function makeDecoder() {
            const gen = acks.gen;
            const d = new VideoDecoder({
                output(frame) {
                    handle.frames++;
                    // the viewer's input base: the first picture drawn after the relay's hello
                    if (!drawBase) drawBase = { width: frame.displayWidth, height: frame.displayHeight };
                    acks.output(frame.timestamp, gen, performance.now());
                    if (canvas.width !== frame.displayWidth || canvas.height !== frame.displayHeight) {
                        canvas.width = frame.displayWidth;
                        canvas.height = frame.displayHeight;
                        layout();
                        // a new size (RC-min round 3): its first picture is acked at once (the device's window
                        // sees the change sooner); points do not depend on it (their base is drawBase)
                        sendAck();
                    } else ackOnPicture();
                    ctx.drawImage(frame, 0, 0, canvas.width, canvas.height);
                    frame.close();
                },
                error(e) {
                    // A decoder that fails stops; the next key frame starts a new one (N8: no broken page)
                    reportScreenError(e);
                    waitKey = true;
                    decoder = null;
                    if (!handle.closed && hello) newDecoder();
                    askKeyframe();
                },
            });
            return d;
        }
        function configure(d) {
            const cfg = { codec: hello.codec, optimizeForLatency: true };
            if (hello.codec.startsWith('avc1')) cfg.avc = { format: 'annexb' };
            d.configure(cfg);
        }

        // ---- input (N4: only while the device is live and allows the input) ----
        function wireInput() {
            mouse = new Guacamole.Mouse(stage);
            const onMouse = (st) => {
                if (!inputOn() || !box) return;
                if (!hello.pointer) return;
                // every point at the viewer's base, whatever size is drawn now (the review of 967ba20)
                const b = I.inputBase(drawBase, canvas.width, canvas.height);
                const p = I.framePoint(st.x, st.y, box, b.width, b.height);
                // gated (the shared screen): a button counts only while the real events and the mouse's own state both say it
                // is down (a release seen while watching counts); elsewhere the mouse's own state, as before
                const down = gated ? maskOf(act.buttons) & I.buttonsMask(st) : I.buttonsMask(st);
                if (p) { sendAll(held.pointer(p.x, p.y, down, 0)); return; }
                // Over the margin there is no picture point: only releases of buttons already sent down
                // go, at the last point inside the picture; a new press never goes from the margin (main, 9b0fbca, c2d90c2)
                const buttons = held.buttons & down;
                if (buttons !== held.buttons) sendAll(held.pointer(held.x, held.y, buttons, 0));
            };
            mouse.onmousedown = mouse.onmouseup = mouse.onmousemove = onMouse;

            stage.addEventListener('wheel', (e) => {
                e.preventDefault();
                if (!inputOn() || !hello.pointer) return;
                const n = I.wheelNotches(e.deltaY, e.deltaMode);
                if (n) sendAll(held.pointer(held.x, held.y, held.buttons, n));
            }, { passive: false });

            kb = new Guacamole.Keyboard(document);
            kb.onkeydown = (keysym) => {
                // On a phone the typed text comes through the hidden field's input event
                if (document.activeElement === typer && isPrintable(keysym)) return false;
                if (!keysOn() || !hello.keys) return false;
                if (document.activeElement === typer && (keysym === 0xff08 || keysym === 0xff0d)) lastSpecialKey = performance.now();
                sendAll(held.key(keysym, true));
                return true;
            };
            kb.onkeyup = (keysym) => { if (held.keys.has(keysym)) sendAll(held.key(keysym, false)); };

            typer = document.createElement('input');
            typer.setAttribute('aria-hidden', 'true');
            typer.setAttribute('autocomplete', 'off');
            typer.setAttribute('autocapitalize', 'off');
            typer.style.cssText = 'position:fixed;left:0;bottom:0;width:1px;height:1px;opacity:0;border:0;padding:0;font-size:16px;';
            document.body.appendChild(typer);
            // Backspace and Enter on a phone keyboard come as input types, not as text
            typer.addEventListener('beforeinput', (e) => {
                const keysym = T.inputTypeKeysym(e.inputType);
                if (!keysym) return;
                e.preventDefault();
                if (!keysOn() || !hello.keys || performance.now() - lastSpecialKey < 100) return;
                sendAll(held.key(keysym, true));
                sendAll(held.key(keysym, false));
            });
            typer.addEventListener('input', () => {
                const text = typer.value;
                typer.value = '';
                if (!keysOn() || !hello.keys || !text) return;
                for (const ev of I.typedKeysyms(text, { typing: 'unicode' })) sendAll(held.key(ev.keysym, ev.down));
            });
            if (IS_TOUCH) { wireTouch(); buildBar(); }
        }

        // ---- touch (docs/home/V1-viewer-phone.md): gestures are read in screen-touch.js; this only applies them ----
        const stagePoint = (t) => { const r = stage.getBoundingClientRect(); return { id: t.identifier, x: t.clientX - r.left, y: t.clientY - r.top }; };
        const canPoint = () => inputOn() && hello.pointer;
        const sendPointer = (x, y, buttons, wheel = 0) => { if (canPoint()) sendAll(held.pointer(x, y, buttons, wheel)); };
        const inBase = () => I.inputBase(drawBase, canvas.width, canvas.height);
        const framePointAt = (x, y) => (box ? I.framePoint(x, y, box, inBase().width, inBase().height) : null);
        // trackpad: the pointer where it was left (the middle at first); direct: where the finger is
        const target = (a) => {
            if (touchMode === 'trackpad') return cursor || (cursor = { x: Math.round(inBase().width / 2), y: Math.round(inBase().height / 2) });
            const p = framePointAt(a.x, a.y);
            if (p) cursor = p;
            return p;
        };
        function press(p, buttons) {
            if (!p) return;
            sendPointer(p.x, p.y, 0);
            sendPointer(p.x, p.y, buttons);
            sendPointer(p.x, p.y, 0);
        }
        function applyTouch(actions) {
            for (const a of actions) {
                switch (a.type) {
                    case 'move':
                        cursor = T.moveCursor(target(a), a.dx, a.dy, box ? box.width / inBase().width : 1, inBase().width, inBase().height);
                        sendPointer(cursor.x, cursor.y, 0);
                        placeCursor();
                        break;
                    case 'click': press(target(a), 1); placeCursor(); break;
                    case 'rightclick': press(target(a), 4); placeCursor(); break;
                    case 'dragStart': { const p = target(a); if (p) sendPointer(p.x, p.y, 1); break; }
                    case 'dragMove': { const p = framePointAt(a.x, a.y); if (p) { sendPointer(p.x, p.y, 1); cursor = p; } break; }
                    case 'dragEnd': { const p = framePointAt(a.x, a.y) || cursor; if (p) sendPointer(p.x, p.y, 0); break; }
                    case 'twoStart': if (box) pinch0 = { zoom: view.zoom, left: box.left, top: box.top, cx: a.cx, cy: a.cy }; break;
                    case 'view': {
                        if (!pinch0) break;
                        const v = T.pinchView(pinch0, a.ratio, a.dx, a.dy);
                        view.zoom = v.zoom; view.panX = v.panX; view.panY = v.panY; view.moved = true;
                        layout();
                        break;
                    }
                    case 'scroll': { const p = target(a); if (p) sendPointer(p.x, p.y, 0, a.notches); break; }
                    default: break;
                }
            }
        }
        function wireTouch() {
            const onTouch = (kind) => (e) => {
                if (handle.closed) return;
                if (e.cancelable) e.preventDefault();
                const list = Array.from(e.touches, stagePoint);
                if (kind === 'start' && list.length === 1) {
                    clearTimeout(longTimer);
                    longTimer = setTimeout(() => applyTouch(gest.tick(performance.now())), T.LONG_PRESS_MS + 20);
                }
                if (list.length === 0) clearTimeout(longTimer);
                applyTouch(gest.update(kind, list, performance.now()));
                // nearly the whole screen: snap to it, but stay where the fingers left it
                if (list.length === 0 && view.zoom > 1 && view.zoom < 1.05) { view.zoom = 1; layout(); }
            };
            stage.addEventListener('touchstart', onTouch('start'), { passive: false });
            stage.addEventListener('touchmove', onTouch('move'), { passive: false });
            stage.addEventListener('touchend', onTouch('end'), { passive: false });
            stage.addEventListener('touchcancel', onTouch('cancel'), { passive: false });
            if (window.visualViewport) {
                window.visualViewport.addEventListener('resize', onViewport);
                window.visualViewport.addEventListener('scroll', onViewport);
            }
        }
        // the phone keyboard opening or closing changes only the visual viewport
        function onViewport() { layout(); placeBar(); }
        function fitScreen() { view.zoom = 1; view.panX = view.panY = 0; view.moved = false; layout(); }

        function placeCursor() {
            if (!cursorEl) return;
            const show = touchMode === 'trackpad' && cursor && box;
            cursorEl.style.display = show ? 'block' : 'none';
            if (show) {
                // the cursor is at the input base, the box at the drawn size (review of 209fc06, item 9)
                const p = I.pagePoint(cursor, box, inBase());
                cursorEl.style.left = (p.x - 8) + 'px';
                cursorEl.style.top = (p.y - 8) + 'px';
            }
        }
        // The buttons sit above the keyboard: bottom is measured from the visual viewport
        function placeBar() {
            if (!bar) return;
            const v = window.visualViewport;
            const covered = v ? Math.max(0, window.innerHeight - v.height - v.offsetTop) : 0;
            bar.style.bottom = (covered + 78) + 'px';
        }
        function buildBar() {
            const BTN = 'min-height:44px;padding:0 14px;border-radius:22px;border:1px solid rgba(255,255,255,.25);background:rgba(15,23,42,.85);color:#fff;font:14px system-ui,sans-serif;';
            const mk = (text, onclick, keepFocus) => {
                const b = document.createElement('button');
                b.type = 'button';
                b.textContent = text;
                b.style.cssText = BTN;
                if (keepFocus) b.addEventListener('pointerdown', (e) => e.preventDefault());   // the keyboard stays open while the button is used
                b.addEventListener('click', onclick);
                return b;
            };
            bar = document.createElement('div');
            bar.style.cssText = 'position:fixed;right:18px;bottom:78px;z-index:5;display:flex;flex-wrap:wrap;justify-content:flex-end;gap:8px;max-width:calc(100vw - 36px);';
            const hint = document.createElement('div');
            hint.style.cssText = 'display:none;flex-basis:100%;text-align:right;padding:8px 10px;border-radius:10px;background:rgba(15,23,42,.9);color:#eee;font:13px system-ui,sans-serif;';
            let hintTimer = null;
            const showHint = () => { hint.textContent = T.MODE_HINT[touchMode]; hint.style.display = 'block'; clearTimeout(hintTimer); hintTimer = setTimeout(() => { hint.style.display = 'none'; }, 5000); };
            const label = () => (touchMode === 'trackpad' ? 'Trackpad' : 'Direct touch');
            const keyboardBtn = mk('Keyboard', () => { if (document.activeElement === typer) typer.blur(); else if (mayNow()) typer.focus(); }, true);
            const modeBtn = mk(label(), () => {
                touchMode = touchMode === 'trackpad' ? 'direct' : 'trackpad';
                gest.setMode(touchMode);
                gest.reset();
                try { localStorage.setItem(TOUCH_MODE_KEY, touchMode); } catch (e) { /* not remembered */ }
                modeBtn.textContent = label();
                placeCursor();
                showHint();
            });
            const fitBtn = mk('Fit screen', fitScreen);
            keyboardBtn.dataset.role = 'keyboard'; modeBtn.dataset.role = 'mode'; fitBtn.dataset.role = 'fit';
            bar.append(hint, keyboardBtn, modeBtn, fitBtn);
            document.body.appendChild(bar);
            cursorEl = document.createElement('div');
            cursorEl.style.cssText = 'position:absolute;display:none;width:16px;height:16px;border-radius:50%;border:2px solid #fff;background:rgba(56,189,248,.6);box-shadow:0 0 0 1px #000;pointer-events:none;';
            stage.appendChild(cursorEl);
            placeBar();
        }

        // Blur, hidden tab or the end: every key and button held goes up (N4)
        function releaseAll() {
            sendAll(held.releaseAll());
            gest.reset();
            clearTimeout(longTimer);
        }
        const onBlur = () => releaseAll();
        const onVisibility = () => { if (document.hidden) releaseAll(); };
        const onResize = () => layout();
        const onPaste = (e) => {
            if (!keysOn() || !hello.clipboard) return;
            const text = I.clipboardText((e.clipboardData || window.clipboardData).getData('text'));
            if (text !== null) send('clipboard', { text });
        };
        window.addEventListener('blur', onBlur);
        document.addEventListener('visibilitychange', onVisibility);
        window.addEventListener('resize', onResize);
        document.addEventListener('paste', onPaste);

        // ---- the direct path (SCREEN-PROTOCOL 2.2 signal, 7.6) ----
        // The viewer offers once per session, when the device's hello is in. Its candidates and the
        // device's answer and candidates travel on the relay; the data channel carries the session.
        function startDirect() {
            if (directTried || !window.RTCPeerConnection || !token || mode !== 'relay') return;
            directTried = true;
            let pc;
            try { pc = new RTCPeerConnection({ iceServers: [] }); } catch (e) { return; }
            const dc = pc.createDataChannel('screen/1', { ordered: true });
            dc.binaryType = 'arraybuffer';
            const d = { pc, dc, open: false, splitter: new F.Splitter(), dec: new F.Decoder('direct', 'device'), needKey: true, stats: acks.carrier() };
            direct = d;
            pc.onicecandidate = (e) => {
                if (e.candidate && D.candidateAllowed(e.candidate.candidate)) sendRelay('signal', { kind: 'candidate', data: e.candidate.candidate });
            };
            pc.onconnectionstatechange = () => {
                if (pc.connectionState === 'failed' || pc.connectionState === 'closed') directFailed(d);
            };
            dc.onopen = () => {
                d.open = true;
                clearTimeout(directTimer);
                sendDirect('viewer_hello', { protocol: 1, codecs: codecs.join(','), session: token });
            };
            dc.onclose = () => directFailed(d);
            dc.onmessage = (ev) => {
                let frames;
                try { frames = d.splitter.push(new Uint8Array(ev.data)); } catch (e) { violation(); return; }
                for (const f of frames) dispatch(d, f);
            };
            directTimer = setTimeout(() => { if (direct === d && !d.open) directFailed(d); }, DIRECT_WAIT_MS);
            pc.createOffer()
                .then((offer) => pc.setLocalDescription(offer))
                .then(() => sendRelay('signal', { kind: 'offer', data: D.stripCandidates(pc.localDescription.sdp) }))
                .catch(() => directFailed(d));
        }
        // The device's answer and candidates arrive on the relay
        function onSignal(m) {
            if (!direct) return;
            if (m.fields.kind === 'answer') {
                direct.pc.setRemoteDescription({ type: 'answer', sdp: m.fields.data }).catch(() => directFailed(direct));
            } else if (m.fields.kind === 'candidate' && D.candidateAllowed(m.fields.data)) {
                direct.pc.addIceCandidate({ candidate: m.fields.data, sdpMid: '0', sdpMLineIndex: 0 }).catch(() => { /* a candidate that does not fit is left out */ });
            }
        }
        // The direct carrier failed. Before the switch the relay carries on; after it, the viewer joins
        // its session again on a new relay (the fallback, 7.8).
        function directFailed(d) {
            if (direct !== d) return;
            direct = null;
            clearTimeout(directTimer);
            try { d.pc.close(); } catch (e) { /* closed */ }
            if (mode !== 'direct') return;
            keepStop();
            if (relay && relay.ws.readyState === 1) { mode = 'relay'; setPath('relay'); return; }
            mode = 'lost';
            setPath('lost');
            reconnect();
        }
        // The fallback relay: a new media URL with a new token and udesk_resume=1 (the page's reopen)
        function reconnect() {
            if (!reopen) return giveUp();
            clearTimeout(reconnectTimer);
            reconnectTimer = setTimeout(() => { if (mode === 'lost') giveUp(); }, RECONNECT_WAIT_MS);
            Promise.resolve().then(() => reopen(true)).then((url) => {
                if (handle.closed || mode !== 'lost') return;
                openRelay(url);
            }, () => giveUp());
        }
        // The relay was held by link: the same session is joined again with its token (udesk_resume=1), for
        // RESUME_HOLD_MS at most. The picture stays up with a "Reconnecting…" note; nothing is started anew.
        function resumeHeld() {
            if (!heldSince) heldSince = Date.now();
            const plan = heldPlan(heldSince, Date.now(), heldFailures);
            if (!plan.retry || !reopen) {
                handle.closed = true;
                cleanup();
                say('The connection to the computer was lost.');
                return;
            }
            heldFailures++;
            say('Reconnecting…');
            releaseAll();
            hello = null; live = false; waitKey = true; lastTs = null; directTried = false; // token is kept
            if (direct) { const d = direct; direct = null; try { d.pc.close(); } catch (e) { /* closed */ } }
            clearTimeout(directTimer);
            keepStop();
            resuming = true;
            reconnectTimer = setTimeout(() => {
                if (handle.closed) return;
                Promise.resolve().then(() => reopen(true)).then((url) => {
                    if (!handle.closed) openRelay(url);
                }, () => resumeHeld());
            }, plan.delayMs);
        }
        // The network dropped (1006, 1001; a restarted gateway, a phone changing network): a new session on a
        // new relay, as at the first open. What belonged to the old session is dropped.
        // A retry carries udesk_retry=1: the gateway refuses it (4808) when the same person has since opened the
        // computer in another tab or device, instead of taking it back from there.
        const retryUrl = (u) => u + (String(u).includes('?') ? '&' : '?') + 'udesk_retry=1';
        function retryAfterDrop(delayMs) {
            if (handle.closed) return;
            say('Reconnecting…');
            releaseAll();
            hello = null; live = false; waitKey = true; lastTs = null; token = ''; directTried = false;
            if (direct) { const d = direct; direct = null; try { d.pc.close(); } catch (e) { /* closed */ } }
            clearTimeout(directTimer);
            keepStop();
            reconnectTimer = setTimeout(() => {
                if (handle.closed) return;
                if (outageOver()) return giveUpDrop();
                // a token call that is not answered within TOKEN_WAIT_MS is a failed try (the two minutes hold)
                Promise.race([Promise.resolve().then(() => reopen(false)), new Promise((_, no) => setTimeout(() => no(new Error('token: no answer')), TOKEN_WAIT_MS))]).then((url) => {
                    if (handle.closed) return;
                    if (outageOver()) return giveUpDrop();
                    openRelay(retryUrl(url));
                }, () => { dropFailures++; if (outageOver()) giveUpDrop(); else retryAfterDrop(dropDelay(dropFailures - 1) + jitter()); });
            }, delayMs);
        }
        function giveUpDrop() {
            if (handle.closed) return;
            reportScreenError(new Error(`the relay could not be reopened after ${dropFailures} tries`));
            handle.closed = true;
            cleanup();
            say('The connection to the computer was lost.');
        }
        // 4808: the same person opened the computer on another device. No reconnect by itself (two
        // devices would take it from each other in a loop): a button, and the person decides.
        function offerTakeBack() {
            const b = document.createElement('button');
            b.type = 'button';
            b.textContent = 'Take it back';
            b.dataset.role = 'takeback';
            b.style.cssText = 'position:fixed;left:50%;top:50%;transform:translate(-50%,-50%);z-index:6;min-height:48px;padding:0 24px;border-radius:24px;border:0;background:#2563eb;color:#fff;font:16px system-ui,sans-serif;';
            b.addEventListener('click', () => { b.remove(); if (typeof takeBack === 'function') takeBack(); else location.reload(); });
            document.body.appendChild(b);
        }
        function giveUp() {
            if (handle.closed) return;
            say('The connection to the computer was lost.');
            handle.closed = true;
            cleanup();
        }

        // ---- messages from the device (either carrier) ----
        function violation() {
            say(NOT_UNDERSTOOD);
            handle.closed = true;
            cleanup();
            if (relay) try { relay.ws.close(4400, 'violation'); } catch (e) { /* closed */ }
        }
        function dispatch(c, f) {
            let m;
            try {
                m = c.dec.push(f);
            } catch (e) {
                if (!handle.closed) violation();
                return;
            }
            if (m && !handle.closed) onMessage(c, m);
        }
        function onMessage(c, m) {
            const onRelay = c === relay;
            switch (m.name) {
                case 'hello': {
                    if (!deviceChoiceOK(m.fields.codec, codecs)) return violation();
                    if (!onRelay) break;   // the direct carrier's hello repeats the session's
                    hello = { ...m.fields };
                    grantSent = null;     // a new connection: the grant is declared on it again
                    declareGrant();
                    drawBase = null; // a new hello (a join): the base is its first picture
                    dropFailures = 0;
                    dropStarted = 0;
                    token = m.fields.session;
                    heldSince = 0; heldFailures = 0; resuming = false; // the session is back: the hold is over
                    canvas.width = hello.width;     // a new canvas is 300 x 150: the device's size first
                    canvas.height = hello.height;
                    layout();
                    if (decoder) try { decoder.close(); } catch (e) { /* closed */ }
                    newDecoder();
                    clearTimeout(idleTimer);
                    idleTimer = setTimeout(sendAck, ACK_IDLE_MS);
                    say('Connecting…');
                    startDirect();
                    break;
                }
                case 'state': {
                    handle.state = m.fields.state;
                    if (m.fields.state === 'ended') {
                        say(stateWords('ended', m.fields.reason, os));
                        live = false;
                        handle.closed = true;
                        cleanup();
                        if (relay) try { relay.ws.close(1000, 'ended'); } catch (e) { /* closed */ }
                        return;
                    }
                    live = m.fields.state === 'live';
                    // A device that allows no input (on a Mac: Accessibility not allowed) says so, not silence
                    say((live && controlWords(hello)) || stateWords(m.fields.state, undefined, os));
                    if (live) layout();
                    break;
                }
                case 'video': {
                    // received on this carrier, whatever the filters below do (RC1 4.1)
                    const pic = acks.received(c.stats, m.payload.length);
                    const skip = () => { acks.skipped(pic); ackOnPicture(); };
                    if (!decoder) return skip();
                    const key = m.fields.key === true;
                    const ts = m.fields.timestamp_us;
                    // one picture, once: the device sends a frame on both carriers for a moment (an older
                    // or the same frame of the other carrier is dropped); a carrier starts with a key
                    // frame after its first message and after a switch (3.2 rule 4)
                    const v = pictureVerdict({ lastTs, needKey: c.needKey, waitKey, key, ts });
                    if (v === 'dup-key') { c.needKey = false; return skip(); }
                    if (v === 'dup') return skip();
                    if (v === 'need-key') { handle.dropped++; skip(); return askKeyframe(); }
                    c.needKey = false;
                    waitKey = false;
                    lastTs = ts;
                    try {
                        decoder.decode(new EncodedVideoChunk({ type: key ? 'key' : 'delta', timestamp: ts, data: m.payload }));
                        acks.submitted(pic, ts, performance.now());
                    } catch (e) { reportScreenError(e); handle.dropped++; skip(); waitKey = true; askKeyframe(); }
                    break;
                }
                case 'path': {
                    if (c === direct && m.fields.op === 'use_direct') {
                        if (mode === 'direct') break;
                        mode = 'direct';
                        setPath('direct');
                        if (keepAction('use_direct', keepRunning()) === 'start') keepStart();
                    } else if (onRelay && m.fields.op === 'use_relay') {
                        clearTimeout(reconnectTimer);
                        mode = 'relay';
                        setPath('relay');
                        if (keepAction('use_relay', keepRunning()) === 'stop') keepStop();
                    }
                    break;
                }
                case 'signal': {
                    if (onRelay) onSignal(m);
                    break;
                }
                case 'clipboard': {
                    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(m.fields.text).catch(() => {});
                    break;
                }
                case 'ping': send('pong', { id: m.fields.id }); break;
                default: break;   // the device's stats, pong: not used by the viewer
            }
        }

        function cleanup() {
            for (const off of gateOff.splice(0)) off();   // the gate's listeners go with the viewer
            clearTimeout(composeTimer);
            keepStop();
            clearTimeout(ackTimer); ackTimer = null;
            clearTimeout(idleTimer); idleTimer = null;
            clearTimeout(directTimer);
            clearTimeout(reconnectTimer);
            window.removeEventListener('blur', onBlur);
            document.removeEventListener('visibilitychange', onVisibility);
            window.removeEventListener('resize', onResize);
            document.removeEventListener('paste', onPaste);
            releaseAll();
            if (direct) { const d = direct; direct = null; try { d.pc.close(); } catch (e) { /* closed */ } }
            if (decoder && decoder.state !== 'closed') decoder.close();
            decoder = null;
            if (kb) kb.onkeydown = kb.onkeyup = null;
            if (typer) typer.remove();
            if (bar) bar.remove();
            if (cursorEl) cursorEl.remove();
            clearTimeout(longTimer);
            if (window.visualViewport) {
                window.visualViewport.removeEventListener('resize', onViewport);
                window.visualViewport.removeEventListener('scroll', onViewport);
            }
            canvas.remove();
        }

        handle.close = () => {
            if (handle.closed && !relay) return;
            handle.closed = true;
            cleanup();
            if (relay) try { relay.ws.close(1000, 'closed'); } catch (e) { /* closed */ }
        };

        // ---- the relay socket ----
        let inputWired = false;
        function wireInputOnce() { if (!inputWired) { inputWired = true; wireInput(); } }
        function openRelay(u) {
            const ws = new WebSocket(u);
            ws.binaryType = 'arraybuffer';
            const c = { ws, splitter: new F.Splitter(), dec: new F.Decoder('session', 'device'), needKey: true, stats: acks.carrier() };
            relay = c;
            ws.onopen = () => {
                wireInputOnce();
                // a fallback joins the running session by its token (5); the first relay names none
                sendRelay('viewer_hello', { protocol: 1, codecs: codecs.join(','), session: (mode === 'lost' || resuming) ? token : '' });
                say('Connecting…');
            };
            ws.onmessage = (ev) => {
                if (relay !== c) return;
                let frames;
                try {
                    frames = c.splitter.push(new Uint8Array(ev.data));
                } catch (e) {
                    frames = e.frames || [];
                    for (const f of frames) if (!handle.closed) dispatch(c, f);
                    if (!handle.closed) violation();
                    return;
                }
                for (const f of frames) {
                    if (handle.closed) return;
                    dispatch(c, f);
                }
            };
            ws.onerror = () => { if (!handle.closed && mode !== 'direct') say('Could not reach the computer.'); };
            ws.onclose = (ev) => {
                if (relay !== c) return;
                relay = null;
                if (handle.closed) return;
                // the gateway closes the relay once the direct path carries the picture (7.6): not an end
                if (mode === 'direct') return;
                // the computer's path went silent (4812), or the relay of a held session closed before its hello
                if (rejoinsHeld(ev.code, heldSince, !!hello)) return resumeHeld();
                if ((ev.code === 1006 || ev.code === 1001) && !dropStarted) dropStarted = Date.now();
                const plan = dropPlan(ev.code, dropFailures, !!reopen, dropStarted ? Date.now() - dropStarted : 0);
                // the loop guard counts a drop after a hello; failed tries within one outage are not a loop
                if (plan && plan.retry && mode === 'relay' && (dropFailures > 0 || reconnectAllowed(reconnectTimes, Date.now()))) { dropFailures++; return retryAfterDrop(plan.delayMs + jitter()); }
                if ((plan && plan.report) || unexpectedClose(ev.code)) reportScreenError(new Error(`the relay closed with code ${ev.code}` + (plan ? ` (${dropFailures + 1} drops in a row)` : '')));
                if (mode === 'lost' && reconnectsAfter(ev.code)) return reconnect();
                handle.closed = true;
                cleanup();
                say(closeWords(ev.code) || 'The connection to the computer was lost.');
                if (ev.code === 4808) offerTakeBack();
            };
        }
        openRelay(url);
    }

    return handle;
}

// The relay closes the gateway and link send on purpose (1000 ended, 4400 violation, 4403 revoked,
// 4408 no frames, 4410 gateway closed, and the gateway's 4804 busy and 4808 taken over): not errors. Any other close is one.
// 1001 and 1006 (going away, no close frame) are a dropped network or a restarted gateway: the viewer
// opens a new relay (dropPlan) and reports only when that keeps failing.
const EXPECTED_CLOSES = [1000, 1001, 1006, 4400, 4403, 4408, 4410, 4801, 4802, 4803, 4804, 4805, 4806, 4807, 4808, 4809, 4812];
function unexpectedClose(code) { return !EXPECTED_CLOSES.includes(code); }

// A held session (4812): join it again with its token after 1 s, then a little longer each time, until
// RESUME_HOLD_MS after the first hold. failuresBefore: the tries that failed since. Pure: tested.
function heldPlan(sinceMs, nowMs, failuresBefore) {
    if (nowMs - sinceMs >= RESUME_HOLD_MS) return { retry: false, delayMs: 0 };
    return { retry: true, delayMs: Math.min(1000 * (failuresBefore + 1), 5000) };
}

// A dropped network is tried again for two minutes from its first drop (an ssh tunnel or a phone that changes
// network, a Wi-Fi that comes back): 1 s, then every 4 s, plus up to 300 ms of chance so that the viewers
// of a gateway that comes back do not all try at once. At most 16 tries a minute (17 opens with the one that
// dropped): under the gateway's 20 opens a minute per person (web/home.js), even when every try reaches it.
const DROP_GIVE_UP_MS = 120000, TOKEN_WAIT_MS = 10000;
const dropDelay = (failuresBefore) => (failuresBefore === 0 ? 1000 : 4000);
const jitter = () => Math.floor(Math.random() * 300);
// And a page may reconnect at most RECONNECT_MAX times in RECONNECT_WINDOW_MS in all, so a gateway that
// says hello and then drops cannot make it reconnect for ever. `times` is the page's list of reconnects.
const RECONNECT_MAX = 10, RECONNECT_WINDOW_MS = 5 * 60 * 1000;
function reconnectAllowed(times, nowMs) {
    while (times.length && nowMs - times[0] >= RECONNECT_WINDOW_MS) times.shift();
    if (times.length >= RECONNECT_MAX) return false;
    times.push(nowMs);
    return true;
}
// elapsedMs: since the first drop of this outage.
function dropPlan(code, failuresBefore, canReopen, elapsedMs = 0) {
    if (code !== 1001 && code !== 1006) return null;
    if (!canReopen || elapsedMs >= DROP_GIVE_UP_MS) return { retry: false, report: true, delayMs: 0 };
    return { retry: true, report: false, delayMs: dropDelay(failuresBefore) };
}

// The viewer's errors go to the gateway as screen/1 (index.html defines reportScreenError; the
// gateway sends them to GlitchTip project abrdesk-connect). Never breaks the page.
function reportScreenError(err) {
    try {
        if (typeof window !== 'undefined' && typeof window.reportScreenError === 'function') window.reportScreenError(err);
    } catch (e) { /* the page goes on */ }
}

const api = { start, ViewerStats, stallResets, pictureVerdict, ackDelay, DECODER_STALL_MS, ACK_GAP_MS, ACK_IDLE_MS, heldPlan, RESUME_HOLD_MS, supportedCodecs, supportWords, deviceChoiceOK, stateWords, pathWords, mayAskKeyframe, CODECS, mediaUrl, keepAction, keepBody, KEEP_EVERY_MS, unexpectedClose, reconnectAllowed, dropPlan, DROP_GIVE_UP_MS, closeWords, reconnectsAfter, rejoinsHeld, controlWords };
if (typeof module !== 'undefined' && module.exports) module.exports = api;
else (typeof window !== 'undefined' ? window : globalThis).ScreenViewer = api;
})();
