// Touch for the screen/1 viewer (screen-viewer.js; docs/home/V1-viewer-phone.md): zoom and pan
// of the picture, where a touch lands on the computer's screen, the phone keyboard's special
// keys, and the reading of finger gestures in the two touch modes. It ports the behaviour of the
// older viewer (index.html "Local zoom (pinch)" and its touch modes), not its code.
// Pure: no DOM, no clock of its own (the caller passes the time). Tests: web/test/screen-touch.test.js.
// Loaded as a classic script (window.ScreenTouch) or as a CommonJS module.
(function () {
'use strict';

const dep = typeof module !== 'undefined' && module.exports ? require('./view-fit.js') : (typeof window !== 'undefined' ? window : globalThis);
const placeAxis = dep.placeAxis;

const ZOOM_MIN = 1, ZOOM_MAX = 5;
const TAP_SLOP = 10;        // px a finger may shake and still be a tap or a press
const LONG_PRESS_MS = 500;  // direct mode: press this long without moving = right click
const TWO_TAP_MS = 400;     // two fingers down and up within this, without moving = right click
const TWO_SLOP = 12;        // px two fingers must move (distance or middle) before it is a pinch or a scroll
const SCROLL_PX = 30;       // px the two fingers travel for one wheel notch
const BACKSPACE = 0xff08, RETURN = 0xff0d;

const clampZoom = (z) => Math.min(Math.max(z, ZOOM_MIN), ZOOM_MAX);

// Where the picture is drawn: fitted to `area` (the part of the stage the person can see: it
// excludes an open phone keyboard), times zoom, moved by pan (the page position of its top-left
// corner, wanted). moved=false: a picture that fits is centred. Returns a box for
// ScreenInput.framePoint (so touches map back through zoom and pan) and the clamped pan.
function viewBox(frameW, frameH, area, { zoom, panX, panY, moved }) {
    const fit = Math.min(area.w / frameW, area.h / frameH);
    const scale = fit * zoom;
    const width = frameW * scale, height = frameH * scale;
    const left = placeAxis(width, area.x, area.w, panX, moved);
    const top = placeAxis(height, area.y, area.h, panY, moved);
    return { left, top, width, height, scale, zoom, panX: left, panY: top };
}

// The view while two fingers are down. g0: the picture when they touched (zoom, left, top) and
// the point between the fingers (cx, cy). ratio: the fingers' distance now / then. dx, dy: the
// point between them has moved this far. The content under the point stays under it.
function pinchView(g0, ratio, dx, dy) {
    const zoom = clampZoom(g0.zoom * ratio);
    const k = zoom / g0.zoom;
    return {
        zoom,
        panX: g0.cx + dx - (g0.cx - g0.left) * k,
        panY: g0.cy + dy - (g0.cy - g0.top) * k,
    };
}

// The trackpad pointer: a finger moves it by its own distance, on the screen, so by 1/scale in
// frame pixels. It stays inside the frame.
function moveCursor(cur, dx, dy, scale, frameW, frameH) {
    const x = Math.round(cur.x + dx / scale), y = Math.round(cur.y + dy / scale);
    return { x: Math.min(Math.max(x, 0), frameW - 1), y: Math.min(Math.max(y, 0), frameH - 1) };
}

// Backspace and Enter on a phone keyboard arrive as input types, not as text (as in the older viewer)
function inputTypeKeysym(inputType) {
    return { deleteContentBackward: BACKSPACE, insertLineBreak: RETURN, insertParagraph: RETURN }[inputType] || null;
}

// the older viewer starts in direct touch; so does this one
const parseMode = (s) => (s === 'trackpad' ? 'trackpad' : 'direct');
const MODE_HINT = {
    trackpad: 'One finger: move the pointer. Tap: click. Two fingers: right click (tap) and scroll (drag). Pinch: zoom.',
    direct: 'Tap anywhere to click. Press and hold: right click. Drag: drag. Two fingers: zoom and move.',
};

const dist = (a, b) => Math.hypot(a.x - b.x, a.y - b.y);
const mid = (a, b) => ({ x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 });

// Reads finger events into actions. update(kind, touches, now): kind is 'start', 'move', 'end' or
// 'cancel'; touches are ALL fingers down after the event ({id, x, y}, page pixels); now in ms.
// tick(now) is called from a timer while a finger is down (the long press). Actions:
//   {type:'move', dx, dy}              trackpad: move the pointer (screen px)
//   {type:'click', x, y}               left click (trackpad: at the pointer, direct: at x, y)
//   {type:'rightclick', x, y}          trackpad: two-finger tap; direct: long press
//   {type:'dragStart'|'dragMove'|'dragEnd', x, y}   direct: a one-finger drag with the left button
//   {type:'twoStart', cx, cy}          two fingers touched: take a snapshot of the view
//   {type:'view', ratio, dx, dy}       pinch and pan since twoStart (see pinchView)
//   {type:'scroll', notches}           trackpad two-finger drag; positive = wheel up (fingers moved down)
class TouchGestures {
    constructor({ mode = 'trackpad' } = {}) {
        this.mode = mode;
        this.reset();
    }

    setMode(mode) { this.mode = mode; }

    reset() {
        this.phase = 'idle';   // idle | one | two | ignore
        this.last = null;
    }

    update(kind, touches, now) {
        const out = [];
        const n = touches.length;
        if (kind === 'cancel') {
            this.endDrag(out);
            this.reset();
            return out;
        }
        if (kind === 'start') {
            if (this.phase === 'idle' && n === 1) {
                this.phase = 'one';
                this.p0 = { x: touches[0].x, y: touches[0].y };
                this.last = this.p0;
                this.t0 = now;
                this.moved = false;
                this.long = false;
                this.drag = false;
            } else if (n === 2 && (this.phase === 'one' || this.phase === 'idle')) {
                this.endDrag(out);
                this.phase = 'two';
                this.d0 = dist(touches[0], touches[1]) || 1;
                this.c0 = mid(touches[0], touches[1]);
                this.cLast = this.c0;
                this.t2 = now;
                this.kind = null;      // 'pinch' | 'scroll' once the fingers moved enough
                this.twoMoved = false;
                this.scrollAcc = 0;
                out.push({ type: 'twoStart', cx: this.c0.x, cy: this.c0.y });
            } else if (n >= 2) {
                this.endDrag(out);
                this.phase = 'ignore';
            }
            return out;
        }
        if (kind === 'move') {
            if (this.phase === 'one' && n === 1) this.moveOne(touches[0], out);
            else if (this.phase === 'two' && n === 2) this.moveTwo(touches[0], touches[1], out);
            return out;
        }
        // end
        if (this.phase === 'one' && n === 0) {
            if (this.drag) this.endDrag(out);
            else if (!this.moved && !this.long) out.push({ type: 'click', x: this.p0.x, y: this.p0.y });
            this.reset();
        } else if (this.phase === 'two' && n < 2) {
            if (!this.twoMoved && this.mode === 'trackpad' && now - this.t2 <= TWO_TAP_MS) {
                out.push({ type: 'rightclick', x: this.c0.x, y: this.c0.y });
            }
            this.phase = n === 0 ? 'idle' : 'ignore';
        } else if (n === 0) {
            this.reset();
        }
        return out;
    }

    moveOne(t, out) {
        if (!this.moved) {
            if (Math.hypot(t.x - this.p0.x, t.y - this.p0.y) <= TAP_SLOP) return;
            this.moved = true;
            if (this.long) return;           // the long press already happened: the finger is only resting
            if (this.mode === 'direct') {
                this.drag = true;
                out.push({ type: 'dragStart', x: this.p0.x, y: this.p0.y });
            }
        }
        if (this.long) return;
        if (this.mode === 'direct') {
            out.push({ type: 'dragMove', x: t.x, y: t.y });
        } else {
            out.push({ type: 'move', dx: t.x - this.last.x, dy: t.y - this.last.y });
        }
        this.last = { x: t.x, y: t.y };
    }

    moveTwo(a, b, out) {
        const d = dist(a, b), c = mid(a, b);
        this.scrollAcc += c.y - this.cLast.y;
        this.cLast = c;
        const dd = Math.abs(d - this.d0), dc = Math.hypot(c.x - this.c0.x, c.y - this.c0.y);
        if (!this.kind && Math.max(dd, dc) > TWO_SLOP) {
            this.twoMoved = true;
            this.kind = this.mode === 'direct' || dd >= dc ? 'pinch' : 'scroll';
        }
        if (this.kind === 'pinch') {
            out.push({ type: 'view', ratio: d / this.d0, dx: c.x - this.c0.x, dy: c.y - this.c0.y });
        } else if (this.kind === 'scroll') {
            const notches = Math.trunc(this.scrollAcc / SCROLL_PX);
            if (notches) {
                this.scrollAcc -= notches * SCROLL_PX;
                out.push({ type: 'scroll', notches: Math.min(Math.max(notches, -8), 8) });
            }
        }
    }

    endDrag(out) {
        if (this.drag) { this.drag = false; out.push({ type: 'dragEnd', x: this.last.x, y: this.last.y }); }
    }

    // The long press: direct mode, one finger down and still for LONG_PRESS_MS
    tick(now) {
        if (this.phase !== 'one' || this.moved || this.long || this.mode !== 'direct') return [];
        if (now - this.t0 < LONG_PRESS_MS) return [];
        this.long = true;
        return [{ type: 'rightclick', x: this.p0.x, y: this.p0.y }];
    }
}

const api = { ZOOM_MIN, ZOOM_MAX, LONG_PRESS_MS, clampZoom, viewBox, pinchView, moveCursor, inputTypeKeysym, parseMode, MODE_HINT, TouchGestures };
if (typeof module !== 'undefined' && module.exports) module.exports = api;
else (typeof window !== 'undefined' ? window : globalThis).ScreenTouch = api;
})();
