// Input and picture mapping for the screen/1 viewer (screen-viewer.js; docs/home/R4-viewer.md).
// Pure: no DOM, no WebSocket. Where the picture sits on the page, page points to frame pixels,
// mouse and wheel to protocol fields, typed text to keysyms, what is held and released on blur,
// and the clipboard limit (SCREEN-PROTOCOL 2.2). Tests: web/test/screen-input.test.js.
// Loaded as a classic script (window.ScreenInput) or as a CommonJS module.
(function () {
'use strict';

const dep = typeof module !== 'undefined' && module.exports ? require('./view-fit.js') : (typeof window !== 'undefined' ? window : globalThis);
const placeAxis = dep.placeAxis;

const MAX_COORD = 8191;                 // SCREEN-PROTOCOL 2.2: pointer x and y, 0 to 8191
const SHIFT_L = 0xffe1, ALT_R = 0xffea, RETURN = 0xff0d, TAB = 0xff09;
const UNICODE = 0x01000000;              // X11: a Unicode keysym is 0x01000000 + code point
const CONTROL_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/;   // as the codec: TAB, LF, CR allowed

// Where the picture is drawn in a room (roomW x roomH, CSS pixels): fitted, centred (view-fit.js)
function fitBox(frameW, frameH, roomW, roomH) {
    const scale = Math.min(roomW / frameW, roomH / frameH);
    const width = frameW * scale;
    const height = frameH * scale;
    return { left: placeAxis(width, 0, roomW, 0, false), top: placeAxis(height, 0, roomH, 0, false), width, height };
}

// A point on the page (relative to the room) to frame pixels; null outside the picture
function framePoint(x, y, box, frameW, frameH) {
    if (x < box.left || y < box.top || x > box.left + box.width || y > box.top + box.height) return null;
    const fx = Math.round(((x - box.left) / box.width) * frameW);
    const fy = Math.round(((y - box.top) / box.height) * frameH);
    return {
        x: Math.min(Math.max(fx, 0), Math.min(frameW - 1, MAX_COORD)),
        y: Math.min(Math.max(fy, 0), Math.min(frameH - 1, MAX_COORD)),
    };
}

// The size the viewer's points are at (the review of 967ba20, blockers 2 and 3): the first picture it drew
// after its relay's hello (the device knows it: it sent that picture), else the canvas. Without a change of
// the picture's size (rate control off) it is the drawn size, as on main.
function inputBase(base, canvasW, canvasH) {
    return base ? { width: base.width, height: base.height } : { width: canvasW, height: canvasH };
}

// A point at the input base, on the page: where framePoint would take it from (the trackpad's cursor is
// drawn there; the picture's box may be a smaller drawn size: the review of 209fc06, item 9)
function pagePoint(p, box, base) {
    return { x: box.left + (p.x * box.width) / base.width, y: box.top + (p.y * box.height) / base.height };
}

// Guacamole.Mouse.State buttons as the protocol's mask (SCREEN-PROTOCOL 2.2): bit 0 left, bit 1 middle,
// bit 2 right. Bits 3 (back) and 4 (forward) are defined by the protocol but this viewer never sets them;
// the wheel is not a button (it is `wheel`).
function buttonsMask(st) {
    return (st.left ? 1 : 0) | (st.middle ? 2 : 0) | (st.right ? 4 : 0);
}

// Wheel movement as notches, positive = up (SCREEN-PROTOCOL 2.2). A browser's wheel delta is
// pixels (mode 0: about 100 per notch), lines (1) or pages (2). Any movement is at least one
// notch in its direction (a trackpad sends small deltas); the protocol limit is 8.
function wheelNotches(deltaY, deltaMode) {
    if (!deltaY) return 0;
    const units = deltaMode === 0 ? Math.abs(deltaY) / 100 : Math.abs(deltaY);
    const n = Math.min(Math.max(Math.round(units), 1), 8);
    return deltaY < 0 ? n : -n;
}

// Text typed on the page to key events [{keysym, down}], in order.
// typing 'unicode' (default): a character goes as its own keysym when it is Latin-1 or ASCII,
// else as a Unicode keysym. The device maps it (the helper's choice; works where the desktop has
// no key for the character, as on Windows).
// typing 'layout': a Persian letter is the key of the same place on the desktop's Persian layout
// (faKeymap: char -> [US keysym, shift], fa-keymap.js), typed while the group key (Right Alt) is
// held. Use it where the device's keyboard layout is us,ir (the Linux desktop).
function typedKeysyms(text, { typing = 'unicode', faKeymap = null, groupKey = ALT_R } = {}) {
    const out = [];
    const press = (keysym) => { out.push({ keysym, down: true }, { keysym, down: false }); };
    for (const raw of text.replace(/\r\n?/g, '\n')) {
        if (raw === '\n') { press(RETURN); continue; }
        if (raw === '\t') { press(TAB); continue; }
        const cp = raw.codePointAt(0);
        if (typing === 'layout' && faKeymap && Object.prototype.hasOwnProperty.call(faKeymap, raw)) {
            const [keysym, shift] = faKeymap[raw];
            out.push({ keysym: groupKey, down: true });
            if (shift) out.push({ keysym: SHIFT_L, down: true });
            press(keysym);
            if (shift) out.push({ keysym: SHIFT_L, down: false });
            out.push({ keysym: groupKey, down: false });
            continue;
        }
        press(cp < 0x80 || (cp >= 0xa0 && cp <= 0xff) ? cp : UNICODE + cp);
    }
    return out;
}

// What the viewer holds down and where the pointer is, so that blur (or a pause, or the end)
// releases all of it (N4). Each method returns the messages to send: {name, fields}.
class HeldInput {
    constructor() {
        this.keys = new Set();
        this.buttons = 0;
        this.x = 0;
        this.y = 0;
    }

    key(keysym, down) {
        if (down) this.keys.add(keysym);
        else this.keys.delete(keysym);
        return [{ name: 'key', fields: { keysym, down } }];
    }

    pointer(x, y, buttons, wheel = 0) {
        this.x = x;
        this.y = y;
        this.buttons = buttons;
        return [{ name: 'pointer', fields: { x, y, buttons, wheel } }];
    }

    // Every held key goes up, and the held buttons go up at the last position
    releaseAll() {
        const out = [];
        for (const keysym of this.keys) out.push({ name: 'key', fields: { keysym, down: false } });
        this.keys.clear();
        if (this.buttons) {
            out.push({ name: 'pointer', fields: { x: this.x, y: this.y, buttons: 0, wheel: 0 } });
            this.buttons = 0;
        }
        return out;
    }
}

// Clipboard text the viewer may send: 1 to 4096 bytes of UTF-8, no control character but TAB,
// LF and CR (SCREEN-PROTOCOL 2.2). Returns the text, or null when it may not be sent.
const utf8 = new TextEncoder();
function clipboardText(text) {
    if (typeof text !== 'string' || text.length === 0) return null;
    if (CONTROL_RE.test(text)) return null;   // CONTROL_RE includes NUL
    const n = utf8.encode(text).length;
    return n >= 1 && n <= 4096 ? text : null;
}

const api = { fitBox, framePoint, inputBase, pagePoint, buttonsMask, wheelNotches, typedKeysyms, HeldInput, clipboardText, MAX_COORD, KEYSYM: { SHIFT_L, ALT_R, RETURN, TAB } };
if (typeof module !== 'undefined' && module.exports) module.exports = api;
else (typeof window !== 'undefined' ? window : globalThis).ScreenInput = api;
})();
