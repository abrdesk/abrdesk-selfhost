// The phone's special-keys bar (index.html, owner 2026-11-02; tests in
// web/test/special-keys.test.js). Ctrl, Alt, Shift and the Windows key behave like a
// phone keyboard's Shift: one tap = the next key only ("once"), a second tap = locked,
// a third = off; pressed and held = on while the finger stays.
const SK_ORDER = ['ctrl', 'alt', 'shift', 'super'];
const SK_KEYSYM = { ctrl: 0xffe3, alt: 0xffe9, shift: 0xffe1, super: 0xffeb };

function skModifiers() {
    const st = { ctrl: 'off', alt: 'off', shift: 'off', super: 'off' };
    const held = { ctrl: false, alt: false, shift: false, super: false };
    const NEXT = { off: 'once', once: 'locked', locked: 'off' };
    return {
        tap(m) { st[m] = NEXT[st[m]]; },
        hold(m, down) { held[m] = down; },
        state(m) { return held[m] ? 'held' : st[m]; },
        active() { return SK_ORDER.filter((m) => held[m] || st[m] !== 'off'); },
        // A key went with them: the one-key ones are done
        used() { for (const m of SK_ORDER) if (st[m] === 'once') st[m] = 'off'; },
        clear() { for (const m of SK_ORDER) { st[m] = 'off'; held[m] = false; } },
    };
}

// The key for a character typed on the phone while a modifier is on. Latin: its own
// key (uppercase = the letter's key with Shift). Persian: the key in the same place on
// the desktop's keyboard (faKeymap: char -> [US keysym, shift]), as a real keyboard does.
function skKeyOf(ch, faKeymap) {
    const cp = ch.codePointAt(0);
    if (ch >= 'A' && ch <= 'Z') return { keysym: cp + 32, shift: true };
    if (cp >= 0x20 && cp < 0x7f) return { keysym: cp, shift: false };
    const fa = faKeymap && faKeymap[ch];
    if (fa) return { keysym: fa[0], shift: !!fa[1] };
    return null;
}

// Key events [pressed (1/0), keysym]: the modifiers down, the key, then all up in reverse
function skCombo(mods, keysym, shift = false) {
    const list = SK_ORDER.filter((m) => mods.includes(m) || (m === 'shift' && shift));
    const down = list.map((m) => [1, SK_KEYSYM[m]]);
    const up = list.slice().reverse().map((m) => [0, SK_KEYSYM[m]]);
    return [...down, [1, keysym], [0, keysym], ...up];
}

// The bar's keys: two fixed rows of SK_COLUMNS, like Termux's extra keys (owner
// 2026-11-11, card 42). Every key is always in view and the columns line up:
// ↑ above ↓ with ← and → beside it, Home and End beside ↑, PgUp above PgDn. Fn swaps the
// two rows for a second layer in the same place; ⌨ closes the phone keyboard.
// A key: { label, kind: key | mod | combo | fn | hide, value, aria, repeat, extra }; null = an empty place.
const SK_COLUMNS = 9;

function skLayout(os) {
    const key = (label, value, repeat = false, aria) => ({ label, kind: 'key', value, repeat, aria });
    const mod = (label, value, aria) => ({ label, kind: 'mod', value, aria });
    const combo = (label, value, extra) => ({ label, kind: 'combo', value, extra });
    const F = (n) => key('F' + n, 0xffbe + n - 1);
    const fn = { label: 'Fn', kind: 'fn', aria: 'fnKeys' };
    const hide = { label: '⌨', kind: 'hide', aria: 'hideKeyboard' };
    const main = [
        [key('Esc', 0xff1b), mod('Shift', 'shift'), mod('Win', 'super', 'winKey'), key('Del', 0xffff, true),
            key('Home', 0xff50), key('↑', 0xff52, true), key('End', 0xff57), key('PgUp', 0xff55), fn],
        [key('Tab', 0xff09), mod('Ctrl', 'ctrl'), mod('Alt', 'alt'), key('↵', 0xff0d, true, 'enterKey'),
            key('←', 0xff51, true), key('↓', 0xff54, true), key('→', 0xff53, true), key('PgDn', 0xff56), hide],
    ];
    const fnLayer = [
        [F(1), F(2), F(3), F(4), F(5), F(6), combo('Ctrl+C', 0x63, ['ctrl']), combo('Ctrl+V', 0x76, ['ctrl']), fn],
        [F(7), F(8), F(9), F(10), F(11), F(12), combo('Ctrl+Z', 0x7a, ['ctrl']), combo('Alt+Tab', 0xff09, ['alt']),
            os === 'windows' ? combo('Ctrl+Alt+Del', 0xffff, ['ctrl', 'alt']) : hide],
    ];
    return { main, fn: fnLayer };
}

// Whether the phone keyboard is up, from the visible height (visualViewport). The phone can
// close its keyboard by itself (back button, swipe down) and the hidden input keeps the
// focus: no blur comes, so the bar would stay on top of the ⌨️ button that closes it
// (owner, 2026-11-13). update(pageHeight, visibleHeight) says 'open' when a keyboard
// came up, 'closed' once when it went away, else null. The full height is the tallest
// seen (some phones shrink the page with the keyboard); reset() after the phone turns.
const SK_KB_OPEN_PX = 150, SK_KB_CLOSED_PX = 100;
function skKeyboardWatch() {
    let full = 0, open = false;
    return {
        update(pageH, visibleH) {
            full = Math.max(full, pageH, visibleH);
            const gap = full - visibleH;
            if (!open && gap >= SK_KB_OPEN_PX) { open = true; return 'open'; }
            if (open && gap < SK_KB_CLOSED_PX) { open = false; return 'closed'; }
            return null;
        },
        reset() { full = 0; open = false; },
    };
}

if (typeof module !== 'undefined') {
    module.exports = {
        modifiers: skModifiers, keyOf: skKeyOf, combo: skCombo, layout: skLayout,
        KEYSYM: SK_KEYSYM, ORDER: SK_ORDER, COLUMNS: SK_COLUMNS, keyboardWatch: skKeyboardWatch,
    };
}
