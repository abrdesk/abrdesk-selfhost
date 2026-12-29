// Shared desktop: who is connected, who owns the desktop, who edits it.
// Pure logic (no sockets, injectable clock and timers), used by server.js.
//
// A participant is one device (browser tab) of a user; a user may be here on several
// devices at once (approved 2026-10-22): all of them see the desktop, one of them may
// hold control, and the user moves control between their own devices without asking.
//
// Roles (product plan, approved 2026-10-22):
//   owner   the USSO user the desktop belongs to. Sets the resolution, can always take
//           control back, can remove guests.
//   editor  exactly one device; only its input reaches the desktop. The owner's device is
//           the editor until they hand control over.
//   viewer  everyone else: sees the desktop and the others' cursors.
// Control moves to another user only by consent: a viewer asks, the current editor
// accepts (or the request expires after REQUEST_TTL_MS). The editor can give it back; the
// owner can take it back at any time. An editing device that disconnects for
// EDITOR_GRACE_MS loses control to another device of the same user, else to the owner.
// When all of the owner's devices are gone for OWNER_GRACE_MS the session ends: guests
// are removed (they may come back when the owner is there again).
// Each user's "active device" is the one that last held control (or their only one): it
// plays the sound, and the owner's active device sets the desktop's size.
// Each participant also has a level from the session's ACL (permissions.js): only EDIT and
// above may ask for control; POINT and above show their cursor; anonymous viewers of a
// public link are VIEW and appear to others only as a count.
// The owner is first only while they really work (owner, 2026-11-29): with idleMs, the device
// in control that sent no input for idleMs (or went offline) is idle, and a person who may
// control takes it at once instead of asking. A request is answered by any online device of the
// user in control (the owner's phone while their forgotten computer holds it).
const { EventEmitter } = require('events');
const { Level } = require('./permissions');

const COLORS = ['#f43f5e', '#22c55e', '#3b82f6', '#f59e0b', '#a855f7', '#14b8a6', '#ec4899', '#84cc16'];
const MAX_PARTICIPANTS = 10;

class ShareSession extends EventEmitter {
    // sharedScreen(): this room is a shared screen (RC-share: MEDIA_FANOUT on a cloud computer on link's screen). Only
    // there do the control successor and the 'nobody in control' release apply; elsewhere control goes back to the
    // creator's device as before (r5.1 2.6; Codex round 3).
    constructor({ ownerId, ownerGraceMs = 60000, editorGraceMs = 10000, requestTtlMs = 30000, keepWithoutOwner = false, idleMs = 0,
        now = Date.now, setTimer = setTimeout, clearTimer = clearTimeout, sharedScreen = () => false } = {}) {
        super();
        if (!ownerId) throw new Error('ShareSession needs the owner user id');
        Object.assign(this, { ownerId, ownerGraceMs, editorGraceMs, requestTtlMs, keepWithoutOwner, idleMs, now, setTimer, clearTimer, sharedScreen });
        this.participants = new Map();   // pid -> { pid, userId, name, device, color, isOwner, online, timer }
        this.editor = null;              // pid
        this.request = null;             // { from, expires, timer }
        this.inputAt = 0;                // the last input of the device in control
        this.idle = false;               // that device sent nothing for idleMs
        this.idleTimer = null;
        this.lastActive = new Map();     // userId -> the pid that last held control
        this.controlSeq = new Map();     // pid -> when it last took control (a growing number, not Map order)
        this.seq = 0;
        this.epoch = 0;                  // the number of the current grant of control (any change of editor, round 7)
        this.colors = new Map();         // userId -> color: all of a user's devices look alike
        this.nextColor = 0;
        // The desktop's resolution, set by the owner from any device: 'auto' (the active
        // device's window) or a fixed 'WxH'. null until the owner's first device says.
        this.resolution = null;
    }

    static pid(userId, tab) { return userId + ':' + tab; }

    devicesOf(userId) { return [...this.participants.values()].filter(p => p.userId === userId); }

    // The device that last held control, if it is still here; else one that is online
    activeDevice(userId) {
        const last = this.participants.get(this.lastActive.get(userId));
        const devices = this.devicesOf(userId);
        if (last && (last.online || !devices.some(d => d.online))) return last;
        return devices.find(d => d.online) || devices[0] || null;
    }

    get owner() { return this.activeDevice(this.ownerId); }
    get ownerOnline() { return this.devicesOf(this.ownerId).some(p => p.online); }

    isOwnerUser(userId) { return userId === this.ownerId; }

    // Input from this participant may reach the desktop. Before anyone has joined the
    // presence channel (or if it failed), the owner alone is the editor.
    isEditor(pid, userId) {
        if (this.editor) return this.editor === pid;
        return this.isOwnerUser(userId);
    }

    // Only the owner's active device sizes the desktop (its window, when 'auto'):
    // the editor while the owner edits, otherwise the owner's device that last did
    isSizer(pid, userId) {
        if (!this.isOwnerUser(userId)) return false;
        const o = this.owner;
        return !o || o.pid === pid;
    }

    // The owner picks the desktop's resolution for all of their devices
    setResolution(pid, value) {
        const p = this.participants.get(pid);
        if (!p || !p.isOwner) return { ok: false, reason: 'not-owner' };
        if (!/^(auto|\d{3,4}x\d{3,4})$/.test(String(value))) return { ok: false, reason: 'bad-resolution' };
        this.resolution = value;
        this._changed();
        return { ok: true };
    }

    // Desktop clipboard and files: the owner always, otherwise only the current editor
    mayUseDesktopData(userId) {
        if (this.isOwnerUser(userId)) return true;
        const e = this.editor && this.participants.get(this.editor);
        return !!(e && e.userId === userId);
    }

    // -> { ok: true, pid } | { ok: false, reason }
    // level: the user's level in the session they came through (owner: always OWNER).
    // anonymous: a public-link viewer who is not signed in (counted, not listed).
    connect({ userId, tab, name, level, anonymous = false, via = null, device = null }) {
        const pid = ShareSession.pid(userId, tab);
        const isOwner = this.isOwnerUser(userId);
        const lvl = isOwner ? Level.OWNER : (level ?? Level.EDIT);
        if (lvl < Level.VIEW) return { ok: false, reason: 'no-access' };
        let p = this.participants.get(pid);
        if (!p) {
            if (!isOwner && this.participants.size >= MAX_PARTICIPANTS) return { ok: false, reason: 'full' };
            if (!this.colors.has(userId)) this.colors.set(userId, COLORS[this.nextColor++ % COLORS.length]);
            p = { pid, userId, name: name || 'User', device: null, color: this.colors.get(userId), isOwner, online: false, timer: null, level: lvl, anonymous: !!anonymous };
            this.participants.set(pid, p);
        }
        if (name) p.name = name;
        if (device) p.device = String(device).slice(0, 24);
        if (!isOwner) p.level = lvl;
        p.via = via;                                      // the session (share link) they came through
        p.online = true;
        if (p.timer) { this.clearTimer(p.timer); p.timer = null; }
        // The owner's first device takes control; a further device only watches until the
        // owner moves control there ("continue here")
        if (isOwner && (!this.editor || !this.participants.has(this.editor))) this._setEditor(pid);
        this._changed();
        return { ok: true, pid };
    }

    disconnect(pid) {
        const p = this.participants.get(pid);
        if (!p || !p.online) return;
        p.online = false;
        if (p.timer) this.clearTimer(p.timer);
        const drop = () => { this._remove(pid, 'gone'); this._changed(); };
        if (p.isOwner && !this.ownerOnline && !this.keepWithoutOwner) {
            // The owner's last device: wait for them, then end the session for the guests
            // (unless another of their devices came meanwhile)
            p.timer = this.setTimer(() => (this.ownerOnline ? drop() : this.end('owner-left')), this.ownerGraceMs);
        } else {
            p.timer = this.setTimer(drop, this.editorGraceMs);
        }
        this._changed();
    }

    // The owner stayed away: everyone else goes, control is the owner's again
    end(reason) {
        for (const p of [...this.participants.values()]) {
            // the reason the server acts on stays 'ended'; the cause tells the guest's page why
            if (!p.isOwner) this._remove(p.pid, 'ended', reason);
            else if (!p.online) this._remove(p.pid, reason);
        }
        const o = this.owner;
        this._setEditor(o ? o.pid : null);
        this._clearRequest();
        this._changed();
    }

    // Input from a device reached the desktop: the editor is at work
    touch(pid) {
        if (pid !== this.editor) return;
        this.inputAt = this.now();
        if (this.idle) { this.idle = false; this._armIdle(); this._changed(); }
    }

    // The device in control may be taken without asking (offline, or no input for idleMs)
    editorIdle() {
        if (!this.idleMs) return false;
        const e = this.editor && this.participants.get(this.editor);
        return !e || !e.online || this.idle;
    }

    // -> { ok } | { ok: false, reason }
    requestControl(pid) {
        const p = this.participants.get(pid);
        if (!p || !p.online) return { ok: false, reason: 'unknown' };
        if (p.level < Level.EDIT) return { ok: false, reason: 'not-allowed' };
        if (this.editor === pid) return { ok: false, reason: 'already-editor' };
        // A lent computer (home, owner 2026-11-26) with its owner away: nobody could answer, so a
        // person who may control takes it when no one online holds it. The owner takes it back any time.
        let free = this.editorIdle();
        // the shared screen with nobody in control (a release with no successor): any EDIT tab takes it at once
        if (this._shared(pid) && (!this.editor || !this.participants.has(this.editor))) free = true;
        if (this.keepWithoutOwner && !this.ownerOnline) {
            const e = this.editor && this.participants.get(this.editor);
            if (!e || !e.online) free = true;
        }
        if (free) { this._clearRequest(); this._setEditor(pid); this._changed(); return { ok: true }; }
        if (this.request && this.request.from !== pid) return { ok: false, reason: 'busy' };
        this._clearRequest();
        const timer = this.setTimer(() => { this._clearRequest(); this._changed(); }, this.requestTtlMs);
        this.request = { from: pid, expires: this.now() + this.requestTtlMs, timer };
        this._changed();
        return { ok: true };
    }

    // A lent computer nobody online has in control, its owner away: the person at it gets control by
    // using it, as they would by asking (requestControl). -> whether pid is the editor now
    takeIfFree(pid) {
        if (this.editor === pid) return true;
        if (!this.keepWithoutOwner || this.ownerOnline) return false;
        const e = this.editor && this.participants.get(this.editor);
        if (e && e.online) return false;
        return this.requestControl(pid).ok;
    }

    cancelRequest(pid) {
        if (!this.request || this.request.from !== pid) return { ok: false, reason: 'no-request' };
        this._clearRequest();
        this._changed();
        return { ok: true };
    }

    // The current editor answers a request, or another online device of the same user
    answer(pid, accept) {
        if (!this.request) return { ok: false, reason: 'no-request' };
        const me = this.participants.get(pid), e = this.editor && this.participants.get(this.editor);
        const mine = !!me && me.online && !!e && e.userId === me.userId;
        if (this.editor !== pid && !mine) return { ok: false, reason: 'not-editor' };
        const from = this.request.from;
        this._clearRequest();
        const asker = this.participants.get(from);
        if (accept && asker && asker.online && asker.level >= Level.EDIT) this._setEditor(from);
        this._changed();
        return { ok: true };
    }

    // The editor hands control back to the owner. On the shared screen: to the successor (the creator online, else an
    // online admin); with none, nobody is in control (the owner, or any EDIT tab at once, may take it)
    release(pid) {
        if (this.editor !== pid) return { ok: false, reason: 'not-editor' };
        if (this._shared(pid)) {
            const p = this.participants.get(pid);
            const next = this._successor(p ? p.userId : null);
            this._setEditor(next && next !== pid ? next : null);
            this._changed();
            return { ok: true };
        }
        const o = this.owner;
        if (!o || o.pid === pid) return { ok: false, reason: 'owner-is-editor' };
        this._setEditor(o.pid);
        this._changed();
        return { ok: true };
    }

    // The rule is decided per tab (Codex round 5): the tab in question is connected to the shared screen. gone: the tab's
    // presence closed and its disconnect timeout passed (round 7: only then may a tab without media count as shared)
    _shared(pid, gone = false) { try { return !!this.sharedScreen(pid, gone); } catch (e) { return false; } }
    // Where control goes when it leaves a device for good: the successor on the shared screen; elsewhere the creator's
    // device, online or not, as before
    _next(exceptUser, pid, gone = false) {
        if (this._shared(pid, gone)) return this._successor(exceptUser);
        const o = this.owner;
        return o ? o.pid : null;
    }

    // The owner takes control back, no questions asked, onto the device they press it on
    take(pid) {
        const p = this.participants.get(pid);
        if (!p || !p.isOwner) return { ok: false, reason: 'not-owner' };
        if (this.request) this._clearRequest();
        this._setEditor(pid);
        this._changed();
        return { ok: true };
    }

    // "Continue on this device": a user moves control between their own devices, no
    // consent needed (it stays with the same person). For the owner it is also "take".
    continueHere(pid) {
        const p = this.participants.get(pid);
        if (!p || !p.online) return { ok: false, reason: 'unknown' };
        if (p.isOwner) return this.take(pid);
        // the tab itself must be allowed to control (its own share's level): a VIEW tab never takes it over
        if (p.level < Level.EDIT) return { ok: false, reason: 'not-allowed' };
        const e = this.editor && this.participants.get(this.editor);
        if (!e || e.userId !== p.userId) return { ok: false, reason: 'not-yours' };
        this._setEditor(pid);
        this._changed();
        return { ok: true };
    }

    kick(pid, target) {
        const p = this.participants.get(pid);
        const t = this.participants.get(target);
        if (!p || !p.isOwner) return { ok: false, reason: 'not-owner' };
        if (!t || t.isOwner) return { ok: false, reason: 'bad-target' };
        for (const d of this.devicesOf(t.userId)) this._remove(d.pid, 'kicked');   // the person, on every device
        this._changed();
        return { ok: true };
    }

    // The owner changed a user's level in the ACL: it applies at once to every tab of that
    // user. Below EDIT they lose control and their request; NONE removes them.
    setUserLevel(userId, level) {
        let changed = false;
        for (const p of [...this.participants.values()]) {
            if (p.userId === userId && !p.isOwner) changed = this._applyLevel(p, level) || changed;
        }
        if (changed) this._changed();
    }

    // Recompute the level of everyone who came through one session (its ACL, public link
    // or open/closed state changed). levelFor(p) -> the participant's new level.
    reapplySession(sessionId, levelFor) {
        let changed = false;
        for (const p of [...this.participants.values()]) {
            if (p.via === sessionId && !p.isOwner) changed = this._applyLevel(p, levelFor(p)) || changed;
        }
        if (changed) this._changed();
    }

    _applyLevel(p, level) {
        if (level < Level.VIEW) { this._remove(p.pid, 'revoked'); return true; }
        if (p.level === level) return false;
        p.level = level;
        if (level < Level.EDIT) {
            if (this.request && this.request.from === p.pid) this._clearRequest();
            if (this.editor === p.pid) this._setEditor(this._next(p.userId, p.pid));
        }
        return true;
    }

    // The control successor (docs/home/RC-share.md r5.1 2.6): the creator's active device if the creator is
    // online; else the online owner by isOwnerUser (a workspace admin) that held control last; else nobody.
    // Never a device of `exceptUser`.
    // Only on the shared screen, and only a tab with a live media connection there can take control (round 7): the
    // creator's (its active device first), else an admin's (the one that held control last), else nobody.
    _successor(exceptUser = null) {
        const can = (p) => !!p && p.online && p.userId !== exceptUser && this._shared(p.pid);
        const latest = (list) => list.reduce((best, p) => (!best || (this.controlSeq.get(p.pid) || 0) > (this.controlSeq.get(best.pid) || 0) ? p : best), null);
        const o = this.owner;
        if (can(o)) return o.pid;
        const creator = latest(this.devicesOf(this.ownerId).filter(can));
        if (creator) return creator.pid;
        const admin = latest([...this.participants.values()].filter((p) => p.userId !== this.ownerId && this.isOwnerUser(p.userId) && can(p)));
        return admin ? admin.pid : null;
    }

    // A workspace admin lost the role (r5.1 2.6, after room.members dropped them): isOwner is cleared on all their
    // tabs, then control moves off them to the successor (never to their own sibling tab), then each tab gets its
    // own level through its own share (levelFor(p); below VIEW it goes), then one change.
    demoteUser(userId, levelFor) {
        const tabs = this.devicesOf(userId);
        if (!tabs.length) return;
        for (const p of tabs) p.isOwner = false;
        const e = this.editor && this.participants.get(this.editor);
        if (e && e.userId === userId) this._setEditor(this._next(userId, e.pid));
        if (this.request && tabs.some((p) => p.pid === this.request.from)) this._clearRequest();
        for (const p of tabs) {
            let level = Level.NONE;
            try { level = levelFor(p); } catch (err) { level = Level.NONE; }
            p.level = -1; // so _applyLevel applies it even when it equals the old number
            this._applyLevel(p, level);
        }
        this._changed();
    }

    levelOf(pid) { const p = this.participants.get(pid); return p ? p.level : Level.NONE; }

    // What every client sees. Anonymous viewers are only a count. `user` groups a user's
    // devices; `active` marks the device that plays sound (and, for the owner, sizes).
    view() {
        const all = [...this.participants.values()];
        const active = new Set();
        for (const userId of new Set(all.map(p => p.userId))) { const d = this.activeDevice(userId); if (d) active.add(d.pid); }
        return {
            owner: this.owner ? this.owner.pid : null,
            ownerOnline: this.ownerOnline,
            editor: this.editor,
            epoch: this.epoch,
            request: this.request ? { from: this.request.from, expires: this.request.expires } : null,
            editorIdle: this.editorIdle(),
            participants: all.filter(p => !p.anonymous).map(p => ({
                id: p.pid, user: p.userId, name: p.name, device: p.device, color: p.color, isOwner: p.isOwner,
                online: p.online, level: p.level, active: active.has(p.pid),
            })),
            anonymous: all.filter(p => p.anonymous && p.online).length,
            resolution: this.resolution,
        };
    }

    _setEditor(pid) {
        if (this.editor === pid) return;
        const before = this.editor;
        this.editor = pid;
        this.epoch++;
        const p = pid && this.participants.get(pid);
        if (p) { this.lastActive.set(p.userId, pid); this.controlSeq.set(pid, ++this.seq); }
        this.inputAt = this.now();       // a new editor's time starts now
        this.idle = false;
        this._armIdle();
        this.emit('editor', { from: before, to: pid });
    }

    // One timer for the editor's idle time: it fires at the end and re-arms for what is left
    _armIdle() {
        if (this.idleTimer) this.clearTimer(this.idleTimer);
        this.idleTimer = null;
        if (!this.idleMs || !this.editor) return;
        const check = () => {
            this.idleTimer = null;
            const left = this.inputAt + this.idleMs - this.now();
            if (left > 0) { this.idleTimer = this.setTimer(check, left); return; }
            this.idle = true;
            this._changed();
        };
        this.idleTimer = this.setTimer(check, Math.max(0, this.inputAt + this.idleMs - this.now()));
    }

    // Control leaves a device for good: to another online device of the same user, else to the successor
    // (the creator online, else an online admin, else nobody; r5.1 2.6)
    _editorAfter(p, gone = false) {
        // only a sibling that may control itself (its own level, through its own share); a VIEW tab never inherits
        const sibling = this.devicesOf(p.userId).find(d => d.pid !== p.pid && d.online && d.level >= Level.EDIT);
        if (sibling) return sibling.pid;
        const next = this._next(p.userId, p.pid, gone);
        return next !== p.pid ? next : null;
    }

    _remove(pid, reason, cause) {
        const p = this.participants.get(pid);
        if (!p) return;
        if (p.timer) this.clearTimer(p.timer);
        // 'gone': its presence closed and the disconnect timeout passed (the only removal that is a tab gone, round 7)
        const gone = reason === 'gone';
        const next = this.editor === pid ? this._editorAfter(p, gone) : undefined;
        this.participants.delete(pid);
        this.controlSeq.delete(pid);
        if (this.lastActive.get(p.userId) === pid) this.lastActive.delete(p.userId);
        if (this.request && this.request.from === pid) this._clearRequest();
        // the shared screen: _editorAfter's answer as it is (one authority, no fall back to an offline creator);
        // elsewhere as before: the creator's device when that answer is gone
        if (next !== undefined) {
            if (this._shared(pid, gone)) this._setEditor(next && this.participants.has(next) ? next : null);
            else this._setEditor(next && this.participants.has(next) ? next : (this.owner ? this.owner.pid : null));
        }
        this.emit('removed', { pid, userId: p.userId, reason, ...(cause ? { cause } : {}) });
    }

    _clearRequest() {
        if (this.request) this.clearTimer(this.request.timer);
        this.request = null;
    }

    _changed() { this.emit('change', this.view()); }
}

// ---- Guacamole instructions -----------------------------------------------------------
// "4.size,4.1024,3.768;" -- each element is LENGTH.VALUE, lengths count Unicode code
// points. Returns [{ opcode, args, raw }] for the complete instructions in `text` and the
// incomplete rest.
function parseInstructions(text) {
    const out = [];
    let i = 0, start = 0, elements = [];
    while (i < text.length) {
        const dot = text.indexOf('.', i);
        if (dot === -1) break;
        const len = Number(text.slice(i, dot));
        if (!Number.isInteger(len) || len < 0) throw new Error('bad instruction');
        let j = dot + 1;
        for (let n = 0; n < len; n++) {
            if (j >= text.length) { j = -1; break; }
            j += text.codePointAt(j) > 0xffff ? 2 : 1;
        }
        if (j === -1 || j >= text.length) break;        // incomplete
        elements.push(text.slice(dot + 1, j));
        const sep = text[j];
        i = j + 1;
        if (sep === ';') {
            out.push({ opcode: elements[0], args: elements.slice(1), raw: text.slice(start, i) });
            elements = [];
            start = i;
        } else if (sep !== ',') {
            throw new Error('bad instruction');
        }
    }
    return { instructions: out, rest: text.slice(start) };
}

const encodeInstruction = (...parts) => parts.map(p => { const s = String(p); return [...s].length + '.' + s; }).join(',') + ';';

// Browser -> desktop: what a participant may send.
const ALWAYS = new Set(['sync', 'nop', 'ack', 'disconnect']);
function allowFromBrowser(opcode, { isEditor, isSizer }) {
    if (ALWAYS.has(opcode)) return true;
    if (opcode === 'size') return !!isSizer;              // only the owner's active device sizes
    return isEditor;
}

module.exports = { ShareSession, parseInstructions, encodeInstruction, allowFromBrowser, COLORS, MAX_PARTICIPANTS };
