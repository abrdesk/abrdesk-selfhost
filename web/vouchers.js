// Credit codes (vouchers; owner 2026-11-10): the platform owner makes a
// code worth a fixed USD amount; a workspace enters it once and the amount lands in its
// wallet. Built in abrdesk, not the Mirza shop (abrdesk has no cart; charges come straight
// from the wallet).
//
// Money: from the "promo" money-in wallet (abrdesk-promo, may go negative: its total is
// minus all credit given away) to the workspace wallet, one accounting proposal per
// key "voucher:<code>:<workspace>", so a retry, a double click or two tabs never credit twice.
// A use is reserved in the store first (pending), so two workspaces racing for the last use
// cannot both win; a use whose transfer failed stays pending and is settled again (same key)
// by the next try or by settlePending() (every 10 minutes).
//
// Where the money came from (owner 2026-11-15): the owner must choose it for every code, and
// nothing is chosen for them. A gift still comes from "promo"; a code the customer paid for
// (bank transfer, PayPal, Stripe, other) comes from the "manual" money-in wallet
// (abrdesk-manual), so real income is never booked as a gift. The source and the payment
// reference (receipt) stay with the code, ride in the transfer's meta and in every log line.

const CODE_RE = /^[A-Z0-9][A-Z0-9-]{3,31}$/;
const WS_RE = /^[A-Za-z0-9_-]{1,128}$/;
// No 0/O, 1/I/L: codes are read aloud and typed from screenshots
const ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const MAX_AMOUNT = 1000;
const MAX_USES = 10000;
// Where the money of a code came from, and the money-in wallet it moves from
const SOURCES = ['gift', 'iban', 'paypal', 'stripe', 'other'];
const FROM = { gift: 'promo', iban: 'manual', paypal: 'manual', stripe: 'manual', other: 'manual' };
const MAX_RECEIPT = 100;

// A card number in a receipt. Never kept: the receipt is the payment's reference, not the card
// that paid. A card is 13 to 19 digits that pass the Luhn check, found as: one unbroken group of
// digits; a run of digit groups (any non-letter between them: space, dash, dot, slash...) taken
// whole; or four 4-digit groups (4-6-5 for Amex) inside such a run, so digits next to a card do
// not hide it. A run glued to letters (an IBAN: "IR82 0540 ...") is checked for the first only:
// its 4-digit groups would read as a card one time in ten. Persian and Arabic digits count.
const luhn = (d) => {
    let sum = 0;
    for (let i = 0; i < d.length; i++) {
        let n = Number(d[d.length - 1 - i]);
        if (i % 2) { n *= 2; if (n > 9) n -= 9; }
        sum += n;
    }
    return sum % 10 === 0;
};
const isCard = (d) => d.length >= 13 && d.length <= 19 && luhn(d);
const CARD_GROUPS = [[4, 4, 4, 4], [4, 6, 5]];
const asciiDigits = (text) => text.replace(/[\u0660-\u0669\u06f0-\u06f9\uff10-\uff19]/g, (c) => String(c.charCodeAt(0) & 0xf));
function hasCardNumber(text) {
    const t = asciiDigits(text);
    for (const m of t.matchAll(/[0-9]+(?:[^\p{L}\p{N}]+[0-9]+)*/gu)) {
        const groups = m[0].split(/[^0-9]+/);
        if (groups.some(isCard)) return true;
        if (m.index > 0 && /\p{L}/u.test(t[m.index - 1])) continue;   // glued to letters: an IBAN, an id
        if (isCard(groups.join(''))) return true;
        for (let i = 0; i < groups.length; i++) {
            for (const shape of CARD_GROUPS) {
                const part = groups.slice(i, i + shape.length);
                if (part.length === shape.length && part.every((g, k) => g.length === shape[k]) && isCard(part.join(''))) return true;
            }
        }
    }
    return false;
}

const normalizeCode = (v) => {
    const c = typeof v === 'string' ? v.trim().toUpperCase() : '';
    return CODE_RE.test(c) ? c : null;
};

function newCode(rand = require('crypto').randomBytes) {
    const b = rand(8);
    let s = '';
    for (let i = 0; i < 8; i++) s += ALPHABET[b[i] % ALPHABET.length];
    return `ABR-${s.slice(0, 4)}-${s.slice(4)}`;
}

// What the owner's form sends, checked: { code, amount, maxUses, workspaceId, expiresAt, note,
// source, receipt }
function checkNew(b = {}, now = Date.now()) {
    const source = typeof b.source === 'string' ? b.source : '';
    if (!SOURCES.includes(source)) throw new Error(`source: choose where the money came from: ${SOURCES.slice(0, -1).join(', ')} or ${SOURCES.at(-1)}`);
    if (b.receipt != null && typeof b.receipt !== 'string') throw new Error('receipt: the payment reference, as text');
    const receipt = (b.receipt || '').trim() || null;
    if (receipt && source === 'gift') throw new Error('receipt: a gift code has no payment reference; choose where the money came from');
    if (receipt && receipt.length > MAX_RECEIPT) throw new Error(`receipt: at most ${MAX_RECEIPT} characters`);
    if (receipt && hasCardNumber(receipt)) throw new Error('receipt: this looks like a card number; give the payment reference, never the card');
    const code = b.code == null || b.code === '' ? newCode() : normalizeCode(b.code);
    if (!code) throw new Error('code: 4-32 letters, digits or "-"');
    const amount = Math.round(Number(b.amount) * 100) / 100;
    if (!(amount > 0 && amount <= MAX_AMOUNT)) throw new Error(`amount: more than 0, at most ${MAX_AMOUNT} USD`);
    const maxUses = b.maxUses == null || b.maxUses === '' ? 1 : Number(b.maxUses);
    if (!Number.isInteger(maxUses) || maxUses < 1 || maxUses > MAX_USES) throw new Error(`uses: a whole number from 1 to ${MAX_USES}`);
    const ws = typeof b.workspaceId === 'string' ? b.workspaceId.trim() : '';
    if (ws && !WS_RE.test(ws)) throw new Error('workspace: give a workspace id');
    let expiresAt = null;
    if (b.expiresAt != null && b.expiresAt !== '') {
        expiresAt = typeof b.expiresAt === 'number' ? b.expiresAt : Date.parse(b.expiresAt);
        if (!Number.isFinite(expiresAt) || expiresAt <= now) throw new Error('expiry: a date in the future');
    }
    const note = typeof b.note === 'string' ? b.note.trim().slice(0, 200) || null : null;
    return { code, amount, maxUses, workspaceId: ws || null, expiresAt, note, source, receipt };
}

// What the customer is told. A code for another workspace reads as not valid: nobody learns
// that it exists.
const MESSAGES = {
    unknown: 'This code is not valid.',
    other_workspace: 'This code is not valid.',
    disabled: 'This code is no longer active.',
    expired: 'This code has expired.',
    used_up: 'This code has been used up.',
    already_used: 'This workspace has already used this code.',
    too_many: 'Too many wrong codes. Try again in an hour.',
};

// A code in logs and events: enough to tell codes apart, not enough to use one (a multi-use
// code is money for whoever reads it); the owner's panel lists the full codes
// (a short one shows only its end: its first three and last two are nearly all of it)
const masked = (code) => (code ? `${code.length < 9 ? '' : code.slice(0, 3)}…${code.slice(-2)}` : null);

class VoucherRefused extends Error {
    constructor(reason) {
        super(MESSAGES[reason] || 'This code is not valid.');
        Object.assign(this, { name: 'VoucherRefused', reason });
    }
}

// Wrong codes per user: at most `max` in `windowMs` (guessing codes is not worth it)
class Attempts {
    constructor({ max = 10, windowMs = 3600 * 1000 } = {}) { Object.assign(this, { max, windowMs, seen: new Map() }); }
    blocked(user, now = Date.now()) {
        const list = (this.seen.get(user) || []).filter(t => t > now - this.windowMs);
        if (list.length) this.seen.set(user, list); else this.seen.delete(user);
        return list.length >= this.max;
    }
    failed(user, now = Date.now()) { this.seen.set(user, [...(this.seen.get(user) || []), now]); }
}

class Vouchers {
    constructor({ store, accounting, log = () => {}, attempts = new Attempts() }) {
        Object.assign(this, { store, accounting, log, attempts });
        this.settling = new Map();   // key -> the transfer in flight (a double click waits for it)
        this.blockLogged = new Map(); // user -> when a block was last written to the log (one per block window)
    }

    static key(code, workspaceId) { return `voucher:${code}:${workspaceId}`; }

    // The source and receipt of a code for its log lines (nulls: no such code)
    origin(code) {
        const v = code ? this.store.getVoucher(code) : null;
        return { source: v ? v.source : null, receipt: v ? v.receipt : null };
    }

    create(input, by, now = Date.now()) {
        const v = checkNew(input, now);
        if (this.store.getVoucher(v.code)) throw new Error('code: already exists');
        const out = this.store.createVoucher({ ...v, by }, now);
        this.log({ event: 'voucher.created', code: masked(v.code), amount: v.amount, maxUses: v.maxUses, workspace: v.workspaceId, user: by, source: v.source, receipt: v.receipt });
        return out;
    }

    // Enter a code for a workspace: { code, amount, again } (again: settled now after an
    // earlier try failed on our side). Throws VoucherRefused (the customer's side), or the
    // accounting error (ours: the use stays pending and is settled later).
    async redeem(input, workspaceId, userId, now = Date.now()) {
        if (this.attempts.blocked(userId, now)) {
            // Every try while blocked is refused, but the log gets one line per block window: a
            // blocked user must not fill the owner's events list
            const last = this.blockLogged.get(userId);
            if (last === undefined || now - last >= this.attempts.windowMs) {
                this.blockLogged.set(userId, now);
                this.log({ event: 'voucher.redeem', code: masked(normalizeCode(input)), workspace: workspaceId, user: userId, result: 'refused', reason: 'too_many', ...this.origin(normalizeCode(input)) });
            }
            throw new VoucherRefused('too_many');
        }
        const code = normalizeCode(input);
        let r;
        try {
            if (!code) throw Object.assign(new Error('voucher unknown'), { reason: 'unknown' });
            r = this.store.reserveVoucher(code, workspaceId, userId, masked(code), now);
        } catch (e) {
            if (!e.reason) throw e;
            this.attempts.failed(userId, now);
            this.log({ event: 'voucher.redeem', code: masked(code), workspace: workspaceId, user: userId, result: 'refused', reason: e.reason, ...this.origin(code) });
            // A code kept for another workspace answers as an unknown one: nobody learns it exists
            throw new VoucherRefused(e.reason === 'other_workspace' ? 'unknown' : e.reason);
        }
        await this.settle(r.use, userId);
        return { code: r.use.code, amount: r.use.amount, again: r.again };
    }

    // Move the money of a reserved use (its amount was fixed when it was reserved, so every
    // try sends the same transfer under the same key)
    settle(use, by = use.user_id) {
        const key = Vouchers.key(use.code, use.workspace_id);
        if (!this.settling.has(key)) this.settling.set(key, this.transfer(use, by, key).finally(() => this.settling.delete(key)));
        return this.settling.get(key);
    }

    // The transfer of a use: from the money-in wallet of the code's source. A use reserved by a
    // gateway from before codes had a source (legacy_meta, store migration 27: before it, or
    // after a release rollback) was sent to accounting from promo with the old meta; it is sent
    // exactly so again, since the same key with other details is refused there (409) and would
    // never settle. No receipt: the key is left out, not null (a serialiser that drops nulls on
    // either side would turn every retry into a 409).
    static transferOf(use, { source, receipt }) {
        if (!Object.hasOwn(FROM, source || '')) throw new Error(`voucher ${masked(use.code)}: unknown source ${JSON.stringify(source)}; not credited`);
        if (use.legacy_meta) return { from: 'promo', meta: { voucher: use.code } };
        return { from: FROM[source], meta: { voucher: use.code, voucher_source: source, ...(receipt ? { receipt } : {}) } };
    }

    // The transfer's text: everyone who sees the wallet's payments reads it, so the code is masked (a
    // multi-use code is money for whoever reads it); accounting matches by the key and the meta. A
    // use reserved before this has no stored text and is sent with the full code again, exactly as its
    // first try: the same key with another text is refused there (409) and would never settle.
    textOf(use, key) {
        const q = this.store.getChargeQuote(key);
        return q ? q.description : `Code ${use.code}`;
    }

    async transfer(use, by, key) {
        const origin = this.origin(use.code);
        const line = { event: 'voucher.redeem', code: masked(use.code), workspace: use.workspace_id, user: by, amount: use.amount, ...origin };
        try {
            const { from, meta } = Vouchers.transferOf(use, origin);
            const send = (description) => this.accounting.credit(use.workspace_id, use.amount, { key, description, from, meta });
            try { await send(this.textOf(use, key)); }
            catch (e) {
                // The release before (after a rollback) sent this use with its full text first: the same
                // transfer is asked for as it was sent. One key, so it is never credited twice.
                if (e.status !== 409) throw e;
                await send(`Code ${use.code}`);
            }
        } catch (e) {
            // An error of accounting names the transfer, and its key has the code
            e.message = String(e.message).replaceAll(use.code, masked(use.code));
            this.store.finishVoucherUse(use.code, use.workspace_id, { error: e.message });
            if (use.error !== e.message) this.log({ ...line, result: 'pending', error: e.message });
            throw e;
        }
        this.store.finishVoucherUse(use.code, use.workspace_id);
        this.log({ ...line, result: 'done' });
    }

    // Uses whose transfer failed on our side, older than a minute: settled again.
    // stuck: still failing after an hour (the caller raises an alert for those)
    async settlePending(now = Date.now()) {
        let done = 0, failed = 0, stuck = 0;
        for (const use of this.store.pendingVoucherUses(now - 60 * 1000)) {
            try { await this.settle(use, 'retry'); done++; } catch { failed++; if (use.created_at <= now - 3600 * 1000) stuck++; }
        }
        return { done, failed, stuck };
    }
}

module.exports = { masked, Vouchers, VoucherRefused, Attempts, checkNew, normalizeCode, newCode, hasCardNumber, MESSAGES, SOURCES };
