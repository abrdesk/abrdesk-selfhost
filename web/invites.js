// Invitations to a share session by e-mail (card #11, owner 2026-11-13).
// The owner names an e-mail address and a level ('view' or 'control'). The invitation's link
// works only for a person who signs in with that same address: USSO's verified e-mail
// identifiers of the signed-in user decide (the same identifiers web/home.js trusts). A link
// opened by anyone else is refused, and nothing is granted. Joining writes the session's
// ACL entry (permissions.js); revoking removes it again. Every step is recorded (events).
//
// Store: store.js (share_invites, migration 18). The rules are here; the caller passes the
// signed-in user, the session row and a function that reads the user's verified e-mails.
const crypto = require('crypto');
const { Level } = require('./permissions');

const LEVELS = Object.freeze({ view: Level.VIEW, control: Level.EDIT });
const LEVEL_OF = Object.freeze({ [Level.VIEW]: 'view', [Level.EDIT]: 'control' });
const EMAIL_RE = /^[a-z0-9._%+-]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/;
const MAX_HOURS = 168;
const UNOPENED_MS = 7 * 86400_000;   // a link nobody opened stops working after a week
const TOKEN_RE = /^[A-Za-z0-9_-]{20,80}$/;
const DAY_MS = 86400_000;
const MAILS_PER_PERSON = 40;         // invitations by e-mail one person may send in a day...
const MAILS_PER_ADDRESS = 5;         // ...and one address may get, whoever sends them
const MAX_USES = 50;                 // people one watch link may admit (owner, 2026-11-27)

// -> the address in lower case, or null
function normalizeEmail(value) {
    const s = String(value || '').trim().toLowerCase();
    return s.length <= 254 && EMAIL_RE.test(s) ? s : null;
}

// The e-mail addresses USSO has verified for a user (active ones only), lower case
function verifiedEmailsFrom(identifiers) {
    const list = Array.isArray(identifiers) ? identifiers : (identifiers && identifiers.items) || [];
    return list
        .filter(i => i && i.type === 'email' && i.verified_at && i.is_active !== false && typeof i.identifier === 'string')
        .map(i => normalizeEmail(i.identifier))
        .filter(Boolean);
}

const hashToken = (token) => crypto.createHash('sha256').update(String(token)).digest('hex');

// How the owner sees who joined: name and address as USSO gave them (no more)
const labelOf = (u) => {
    const name = String(u.name || '').trim().slice(0, 60), email = String(u.email || '').trim().slice(0, 100);
    return (name && email ? `${name} (${email})` : name || email || null);
};

// A link for several people (uses 2..50) or for any number (0): each person gets their own row
const several = (row) => row.uses !== 1 && !row.parent_id;

class InviteError extends Error {
    constructor(message, status = 400) { super(message); this.status = status; }
}

// What the owner's page shows about an invitation (never the token or its hash)
function inviteOut(row) {
    return {
        id: row.id, email: row.email || null, who: row.accepted_label || null, level: LEVEL_OF[row.level] || 'view', status: row.status,
        created_at: row.created_at, accepted_at: row.accepted_at || null, revoked_at: row.revoked_at || null,
        hours: row.access_hours || null, access_until: row.access_until || null,
        // ask: the owner lets each person in; uses: how many people the link admits; parent: the
        // link a person came by (a link for several)
        ask: !!row.ask, uses: row.uses ?? 1, parent: row.parent_id || null,
    };
}

// The inviter's name and the title are their own words in our mail: one line, and nothing a mail
// program would make a link of; the joiners of Persian stay (audit 2026-12-27, G6)
const plainWords = (v) => String(v || '').normalize('NFKC').replace(/(?![\u200c\u200d])[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, ' ').replace(/[:/\\@]+/g, ' ').replace(/\.(?=\S)/g, '. ').replace(/\s+/g, ' ').trim().slice(0, 80);

class Invites {
    // store: SessionStore. record(type, { result, workspace, desktop, user, detail }) keeps an event.
    // askMs(rec): how long a person asking on this session's links waits before nobody answering
    // is a no (null: no limit; a home computer's is 2 minutes, web/device-asks.js homeAskMs)
    constructor({ store, record = () => {}, newToken = () => crypto.randomBytes(24).toString('base64url'), now = Date.now, askMs = () => null }) {
        Object.assign(this, { store, record, newToken, now, askMs });
    }

    // The owner invites an address. -> { invite, token } (the token leaves here once, in the link)
    // hours: whole 1..168, the time of access from the moment the person joins (null: no limit,
    // unless opts.requireHours: a home computer is never lent without an end)
    // ask: each person waits until the owner lets them in. uses: 1..50 people or 0 (no limit), other
    // than 1 only for a link without an address (each person gets their own row, time and Stop)
    create(rec, { email, level, hours, ask = false, uses = 1 }, actorId, { requireHours = false } = {}) {
        // no address: a link the first signed-in person who opens it can use (owner sees who)
        const none = email === undefined || email === null || String(email).trim() === '';
        const addr = none ? '' : normalizeEmail(email);
        if (addr === null) throw new InviteError('Enter a valid e-mail address, or leave it empty.');
        const lvl = LEVELS[level];
        if (lvl === undefined) throw new InviteError('Choose view or control.');
        let h = null;
        if (hours !== undefined && hours !== null && hours !== '') {
            if (!Number.isInteger(hours) || hours < 1 || hours > MAX_HOURS) throw new InviteError(`Choose a time from 1 to ${MAX_HOURS} hours.`);
            h = hours;
        } else if (requireHours) throw new InviteError('Choose how long this computer is lent (1 hour to 7 days).');
        if (typeof ask !== 'boolean') throw new InviteError('Say whether you let each person in.');
        if (!Number.isInteger(uses) || uses < 0 || uses > MAX_USES) throw new InviteError(`Choose from 1 to ${MAX_USES} people, or no limit.`);
        if (uses !== 1 && addr) throw new InviteError('A link for an address is for that one person.');
        const token = this.newToken();
        const now = this.now();
        if (addr) {
            const sent = this.store.invitesMailed({ by: actorId, to: addr, since: now - DAY_MS });
            if (sent.by >= MAILS_PER_PERSON) throw new InviteError('That is all the e-mail invitations for today. Send the link yourself, or try again tomorrow.', 429);
            if (sent.to >= MAILS_PER_ADDRESS) throw new InviteError('This address got several invitations today. Send the link yourself, or try again tomorrow.', 429);
        }
        if (addr) this.store.revokePendingInvites(rec.uid, addr, now);
        const row = this.store.createInvite({ sessionUid: rec.uid, workspaceId: rec.workspace_id, email: addr, level: lvl, tokenHash: hashToken(token), invitedBy: actorId, hours: h, ask, uses, now });
        this.record('share.invite', { result: 'sent', workspace: rec.workspace_id, desktop: rec.desktop_id, user: actorId, detail: { invite: row.id, level: LEVEL_OF[lvl], ask, uses } });
        return { invite: inviteOut(row), token };
    }

    list(rec) { return this.store.listInvites(rec.uid).map(inviteOut); }

    // The owner revokes an invitation (and the access an accepted one gave). Idempotent.
    revoke(rec, inviteId, actorId) {
        const row = this.store.inviteById(inviteId);
        if (!row || row.session_uid !== rec.uid) throw new InviteError('no such invitation', 404);
        // a link for several: stopping it stops every person who came by it too
        for (const child of this.store.invitesOf(row.id)) this._revoke(rec, child, actorId);
        return inviteOut(this._revoke(rec, row, actorId));
    }

    // Stopped, cancelled, or (a person who asks) refused
    _revoke(rec, row, actorId) {
        const was = row.status;
        const out = this.store.revokeInvite(row.id, this.now());
        if (was !== 'revoked') {
            this.record('share.revoke', { result: was === 'asking' ? 'refused' : 'revoked', workspace: rec.workspace_id, desktop: rec.desktop_id, user: actorId, detail: { invite: row.id, was, member: was === 'accepted' || was === 'asking' ? row.accepted_by : null } });
        }
        return out;
    }

    // The owner lets in the person who asks. -> the invitation (now accepted)
    allow(rec, inviteId, actorId) {
        const row = this.store.inviteById(inviteId);
        if (!row || row.session_uid !== rec.uid) throw new InviteError('no such invitation', 404);
        if (row.status !== 'asking' || rec.closed_at || this._stale(row)) throw new InviteError('Nobody is waiting on this link any more.', 409);
        // past its deadline the answer was already no, whether or not the sweep has run yet. An
        // ask that should have one and has none (made before migration 37) is past it: fail closed
        const until = this.store.askUntil(row.id);
        if (until != null ? this.now() >= until : this.askMs(rec) != null) {
            this._revoke(rec, row, 'timeout');
            throw new InviteError('Nobody is waiting on this link any more.', 409);
        }
        if (!this.store.acceptInvite(row.id, row.accepted_by, this.now())) throw new InviteError('Nobody is waiting on this link any more.', 409);
        this.record('share.accept', { result: 'joined', workspace: rec.workspace_id, desktop: rec.desktop_id, user: row.accepted_by, detail: { invite: row.id, level: LEVEL_OF[row.level], allowed_by: actorId } });
        return inviteOut(this.store.inviteById(row.id));
    }

    // Ends the accesses whose time has run out (the gateway calls it every few seconds).
    // -> the uids of the sessions that changed (the caller removes the people from the room)
    expireDue() {
        const uids = new Set();
        for (const row of this.store.dueInvites(this.now())) {
            // one row failing must not keep the others (or its own room's cut-off) waiting
            uids.add(row.session_uid);
            try {
                this.store.revokeInvite(row.id, this.now());
                const rec = this.store.get(row.session_uid);
                this.record('share.expire', { result: 'expired', workspace: row.workspace_id, desktop: rec ? rec.desktop_id : null, user: row.accepted_by, detail: { invite: row.id, member: row.accepted_by } });
            } catch (e) { console.error('share expiry of one invitation failed:', e && e.message); }
        }
        return [...uids];
    }

    // Is this signed-in user the invitee? -> { ok: true, invite } or { ok: false, reason }
    // reason: not-found | revoked | used | closed | other-email | unavailable | sign-in | declined | ended
    // { ok: true, waiting: true }: this person asked and waits for the owner
    // emailsOf() -> the user's verified e-mail addresses (USSO); when it throws, nothing is granted
    // id instead of token: an invitation for an address, taken from the invitee's own list (Shared
    // with me): the verified address is the proof there, as it is behind the link.
    async judge({ token, id, rec, user, emailsOf }) {
        let row = null;
        if (id !== undefined) {
            if (!user) return { ok: false, reason: 'not-found' };
            row = this.store.inviteById(String(id));
            if (row && !row.email) row = null;
        } else {
            const t = String(token || '');
            if (!user || !TOKEN_RE.test(t)) return { ok: false, reason: 'not-found' };
            row = this.store.inviteByTokenHash(hashToken(t));
        }
        if (!row || row.session_uid !== rec.uid || row.parent_id) return { ok: false, reason: 'not-found' };
        // Every refusal of a known invitation is an event (the invitation and who tried)
        const refuse = (reason) => {
            this.record('share.refuse', { result: 'refused', workspace: rec.workspace_id, desktop: rec.desktop_id, user: user.id, detail: { invite: row.id, reason } });
            return { ok: false, reason };
        };
        if (rec.closed_at) return refuse('closed');
        // A link for several: this person's own row decides, once they have one
        if (several(row)) {
            const mine = this.store.invitesOf(row.id).find(c => c.accepted_by === user.id);
            if (mine) return this._own(mine, refuse);
        } else if (row.accepted_by === user.id) return this._own(row, refuse);
        if (row.status === 'pending' && this.now() - row.created_at > UNOPENED_MS) return refuse('expired');
        if (row.status === 'revoked') return refuse('revoked');
        if (row.status === 'accepted' || row.status === 'asking') return refuse('used');
        if (row.uses > 1 && this.store.invitesOf(row.id).filter(c => !(c.status === 'revoked' && !c.accepted_at)).length >= row.uses) return refuse('used');   // 0: no limit
        if (row.email) {
            // A link for an address: only that address, signed in (a guest of no account cannot be it)
            if (user.guest) return refuse('sign-in');
            let emails;
            try { emails = await emailsOf(); } catch (e) { return { ok: false, reason: 'unavailable' }; }
            if (!emails.includes(row.email)) return refuse('other-email');
        }
        return { ok: true, invite: row };
    }

    // A person's own row: waiting, in, or why not any more
    _own(row, refuse) {
        if (row.status === 'asking') return this._stale(row) ? refuse('expired') : { ok: true, invite: row, waiting: true };
        const ended = row.access_until && row.access_until <= this.now();
        if (row.status === 'accepted') {
            if (ended) return refuse('ended');
            // in, unless the owner took the person's access away in the sharing list since
            const s = this.store.get(row.session_uid);
            const has = !!s && s.permissions.some(e => e.user_id === row.accepted_by && e.level >= Level.VIEW);
            return has ? { ok: true, invite: row, joined: true } : refuse('revoked');
        }
        if (!row.accepted_at) return refuse('declined');
        return refuse(ended ? 'ended' : 'revoked');
    }

    // The invitee joins at the invitation's level, or (a link that asks) waits for the owner.
    // -> the same answers as judge
    async accept({ token, id, rec, user, emailsOf }) {
        const j = await this.judge({ token, id, rec, user, emailsOf });
        if (!j.ok || j.waiting || j.joined) return j;
        let row = j.invite;
        if (several(row)) {
            row = this.store.claimUse(row.id, this.now());
            if (!row) return { ok: false, reason: 'used' };
        }
        if (row.ask) {
            const ms = this.askMs(rec);
            if (!this.store.askInvite(row.id, user.id, this.now(), labelOf(user), ms ? this.now() + ms : null)) return { ok: false, reason: 'used' };
            this.record('share.ask', { result: 'asked', workspace: rec.workspace_id, desktop: rec.desktop_id, user: user.id, detail: { invite: row.id, level: LEVEL_OF[row.level] } });
            return { ok: true, invite: { ...row, status: 'asking' }, waiting: true };
        }
        if (!this.store.acceptInvite(row.id, user.id, this.now(), labelOf(user))) return { ok: false, reason: 'used' };
        this.record('share.accept', { result: 'joined', workspace: rec.workspace_id, desktop: rec.desktop_id, user: user.id, detail: { invite: row.id, level: LEVEL_OF[row.level] } });
        return { ok: true, invite: { ...row, status: 'accepted' } };
    }

    // The owner removes an entry that gives nothing any more (stopped, ended, refused, or a link
    // nobody used within a week) from the list; a link for several goes with its people. The
    // events keep what happened. -> { removed: n }
    forget(rec, inviteId, actorId) {
        const row = this.store.inviteById(inviteId);
        if (!row || row.session_uid !== rec.uid) throw new InviteError('no such invitation', 404);
        if (row.parent_id) throw new InviteError('Remove the link this person came by.', 409);
        const rows = [row, ...this.store.invitesOf(row.id)];
        if (rows.some(r => this._live(r))) throw new InviteError('Stop it first: it still gives access.', 409);
        // an ended access the sweep has not closed yet still has its ACL entry: closed here first
        for (const r of rows) if (r.status !== 'revoked') this.store.revokeInvite(r.id, this.now());
        const removed = this.store.deleteInvites(rows.map(r => r.id));
        this.record('share.forget', { result: 'removed', workspace: rec.workspace_id, desktop: rec.desktop_id, user: actorId, detail: { invite: row.id, rows: removed } });
        return { removed };
    }

    // Still gives access, or may still be used or answered
    _live(row) {
        if (row.status === 'revoked') return false;
        if (row.status === 'accepted') return !(row.access_until && row.access_until <= this.now());
        return !this._stale(row);                         // pending or asking
    }

    // Invitations waiting for these verified addresses, for the invitee's own list (Shared with me)
    // -> [{ id, session_uid, level, hours, title, created_at }]
    invitedFor(emails) {
        const list = (emails || []).map(normalizeEmail).filter(Boolean);
        if (!list.length) return [];
        return this.store.pendingInvitesFor(list, this.now() - UNOPENED_MS).map(r => ({
            id: r.id, session_uid: r.session_uid, level: LEVEL_OF[r.level] || 'view', hours: r.access_hours || null,
            ask: !!r.ask, title: r.title || null, created_at: r.created_at,
        }));
    }

    // A request nobody answered within a week of the link (or of the person's place) is over
    _stale(row) { return this.now() - row.created_at > UNOPENED_MS; }

    // Is this person waiting to be let in on this session? (the page then says so and waits)
    asking(rec, userId) {
        if (!userId || rec.closed_at) return false;
        return this.store.listInvites(rec.uid).some(r => r.status === 'asking' && r.accepted_by === userId && !this._stale(r));
    }
}

module.exports = { plainWords, MAX_HOURS, MAX_USES, Invites, InviteError, normalizeEmail, verifiedEmailsFrom, hashToken, inviteOut, LEVELS };
