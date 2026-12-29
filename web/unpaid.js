// Unpaid monthly computers (owner decision 2026-11-13, card #33). A monthly computer whose
// owner has not paid its period is turned off by the renewal loop (server.js renewDue) and
// marked unpaid. Here: the owner is warned (an event, and the deadline shown on the computer
// page and in the list), and 7 days after it became unpaid the computer and its files are
// deleted, unless it is paid in full first. Hourly computers and home computers are not
// touched (web/hourly.js has its own rule; a home computer is never billed).
//
// Safety: a failure of billing or accounting is never a reason to delete. The payment is tried
// again right before the deletion; if that fails for a reason that is ours (not the owner's),
// nothing is deleted. A failed orchestrator delete keeps the record, and the next sweep tries again.
// The switch UNPAID_DELETE=off stops every deletion (the sweep does nothing); it is read at start.
const D = require('./desktops');

const DAY = 24 * 3600 * 1000;
const DELETE_AFTER_MS = 7 * DAY;

// The instant the computer is deleted, or null when it is not unpaid: 7 days after it became
// unpaid, and never sooner than 7 days after the owner was first warned (a computer unpaid
// before this rule existed, or while the sweep was off, gets its full week of warning).
// warnedAt: the first warning of this unpaid period, null when there is none yet (then now).
// The deadline: 7 days after it became unpaid. From it the payment is tried each sweep.
const deadlineOf = (d, warnedAt = null, now = Date.now()) => {
    if (!d || d.unpaid_since == null) return null;
    const warned = warnedAt != null ? warnedAt : Math.max(d.unpaid_since, now);
    return Math.max(d.unpaid_since, warned) + DELETE_AFTER_MS;
};
// The instant of the delete: the deadline, or the last day of grace when a payment failed on the
// deadline day (delete_grace_until, set once in the sweep below).
const deleteAt = (d, warnedAt = null, now = Date.now()) => {
    const base = deadlineOf(d, warnedAt, now);
    if (base == null) return null;
    return d.delete_grace_until != null ? Math.max(base, d.delete_grace_until) : base;
};
// Off unless UNPAID_DELETE=on. Before files are deleted the owner must be told outside the panel
// (SPEC D11; web/notices.js). The messages are built (card #68), but no sender is chosen yet, so the
// switch stays off until one is (what must be true: see the commit message and CHANGELOG).
const enabledFrom = (env = process.env) => String(env.UNPAID_DELETE || 'off').trim().toLowerCase() === 'on';

class UnpaidCleanup {
    // store: web/store.js. renew(d): pays the period now (the server's renewal, with its lock);
    // resolves when paid, throws when not. customerCannotPay(e): true when the owner cannot pay
    // (not enough money, or the card refused); false when the failure is ours (billing down).
    // hooks.remove(d): the orchestrator delete with the files. lock(id, fn): the computer's billing lock.
    // notify({ kind, desktop, subject, data }): the owner's message a day before the deletion (web/notices.js).
    constructor({ store, enabled = true, renew, customerCannotPay, hooks, record = () => {}, lock = (id, fn) => fn(), isBusy = () => false, now = () => Date.now(), notify = () => {} }) {
        Object.assign(this, { store, enabled, renew, customerCannotPay, hooks, record, lock, isBusy, now, notify: (m) => { try { notify(m); } catch (e) { /* not billing's to fail */ } } });
    }

    // Every 10 minutes (after the renewals). Returns the counts; one computer's failure does not stop the others.
    async sweep() {
        if (!this.enabled) return { skipped: 'off', deleted: 0, kept: 0, paid: 0, held: 0 };
        const out = { deleted: 0, kept: 0, paid: 0, held: 0 };
        const now = this.now();
        for (const row of this.store.listUnpaidMonthly()) {
            if (this.isBusy(row.id)) { out.kept++; continue; }
            try { out[await this.one(row.id, now)]++; }
            catch (e) {
                out.held++;
                this.record('billing.unpaid_hold', { result: 'failed', workspace: row.workspace_id, desktop: row.id, detail: { error: e.message } });
            }
        }
        return out;
    }

    async one(id, now) {
        const d = this.store.getDesktop(id);
        if (!this.still(d)) return 'kept';
        // The warning: once per unpaid period, the first time it is seen (the event is the record of it)
        let warnedAt = this.store.warnedAt(id, d.unpaid_since);
        if (warnedAt == null) {
            this.record('billing.unpaid_warning', { result: 'warned', workspace: d.workspace_id, desktop: id, detail: { unpaidSince: d.unpaid_since, deleteAt: deleteAt(d, now, now) } });
            warnedAt = this.store.warnedAt(id, d.unpaid_since) ?? now;
        }
        const at = deleteAt(d, warnedAt, now);
        if (now >= at - DAY) this.notify({ kind: 'deletion_soon', desktop: d, subject: `${id}|${d.unpaid_since}`, data: { name: d.name } });
        // From the deadline on, the payment is tried every sweep (also during the last day of grace)
        if (now < deadlineOf(d, warnedAt, now)) return 'kept';
        // Paid in full before the deletion: the period is paid now (the renewal's own lock)
        try {
            const paid = await this.renew(d);
            if (paid) return 'paid';
            if (paid === null) return 'kept';   // not renewable now (a switch is under way): not this one's to delete
        } catch (e) {
            if (!this.customerCannotPay(e)) {
                this.record('billing.unpaid_hold', { result: 'held', workspace: d.workspace_id, desktop: id, detail: { error: e.message } });
                return 'held';
            }
        }
        // The owner did not pay: the delete, once more under the lock, on the row as it is now
        return this.lock(id, async () => {
            const fresh = this.store.getDesktop(id);
            if (!this.still(fresh) || now < deleteAt(fresh, this.store.warnedAt(id, fresh.unpaid_since) ?? now, now)) return 'kept';
            // The payment failed on the deletion day: one last day before the delete (once per unpaid period)
            if (fresh.delete_grace_until == null) {
                this.store.setDeleteGrace(id, now + DAY);
                this.record('billing.unpaid_grace', { result: 'ok', workspace: fresh.workspace_id, desktop: id, detail: { until: now + DAY } });
                return 'kept';
            }
            try { await this.hooks.remove(fresh); }
            catch (e) {
                this.record('billing.unpaid_delete', { result: 'failed', workspace: fresh.workspace_id, desktop: id, detail: { error: e.message } });
                return 'held';
            }
            this.store.deleteDesktop(id);
            this.record('billing.unpaid_delete', { result: 'done', workspace: fresh.workspace_id, desktop: id, detail: { unpaidSince: fresh.unpaid_since, deletedAt: now } });
            return 'deleted';
        });
    }

    // Still an unpaid monthly computer that is not a home computer
    still(d) {
        return !!d && d.billing_mode === 'monthly' && d.unpaid_since != null && !D.isHome(d);
    }
}

module.exports = { UnpaidCleanup, DELETE_AFTER_MS, deleteAt, deadlineOf, enabledFrom };
