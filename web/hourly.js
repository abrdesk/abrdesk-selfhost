// Hourly rental (docs/SPEC.md 9.2 D15; owner decisions 2026-11-12, card #45). A computer
// billed by the hour costs its running rate while it runs: its monthly price (priceOf, the OS
// extra and the IP included) / hoursPerMonth x multiplier an hour. While it is off, only its
// disk: diskPerGbMonth a GB a month, pro rata. A computer being built, or whose build failed,
// costs nothing. The wallet is charged every quarter hour of full time. A start, a stop, a
// switch, a delete or a zero balance settles the time up to that moment first.
//
// Retries and restarts: each transfer has the key hourly:<computer>:<from>:<to>:<mode>:<amount
// in 1e-4>. Its period, mode, amount and description are saved (hourly_pending) before the money
// moves, so a retry, or a new gateway process, sends the same transfer, and accounting answers a
// transfer it already made as done. A stop saves its instant (hourly_run_until) first: the time up
// to it is billed at the running rate, even when the bill cannot be settled at once.
// Money: USD; the charges are rounded to 4 decimals (the smallest amount sent) from the exact
// accrued cost, so the total is exact. A balance is taken down to 4 decimals, never up.
//
// A start is recorded before the orchestrator is asked (hourly_start_at, the start intent). If the
// gateway dies before the status is written, the next settle asks the orchestrator: running -> the
// computer is running from the intent instant; not running after START_GRACE_MS -> it is not. Until
// it is known, nothing after the intent instant is billed.
//
// This module decides and charges; the server gives it the orchestrator (hooks) and the
// connections (connected). Structured events go through record(), as the rest of the gateway.
const { monthlyFor, PERIOD_MS, InsufficientFunds } = require('./billing');
const D = require('./desktops');

const HOUR = 3600 * 1000;
const SLOT_MS = 15 * 60 * 1000;          // a charge covers at most one quarter hour
const START_HOURS = 2;                   // the wallet needs this many hours of the workspace's running rate to start
const WARN_HOURS = 1;                    // a warning when about this much is left
const IDLE_MS = 30 * 60 * 1000;          // no session connected this long: the computer stops
const DELETE_AFTER_MS = 3 * 24 * HOUR;   // at zero with the disk unpaid this long: deleted, files too
const MAX_PERIODS = 5000;                // per computer per sweep (a long outage catches up over sweeps)
const START_GRACE_MS = 2 * 60 * 1000;    // a start the orchestrator does not confirm within this is not started
const DAY = 24 * HOUR;

const money = (x) => Math.round(x * 1e4) / 1e4;
const floor4 = (x) => Math.floor(x * 1e4 + 1e-7) / 1e4;   // a balance: never more than it holds
const units = (x) => Math.round(x * 1e4);
const ceilMoney = (x) => Math.ceil(x * 1e4 - 1e-7) / 1e4;
const costOf = (ratePerHour, ms) => ratePerHour * ms / HOUR;
const iso = (ms) => new Date(ms).toISOString();
// run: the computer runs (its running rate); off: stopped (its disk); free: being built, or failed
const modeOf = (d) => (d.status === 'running' ? 'run' : d.status === 'stopped' ? 'off' : 'free');
const rateOf = (mode, rates) => (mode === 'run' ? rates.runPerHour : mode === 'off' ? rates.offPerHour : 0);
// What a start needs in the wallet: START_HOURS of the running rate, rounded up to the cent-fraction sent
const startNeeded = (runPerHour) => ceilMoney(START_HOURS * runPerHour);
// A monthly computer's paid month is renewed only while it is monthly and not switching
const renewable = (row) => !!row && row.billing_mode === 'monthly' && !row.switch_to;
// The payment key of the switch to monthly a computer would make now (a new one after a refund of it)
const switchKey = (store, d) => store.payKey(`desktop:${d.id}:mode:${d.billing_changes}`);
const labelOf = (d, p) => `hourly computer ${d.id}: ${p.mode} ${iso(p.from)} to ${iso(p.to)}`;
// The instant the disk-unpaid computer is deleted: 3 days after it ran out, or the last day of grace
// (a payment failed on the deletion day, web/notices.js and tick below)
const deleteAtOf = (d) => Math.max(d.unpaid_since + DELETE_AFTER_MS, d.delete_grace_until || 0);

// { runPerHour, offPerHour } in USD, exact (what a charge rounds from)
function hourlyRates(d, prices) {
    const h = prices.hourly;
    return {
        runPerHour: monthlyFor(d, prices) / h.hoursPerMonth * h.multiplier,
        offPerHour: D.resourcesOf(d).diskGb * h.diskPerGbMonth / h.hoursPerMonth,
    };
}

// The wallet could not be reached or did not take a charge: ours, not the customer's (try again)
class BillingUnavailable extends Error {
    constructor(cause) {
        super('billing unavailable');
        this.name = 'BillingUnavailable';
        this.cause = cause;
    }
}
const asUnavailable = (e) => (e && e.name === 'BillingUnavailable' ? e : new BillingUnavailable(e));
// Runs fn after the last operation queued under key (one at a time per key)
function serialize(queues, key, fn) {
    const run = (queues.get(key) || Promise.resolve()).then(fn);
    const tail = run.catch(() => {});
    queues.set(key, tail);
    tail.then(() => { if (queues.get(key) === tail) queues.delete(key); });
    return run;
}

class HourlyBilling {
    // hooks: { start(d), stop(d), remove(d) } the orchestrator's calls (they throw on failure);
    // returnMonth(d): gives back a month that was asked for and never given (its answer was lost)
    // connected(id) -> true when a session is connected to the computer
    // notify({ kind, desktop, subject, data }): a message to the owner outside the panel (web/notices.js).
    // It never throws into billing: a failing notify is ignored here (the notices module records its own failures).
    constructor({ store, accounting, prices, now = () => Date.now(), record = () => {}, hooks, connected = () => false, alert = () => {}, notify = () => {} }) {
        Object.assign(this, { store, accounting, prices, now, record, hooks, connected, alert, notify: (m) => { try { notify(m); } catch (e) { /* not billing's to fail */ } } });
        this.queues = new Map();     // computer id -> the last operation (one at a time per computer)
        this.wsQueues = new Map();   // workspace id -> the last gate (one at a time per workspace)
        this.seen = new Map();       // computer id -> when a session was last connected (or first seen without one)
    }

    // One operation at a time per computer: a sweep and a click never settle the same period twice
    locked(id, fn) {
        return serialize(this.queues, id, fn);
    }

    // One start or create gate at a time per workspace: two of them cannot pass on the same balance
    lockWorkspace(workspaceId, fn) {
        return serialize(this.wsQueues, workspaceId, fn);
    }

    // by: the user who asked (null: the clock or the sweep did it)
    event(type, d, result, detail = {}, by = null) {
        this.record(type, { result, workspace: d.workspace_id, desktop: d.id, user: by, detail: { ...detail } });
    }

    // The balance, taken down to 4 decimals. Unreadable: BillingUnavailable (ours, never a start)
    async available(d) {
        try {
            return floor4((await this.accounting.balance(d.workspace_id)).available);
        } catch (e) { throw asUnavailable(e); }
    }

    // The running rate the workspace's hourly computers commit to, over the given statuses
    // (the computer being decided, exceptId, is left out: the caller adds its own rate)
    committedRate(workspaceId, statuses, exceptId = null) {
        let sum = 0;
        for (const x of this.store.listWorkspaceDesktops(workspaceId)) {
            if (x.id === exceptId || x.billing_mode !== 'hourly' || x.kind === 'home' || !statuses.includes(x.status)) continue;
            sum += hourlyRates(x, this.prices).runPerHour;
        }
        return sum;
    }

    // One period's transfer. 'paid' when accounting took it; 'refused' when accounting said no
    // (status error: no money moved, the caller decides). A 409 (the key was used for other
    // words) is an alert, not a retry: the period is kept and nothing is charged. Any other
    // failure throws. Hourly keys are not kept in the accounting client's memory.
    async send(d, p) {
        const key = `hourly:${d.id}:${p.from}:${p.to}:${p.mode}:${units(p.amount)}`;
        const base = { period: { from: p.from, to: p.to }, amount: p.amount, mode: p.mode };
        try {
            await this.accounting.transfer(d.workspace_id, p.amount, { key, description: p.description, remember: false });
            this.event('hourly.charge', d, 'ok', base);
            return 'paid';
        } catch (e) {
            if (e.name === 'AccountingRefused' && e.proposalStatus === 'error') {
                this.event('hourly.charge', d, 'refused', { ...base, error: e.message });
                return 'refused';
            }
            if (e.status === 409) {
                this.event('hourly.charge', d, 'conflict', { ...base, alert: true, error: e.message });
                this.alert('hourly charge conflict: a key was used for other words', { desktop: d.id, workspace: d.workspace_id, error: e.message });
                throw new BillingUnavailable(e);
            }
            this.event('hourly.charge', d, 'failed', { ...base, error: e.message });
            throw new BillingUnavailable(e);
        }
    }

    // The part of [from, to) the wallet pays for: the latest instant it reaches, and its cost
    coverage(rates, mode, from, acc, to, avail) {
        const rate = rateOf(mode, rates);
        const limit = money(acc) + avail;
        let t = rate > 0 ? Math.min(to - 1, from + Math.floor((limit - acc) / rate * HOUR)) : to - 1;
        for (let i = 0; i < 200 && t > from; i++) {
            const accT = acc + costOf(rate, t - from);
            const amount = money(money(accT) - money(acc));
            if (amount <= avail) return { to: t, accrued: accT, amount };
            t -= 1000;
        }
        return { to: from, accrued: acc, amount: 0 };
    }

    // Charges what the computer owes up to `upTo`: full quarter hours, or the time up to now when
    // `partial` (a stop, a start, a switch). Stops at the first period the wallet cannot pay.
    // -> { charged, zero }: zero = the wallet ran out, so the time after is not paid.
    async settleLocked(id, { upTo, partial, reconciling = false }) {
        if (!reconciling) await this.reconcileLocked(id);
        const d = this.store.getDesktop(id);
        if (!d || d.billing_mode !== 'hourly') return { charged: 0, zero: false };
        // An undecided start: no time after its instant is billed until the orchestrator says
        if (d.hourly_start_at != null) upTo = Math.min(upTo, d.hourly_start_at);
        const rates = hourlyRates(d, this.prices);
        const runUntil = d.hourly_run_until ?? null;   // the stop instant: running until then
        let from = d.hourly_from, acc = d.hourly_accrued;
        if (from == null) { from = upTo; this.store.saveHourly(id, { from, accrued: acc }); }
        let pending = d.hourly_pending ? JSON.parse(d.hourly_pending) : null;
        let charged = 0, zero = false;
        for (let n = 0; n < MAX_PERIODS; n++) {
            if (pending) {
                const res = await this.send(d, pending);
                if (res === 'paid') {
                    charged = money(charged + pending.amount);
                    from = pending.to;
                    acc = pending.accrued;
                    pending = null;
                    this.store.saveHourly(id, { from, accrued: acc, pending: null });
                    continue;   // a period that ran out is paid; the next balance read decides the rest
                }
                // Refused: a shortage is settled below (the wallet is short); anything else waits for the next try
                const avail = await this.available(d);
                if (avail >= pending.amount) throw new BillingUnavailable(new Error('accounting refused a period; it is kept and sent again'));
                pending = null;
                this.store.saveHourly(id, { pending: null });
            }
            if (from >= upTo) break;
            const boundary = runUntil != null && from < runUntil ? runUntil : null;
            if (!partial && boundary == null && from + SLOT_MS > upTo) {
                // The quarter hour is not complete: it is charged when it is, unless the wallet runs
                // out before now. Then the wallet pays up to where the money ends, and the computer stops.
                const mode = modeOf(d);
                const rate = rateOf(mode, rates);
                const owedNow = rate > 0 ? money(money(acc + costOf(rate, upTo - from)) - money(acc)) : 0;
                if (owedNow === 0) break;
                const avail = await this.available(d);
                if (owedNow <= avail) break;
                const part = this.coverage(rates, mode, from, acc, upTo, avail);
                if (part.amount > 0) {
                    pending = { from, to: part.to, accrued: part.accrued, amount: part.amount, mode, ranOut: true, description: labelOf(d, { from, to: part.to, mode }) };
                    this.store.saveHourly(id, { pending });
                    continue;
                }
                zero = true;
                break;
            }
            const to = Math.min(upTo, from + SLOT_MS, boundary ?? Infinity);
            const mode = boundary != null ? 'run' : modeOf(d);
            const accTo = acc + costOf(rateOf(mode, rates), to - from);
            const amount = money(money(accTo) - money(acc));
            if (amount === 0) { from = to; acc = accTo; this.store.saveHourly(id, { from, accrued: acc }); continue; }
            const avail = await this.available(d);
            if (amount <= avail) {
                pending = { from, to, accrued: accTo, amount, mode, description: labelOf(d, { from, to, mode }) };
                this.store.saveHourly(id, { pending });       // saved before the money moves
                continue;
            }
            const part = this.coverage(rates, mode, from, acc, to, avail);
            if (part.amount > 0) {
                pending = { from, to: part.to, accrued: part.accrued, amount: part.amount, mode, ranOut: true, description: labelOf(d, { from, to: part.to, mode }) };
                this.store.saveHourly(id, { pending });
                continue;
            }
            zero = true;
            break;
        }
        if (runUntil != null && from >= runUntil) this.store.saveHourly(id, { runUntil: null });
        if (zero) this.store.markUnpaid(id, this.now());
        else if (d.unpaid_since) this.store.clearUnpaid(id);
        return { charged, zero };
    }

    // A start intent a crash left behind: the orchestrator decides what the computer is. Running:
    // the time up to the intent is off, and the computer is running from the intent on. Not
    // running: after START_GRACE_MS the intent is dropped (nothing was started); before that it
    // waits. An orchestrator that cannot be asked throws (the settle waits for the next try).
    async reconcileLocked(id) {
        const d = this.store.getDesktop(id);
        if (!d || d.hourly_start_at == null) return;
        if (d.status !== 'running') {
            const state = await this.hooks.state(d);
            if (state === 'running') {
                await this.settleLocked(id, { upTo: d.hourly_start_at, partial: true, reconciling: true });
                this.store.setDesktopStatus(id, 'running');
                this.store.saveHourly(id, { warned: false });
                this.seen.set(id, this.now());
                this.event('hourly.start', d, 'ok', { reconciled: true, from: d.hourly_start_at });
            } else if (this.now() - d.hourly_start_at < START_GRACE_MS) {
                return;
            } else {
                this.event('hourly.start', d, 'refused', { reconciled: true, reason: 'not_started', state });
            }
        }
        this.store.saveHourly(id, { startAt: null });
    }

    // The same, as one operation for a caller that is not inside the lock. Its errors are
    // BillingUnavailable (ours) or the wallet's answer (InsufficientFunds never comes from here)
    settle(id, { partial = true } = {}) {
        return this.locked(id, async () => {
            try { return await this.settleLocked(id, { upTo: this.now(), partial }); }
            catch (e) { throw asUnavailable(e); }
        });
    }

    // The same settle for a caller that holds the computer's lock already (locked): the add-on
    // switch, which must not take the lock twice. Errors as settle's.
    settleInLock(id, { partial = true } = {}) {
        return this.settleLocked(id, { upTo: this.now(), partial }).catch((e) => { throw asUnavailable(e); });
    }

    // Every minute: the monthly computers that switch to hourly at the end of their paid month,
    // then each hourly computer: charges, the warning, the idle stop, the zero stop, the deletion
    async sweep() {
        const now = this.now();
        for (const row of this.store.listSwitchDue(now)) {
            try {
                await this.locked(row.id, async () => {
                    const d = this.store.getDesktop(row.id);
                    if (d && d.billing_mode === 'monthly' && d.switch_to === 'hourly' && d.paid_until && d.paid_until <= now) {
                        await this.hooks.returnMonth?.(d);
                        const next = this.store.startHourly(row.id, d.paid_until);
                        this.event('hourly.switch', next, 'ok', { to: 'hourly', at: d.paid_until });
                    }
                });
            } catch (e) { this.event('hourly.switch', row, 'failed', { to: 'hourly', error: e.message }); }
        }
        for (const row of this.store.listHourly()) {
            try { await this.tick(row.id, now); }
            catch (e) { this.event('hourly.error', row, 'failed', { error: e.message }); }
        }
    }

    // One computer, once a minute. Settling may fail (the wallet is down): the idle stop and the
    // zero stop still run; they need no money to be decided, and the stop keeps its own instant.
    tick(id, now) {
        return this.locked(id, async () => {
            const d0 = this.store.getDesktop(id);
            if (!d0 || d0.billing_mode !== 'hourly') return;
            let zero = false, unavailable = false;
            try {
                ({ zero } = await this.settleLocked(id, { upTo: now, partial: false }));
            } catch (e) {
                unavailable = true;
                this.event('hourly.settle', d0, 'failed', { error: e.message });
                this.alert('hourly settle failing', { desktop: id, workspace: d0.workspace_id, error: e.message });
            }
            const d = this.store.getDesktop(id);
            const running = d.status === 'running';
            // The workspace's running rate in total: the wallet pays all of its running computers
            const runTotal = this.committedRate(d.workspace_id, ['running']);
            let avail = null;
            try { avail = await this.available(d); } catch (e) { unavailable = true; }
            // About an hour of the running rate left: one warning, cleared when the wallet is topped up
            if (avail !== null && running && !d.hourly_warned && avail <= WARN_HOURS * runTotal + 1e-9) {
                this.store.saveHourly(id, { warned: true });
                this.event('hourly.warning', d, 'ok', { remainingHours: WARN_HOURS, available: avail, runPerHour: runTotal });
                this.notify({ kind: 'hourly_ending', desktop: d, subject: `${id}|${now}`, data: { name: d.name } });
            } else if (avail !== null && d.hourly_warned && avail > startNeeded(runTotal)) {
                this.store.saveHourly(id, { warned: false });
            }
            // Idle: no session connected for IDLE_MS (counted from the last one seen)
            if (running) {
                if (this.connected(id) || !this.seen.has(id)) this.seen.set(id, now);
                if (now - this.seen.get(id) >= IDLE_MS) return this.stopLocked(id, 'idle', now);
            } else {
                this.seen.delete(id);
            }
            if (!unavailable && zero && running) return this.stopLocked(id, 'zero_balance', now);
            // The disk fee unpaid at zero: a message a day before the deletion; deleted 3 days after it ran
            // out. A payment that fails on that deletion day gives one last day (delete_grace_until, once).
            if (!unavailable && zero && !running && d.unpaid_since != null) {
                const at = deleteAtOf(d);
                if (now >= at - DAY) this.notify({ kind: 'deletion_soon', desktop: d, subject: `${id}|${d.unpaid_since}`, data: { name: d.name } });
                if (now - d.unpaid_since >= DELETE_AFTER_MS) {
                    if (d.delete_grace_until == null) {
                        this.store.setDeleteGrace(id, now + DAY);
                        this.event('hourly.grace', d, 'ok', { reason: 'unpaid_disk', until: now + DAY });
                        return;
                    }
                    if (now >= d.delete_grace_until) return this.removeLocked(d, 'unpaid_disk');
                }
            }
        });
    }

    // Stops a running computer. The stop instant is saved first, so the running time up to it is
    // billed at the running rate; the machine stops even when the wallet cannot be reached now,
    // and the bill is settled when it can. A failed orchestrator stop throws (it keeps running).
    async stopLocked(id, reason, now = this.now(), by = null) {
        await this.reconcileLocked(id);
        const d0 = this.store.getDesktop(id);
        if (!d0) return { zero: false, unavailable: false, gone: true };
        if (d0.status === 'running') this.store.saveHourly(id, { runUntil: now });
        if (d0.status !== 'stopped') {
            try { await this.hooks.stop(d0); }
            catch (e) {
                this.event('hourly.stop', d0, 'failed', { reason, error: e.message }, by);
                this.alert('hourly stop failed: the computer keeps running', { desktop: id, workspace: d0.workspace_id, reason, error: e.message });
                throw e;
            }
        }
        // Settled before the status changes: the time so far is billed at the rate it was run at
        let zero = false, unavailable = false;
        try { ({ zero } = await this.settleLocked(id, { upTo: now, partial: true })); }
        catch (e) { unavailable = true; this.event('hourly.settle', d0, 'failed', { error: e.message }); }
        if (d0.status !== 'stopped') this.store.setDesktopStatus(id, 'stopped');
        this.seen.delete(id);
        this.event('hourly.stop', d0, 'ok', { reason, zero, billingUnavailable: unavailable }, by);
        if (reason === 'zero_balance') this.notify({ kind: 'wallet_empty', desktop: d0, subject: `${id}|${now}`, data: { name: d0.name } });
        return { zero, unavailable };
    }

    stop(id, reason = 'user', by = null) {
        return this.locked(id, () => this.stopLocked(id, reason, this.now(), by));
    }

    // The stop instant of a computer that is about to stop (or fail) by another path: the running
    // time up to now is billed at the running rate, whatever happens to the wallet later
    noteStop(id, now = this.now()) {
        return this.locked(id, () => {
            const d = this.store.getDesktop(id);
            if (d && d.status === 'running') this.store.saveHourly(id, { runUntil: now });
        });
    }

    // The files go with the computer (only after 3 days at zero with the disk unpaid)
    async removeLocked(d, reason) {
        await this.hooks.remove(d);
        this.store.deleteDesktop(d.id);
        this.seen.delete(d.id);
        this.event('hourly.delete', d, 'ok', { reason });
    }

    // Deleting a computer: its open time is settled first, inside the lock. Billing down: refused
    // (BillingUnavailable), nothing deleted. An owed disk fee does not stop the delete (it is not
    // collected from a computer that is going).
    remove(id, by = null) { return this.locked(id, () => this.removeInLock(id, by)); }
    // The same for a caller that holds the computer's lock already (the delete route)
    async removeInLock(id, by = null) {
        const d0 = this.store.getDesktop(id);
        if (!d0) return null;
        let zero = false;
        try {
            try { ({ zero } = await this.settleLocked(id, { upTo: this.now(), partial: true })); }
            catch (e) { throw asUnavailable(e); }
            const d = this.store.getDesktop(id);
            await this.hooks.remove(d, by);   // the acting user (the cloud revocation names them)
            this.store.deleteDesktop(id);
            this.seen.delete(id);
            this.event('hourly.delete', d, 'ok', { reason: 'user', zero }, by);
        } catch (e) {
            // A delete that did not happen is recorded too: the computer is still there (task #65)
            this.event('hourly.delete', d0, 'failed', { reason: 'user', error: String(e.message).slice(0, 200) }, by);
            throw e;
        }
        return { zero };
    }

    // The start gate: the wallet holds START_HOURS of the running rate (after the off time owed)
    start(id, by = null) {
        return this.locked(id, async () => {
            const { zero } = await this.settleLocked(id, { upTo: this.now(), partial: true }).catch((e) => { throw asUnavailable(e); });
            const d = this.store.getDesktop(id);
            if (!d) throw new Error('no such computer');
            if (d.status === 'running') return { ok: true, already: true };
            // The gate and the start are one step for the whole workspace: the balance must cover two
            // hours of the running rate of every running (or building) hourly computer, this one included
            const gate = await this.lockWorkspace(d.workspace_id, async () => {
                const rates = hourlyRates(d, this.prices);
                const needed = startNeeded(rates.runPerHour + this.committedRate(d.workspace_id, ['running', 'creating'], id));
                const available = await this.available(d);
                if (zero || !(available >= needed)) {
                    const reason = zero ? 'unpaid' : 'insufficient';
                    this.event('hourly.start', d, 'refused', { reason, needed, available }, by);
                    return { ok: false, reason, needed, available };
                }
                // The intent first: if the gateway dies after the orchestrator started the computer,
                // the next settle finds it (reconcileLocked). A failed start stays an intent until
                // the orchestrator says what it is; the settle below decides it when it can.
                this.store.saveHourly(id, { startAt: this.now() });
                try { await this.hooks.start(d); }
                catch (e) {
                    await this.settleLocked(id, { upTo: this.now(), partial: true }).catch(() => {});
                    throw e;
                }
                this.store.setDesktopStatus(id, 'running');
                this.store.saveHourly(id, { warned: false, startAt: null });
                this.seen.set(id, this.now());
                return { ok: true, needed, available };
            });
            if (!gate.ok) return gate;
            // The time from here is running: settled now, so the boot is billed at the running rate
            await this.settleLocked(id, { upTo: this.now(), partial: true }).catch(() => {});
            this.event('hourly.start', d, 'ok', { needed: gate.needed, available: gate.available }, by);
            return gate;
        });
    }

    // A build that is done (creating -> running): the time while it was built was free, so the
    // bill starts now and the computer is running
    markRunning(id) {
        return this.locked(id, async () => {
            const d = this.store.getDesktop(id);
            if (!d || d.status !== 'creating') return;
            this.store.saveHourly(id, { from: this.now() });
            this.store.setDesktopStatus(id, 'running');
        });
    }

    // Creating an hourly computer: the same gate, before anything is built. The new computer is
    // already a row ('creating'), so it is counted with the others that are running or being built.
    checkStart(id) {
        return this.locked(id, async () => {
            const d = this.store.getDesktop(id);
            return this.lockWorkspace(d.workspace_id, async () => {
                const needed = startNeeded(hourlyRates(d, this.prices).runPerHour + this.committedRate(d.workspace_id, ['running', 'creating'], id));
                const available = await this.available(d);
                return { ok: available >= needed, needed, available };
            });
        });
    }

    // Hourly -> monthly: the open time is settled, then one month is paid now (under the
    // computer's switch count, so a retry sends the same transfer). pay(d, amount, {key, description})
    // is the server's payment (wallet, then the card); its errors go to the caller unchanged.
    // busy(): the computer is being paid for, rebuilt or deleted (asked inside the lock)
    switchToMonthly(id, { price, pay, by = null, busy = () => false }) {
        return this.locked(id, async () => {
            if (busy()) return { ok: false, reason: 'busy' };
            const now = this.now();
            const { zero } = await this.settleLocked(id, { upTo: now, partial: true }).catch((e) => { throw asUnavailable(e); });
            const d = this.store.getDesktop(id);
            if (!d) throw new Error('no such computer');
            if (d.billing_mode !== 'hourly') return { ok: true, paidUntil: d.paid_until, already: true };   // a switch that waited for the lock
            if (zero) return { ok: false, reason: 'unpaid' };
            // The price is worked out from the row read here, inside the lock: an add-on switched
            // on while this switch waited is in the month it pays (a number here is a price read before the lock)
            const amount = typeof price === 'function' ? price(d) : price;
            try {
                await pay(d, amount, { key: switchKey(this.store, d), description: `${d.name}: monthly` });
            } catch (e) {
                this.event('hourly.switch', d, 'failed', { to: 'monthly', amount, error: e.message }, by);
                throw e;
            }
            const next = this.store.startMonthly(id, now + PERIOD_MS);
            this.event('hourly.switch', next, 'ok', { to: 'monthly', amount, period: { from: now, to: next.paid_until } }, by);
            return { ok: true, paidUntil: next.paid_until };
        });
    }

    // Monthly -> hourly: at once when no month is paid; else at the end of the paid month (no
    // charge and no refund in between: the month is used up as paid)
    switchToHourly(id, now = this.now(), by = null, busy = () => false) {
        return this.locked(id, async () => {
            if (busy()) return { switchAt: null, reason: 'busy' };
            const d = this.store.getDesktop(id);
            if (!d) throw new Error('no such computer');
            if (d.billing_mode === 'hourly') return { switchAt: null };
            if (d.paid_until && d.paid_until > now) {
                const next = this.store.setSwitchTo(id, 'hourly');
                this.event('hourly.switch', next, 'scheduled', { to: 'hourly', at: next.paid_until }, by);
                return { switchAt: next.paid_until };
            }
            // A month asked for whose answer was lost: its money goes back first. After the switch nobody
            // would look for it again (its key names the period, and the period is gone)
            await this.hooks.returnMonth?.(d);
            const next = this.store.startHourly(id, now);
            this.event('hourly.switch', next, 'ok', { to: 'hourly', at: now }, by);
            return { switchAt: null };
        });
    }

    // The page's switch: to hourly, to monthly, or the mode it has already (cancels a pending switch)
    async switchMode(id, mode, opts = {}) {
        const d = this.store.getDesktop(id);
        if (mode === 'hourly') return this.switchToHourly(id, undefined, opts.by ?? null, opts.busy);
        if (d.billing_mode === 'hourly') return this.switchToMonthly(id, opts);
        if (d.switch_to) this.store.setSwitchTo(id, null);
        return { switchAt: null };
    }
}

module.exports = { HourlyBilling, switchKey, hourlyRates, startNeeded, renewable, labelOf, money, floor4, BillingUnavailable, HOUR, SLOT_MS, START_HOURS, WARN_HOURS, IDLE_MS, DELETE_AFTER_MS, deleteAtOf };
