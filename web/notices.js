// Messages to a computer's owner outside the panel (SPEC D11, D15; card #68). Four events:
//   wallet_empty    the hourly wallet ran out: the computer stopped (web/hourly.js)
//   unpaid_stopped  a monthly period was not paid: the computer stopped (server.js renewDue)
//   deletion_soon   deletion is about a day away (web/unpaid.js, web/hourly.js)
//   hourly_ending   about an hour of the hourly balance is left (web/hourly.js)
//
// Queuing: enqueue() stores one row per owner, kind and subject (the subject names the computer and
// its period). The unique key is the record that a message exists, so a repeat from a sweep is never
// queued or sent again. Sending: flush() (every minute, from server.js) takes the due rows, looks up the
// owner's e-mail address in USSO (the gateway's agent, web/members.js createPersonLookup), and calls
// the sender. A failure is a structured event (the error code only, never its text or any address),
// and the row is tried again later with a growing wait. After MAX_TRIES the row is failed and an event
// says so. Billing never waits for any of this: enqueue() never throws.
//
// The sender is not chosen yet (card #68, a decision for the owner): with no sender, nothing is sent
// and the rows wait. A sender is a function send({ to, subject, text }) that resolves when accepted.
const MIN = 60 * 1000;
const HOUR = 60 * MIN;
// 12 tries reach the give-up in about 20 hours (the waits below), before a message expires at 48 hours.
const MAX_TRIES = 12;
const BACKOFF_CAP_MS = 6 * HOUR;
const STALE_MS = 48 * HOUR;     // a message not sent within this is expired
const KEEP_MS = 90 * 24 * HOUR; // finished rows are deleted after this
const TZ = 'Asia/Tehran';

const KINDS = Object.freeze(['wallet_empty', 'unpaid_stopped', 'deletion_soon', 'hourly_ending']);

// The wait before try n+1: 1 minute, 2, 4, ... up to 6 hours
const backoffMs = (attempts) => Math.min(MIN * 2 ** Math.max(0, attempts - 1), BACKOFF_CAP_MS);

const when = (ms, locale) => new Intl.DateTimeFormat(locale, { timeZone: TZ, dateStyle: 'medium', timeStyle: 'short' }).format(new Date(ms));

// The Persian and the English text of each message. data: { name, deleteAt (ms, optional) }.
// The name of a computer is the owner's own text: it is shown, never logged.
function render(kind, data = {}) {
    const name = String(data.name || '');
    const hasDate = typeof data.deleteAt === 'number' && Number.isFinite(data.deleteAt);
    const faDate = hasDate ? when(data.deleteAt, 'fa-IR') : null;
    const enDate = hasDate ? when(data.deleteAt, 'en-GB') : null;
    switch (kind) {
        case 'wallet_empty':
            return {
                subject: 'کیف پول تمام شد و کامپیوتر خاموش شد | Wallet empty: computer stopped',
                text: `موجودی کیف پول تمام شد و کامپیوتر «${name}» خاموش شد. فایل‌هایتان سر جایشان می‌ماند. برای روشن کردن دوباره، کیف پول را شارژ کنید.\n\n`
                    + `Your wallet ran out of balance and the computer "${name}" was stopped. Your files are kept. To start it again, top up the wallet.\n`,
            };
        case 'unpaid_stopped':
            return {
                subject: 'دورهٔ ماهانه پرداخت نشد و کامپیوتر خاموش شد | Monthly period unpaid: computer stopped',
                text: `دورهٔ ماهانهٔ کامپیوتر «${name}» پرداخت نشد و کامپیوتر خاموش شد. فایل‌هایتان سر جایشان می‌ماند. برای روشن کردن، دورهٔ ماه را پرداخت کنید.`
                    + (hasDate ? ` اگر تا ${faDate} پرداخت کامل انجام نشود، کامپیوتر و فایل‌هایش حذف می‌شوند.` : '')
                    + `\n\nThe monthly period of the computer "${name}" was not paid and the computer was stopped. Your files are kept. To start it again, pay the period.`
                    + (hasDate ? ` If it is not paid in full by ${enDate}, the computer and its files will be deleted.` : '') + '\n',
            };
        case 'deletion_soon':
            return {
                subject: 'کامپیوتر کمتر از یک روز دیگر حذف می‌شود | Computer deleted in less than a day',
                text: (hasDate
                    ? `کامپیوتر «${name}» و فایل‌هایش تا ${faDate} حذف می‌شوند، مگر پیش از آن پرداخت کامل انجام شود.\n\n`
                        + `The computer "${name}" and its files will be deleted by ${enDate}, unless it is paid in full first.\n`
                    : `کامپیوتر «${name}» و فایل‌هایش کمتر از یک روز دیگر حذف می‌شوند، مگر پیش از آن پرداخت کامل انجام شود.\n\n`
                        + `The computer "${name}" and its files will be deleted in less than a day, unless it is paid in full first.\n`),
            };
        case 'hourly_ending':
            return {
                subject: 'موجودی ساعتی تقریباً تمام است | Hourly balance almost used up',
                text: `حدود یک ساعت از موجودی کامپیوتر ساعتی «${name}» باقی مانده است. کیف پول را شارژ کنید تا کامپیوتر خاموش نشود.\n\n`
                    + `About one hour of balance is left for the hourly computer "${name}". Top up the wallet so that it does not stop.\n`,
            };
        default:
            throw new Error(`unknown notice kind: ${kind}`);
    }
}

// Only what a message needs is kept in the row: a short name. The deletion date is not stored: it is
// read at send time (deadlineFor), because a grace can move it after the message was queued.
function dataOf(data) {
    const out = {};
    if (data && typeof data.name === 'string') out.name = data.name.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 80);
    return out;
}

// The code of an error for the log: a short token, never its message (a message may carry an address or a token)
function codeOf(e) {
    const raw = (e && (e.code || e.name)) || 'Error';
    return String(raw).replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 40) || 'Error';
}

class OwnerNotices {
    // store: web/store.js. send: null (no sender yet) or send({ to, subject, text }) -> a promise.
    // personOf(workspaceId, userId) -> { email } or null (web/members.js, USSO as the gateway's agent).
    // deadlineFor(row) -> { at } (the deletion instant now, read at send time) or null (the computer is
    // paid or gone: the message is expired). Without it, the instant stored with the row is used.
    constructor({ store, send = null, personOf = async () => null, record = () => {}, now = () => Date.now(), deadlineFor = null }) {
        Object.assign(this, { store, send, personOf, record, now, deadlineFor, busy: false });
    }

    // Stale rows: a pending message older than STALE_MS is expired (never sent); sent, failed and
    // expired rows older than KEEP_MS are deleted. The unique key of a deleted row is gone with it,
    // which is safe: its event happened long before any sweep could queue it again.
    maintain(now) {
        const expired = this.store.expireNoticesBefore(now - STALE_MS);
        if (expired > 0) this.record('notice.expired', { result: 'expired', detail: { count: expired, reason: 'older than 48 hours' } });
        const purged = this.store.purgeNoticesBefore(now - KEEP_MS);
        return { expired, purged };
    }

    // Queues a message once. -> true when queued now, false when it was already queued (or could not be queued).
    enqueue({ kind, ownerId, workspaceId = null, desktopId = null, subject, data = {} }) {
        if (!KINDS.includes(kind) || !ownerId || typeof subject !== 'string') return false;
        try {
            return this.store.addNotice({ ownerId, workspaceId, desktopId, kind, subject, data: dataOf(data), now: this.now() });
        } catch (e) {
            this.record('notice.queue_failed', { result: 'failed', workspace: workspaceId, desktop: desktopId, detail: { kind, error: codeOf(e) } });
            return false;
        }
    }

    // Sends the due messages, one at a time. -> { sent, retry, failed, held, expired, skipped? }
    // One flush at a time: a call while another runs returns { skipped: 'busy' } at once.
    async flush({ limit = 20 } = {}) {
        if (this.busy) return { sent: 0, retry: 0, failed: 0, held: 0, expired: 0, skipped: 'busy' };
        this.busy = true;
        try { return await this.run(limit); }
        finally { this.busy = false; }
    }

    async run(limit) {
        const out = { sent: 0, retry: 0, failed: 0, held: 0, expired: 0 };
        const now = this.now();
        this.maintain(now);
        if (!this.send) return { ...out, skipped: 'no sender' };
        for (const row of this.store.dueNotices(now, limit)) {
            const attempts = row.attempts + 1;
            const meta = { kind: row.kind, attempts };
            try {
                // The deletion date is read now, not when queued: a grace may have moved it since
                let data = JSON.parse(row.data || '{}');
                if (row.kind === 'deletion_soon' && this.deadlineFor) {
                    const dl = this.deadlineFor(row);
                    if (!dl) {
                        this.store.expireNotice(row.id);
                        out.expired++;
                        this.record('notice.expired', { result: 'expired', workspace: row.workspace_id, desktop: row.desktop_id, detail: { kind: row.kind, reason: 'no longer unpaid' } });
                        continue;
                    }
                    data = { ...data, deleteAt: dl.at };
                }
                const person = await this.personOf(row.workspace_id, row.owner_id);
                const to = person && person.email;
                if (!to) {
                    if (attempts >= MAX_TRIES) {
                        this.store.failNotice(row.id, attempts);
                        out.failed++;
                        this.record('notice.failed', { result: 'failed', workspace: row.workspace_id, desktop: row.desktop_id, detail: { ...meta, error: 'no e-mail address' } });
                    } else {
                        this.store.retryNotice(row.id, attempts, now + backoffMs(attempts));
                        out.held++;
                        this.record('notice.held', { result: 'held', workspace: row.workspace_id, desktop: row.desktop_id, detail: { ...meta, error: 'no e-mail address' } });
                    }
                    continue;
                }
                const msg = render(row.kind, data);
                await this.send({ to, subject: msg.subject, text: msg.text, id: row.id });
                this.store.markNoticeSent(row.id, this.now());
                out.sent++;
                this.record('notice.sent', { result: 'sent', workspace: row.workspace_id, desktop: row.desktop_id, detail: { ...meta } });
            } catch (e) {
                // e.permanent: the sender says another try cannot help (a refused address)
                if (attempts >= MAX_TRIES || (e && e.permanent === true)) {
                    this.store.failNotice(row.id, attempts);
                    out.failed++;
                    this.record('notice.failed', { result: 'failed', workspace: row.workspace_id, desktop: row.desktop_id, detail: { ...meta, error: codeOf(e) } });
                } else {
                    this.store.retryNotice(row.id, attempts, this.now() + backoffMs(attempts));
                    out.retry++;
                    this.record('notice.retry', { result: 'retry', workspace: row.workspace_id, desktop: row.desktop_id, detail: { ...meta, error: codeOf(e) } });
                }
            }
        }
        return out;
    }
}

module.exports = { OwnerNotices, render, KINDS, backoffMs, MAX_TRIES, codeOf };
