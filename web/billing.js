// Wallets and charges (docs/SPEC.md 9.2 D5): abrdesk's own copy of the ufaas accounting
// service (owner's decision, 2026-10-29). One USD wallet per workspace; a desktop's monthly
// price moves from the workspace wallet to the platform wallet as one double-entry
// compound proposal with an idempotency key (a retry never charges twice).
//
const { TIERS, tierOf } = require('./desktops');
const A = require('./addons');

// Prices: USD per month, prepaid (docs/PLAN-open-source.md 4.1, owner 2026-11-08).
// A computer's price comes from its resources; the packages are presets of the same formula:
//   price = base + ramGb x perGbRam + vcpus x perVcpu + extra disk x perGbDisk
// Standard (2 vCPU / 4 GB / 20 GB) = 15, Pro (4 / 8 / 40) = 25, Max (8 / 16 / 50) = 45.
// BILLING_PRICES (JSON) overrides the numbers.
const DEFAULT_PRICES = {
    formula: { base: 5, perGbRam: 1, perVcpu: 3, per10GbDisk: 1 },
    // Extra per month for these OS kinds, by memory (licence and heavier images)
    kind: { windows: { 8: 6, 16: 8 }, android: { 8: 6, 16: 8 } },
    // Regular static residential IP: $3/month (owner 2026-11-25, reaffirmed 2026-12-02;
    // VIP IP at $6/month is tracked separately)
    ip: 3,
    // Hourly rental (docs/SPEC.md 9.2 D15): running = the monthly price / hoursPerMonth x
    // multiplier an hour; off = the disk only, diskPerGbMonth a GB a month
    hourly: { hoursPerMonth: 720, multiplier: 2, diskPerGbMonth: 0.1 },
    // The AI coding box (docs/PLAN-ai-box.md 5.2; owner 2026-11-15): one size (2 cores, 4 GB,
    // 20 GB) at one price a month. Not the formula: its $5 base pays for a desktop's machinery
    // (screen, guacd, sessions), which a box has none of.
    box: 7,
};
// Computers sold before the formula keep the price they were sold at (price_list 1)
const LEGACY_PRICES = {
    package: { standard: 19, pro: 29, max: 49 },
    kind: { windows: { pro: 6, max: 8 }, android: { pro: 6, max: 8 } },
    ip: 6,
};
// Limits of a custom configuration (PLAN D9)
const LIMITS = { vcpus: [1, 8], ramGb: [4, 16], diskGb: [20, 200] };
const PERIOD_MS = 30 * 24 * 3600 * 1000;
const CURRENCY = 'USD';

// Every part of a price is a finite number, 0 or more, and what is sold costs more than nothing: a
// mistake in BILLING_PRICES stops the start, it never makes a computer free (security review 2026-12-27)
function checkPrices(p) {
    const num = (v, name, positive = false) => { if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || (positive && v === 0)) throw new Error(`BILLING_PRICES: ${name} must be a ${positive ? 'positive number' : 'number, 0 or more'}`); };
    for (const [k, v] of Object.entries(p.formula)) num(v, `formula.${k}`);
    for (const [kind, table] of Object.entries(p.kind)) for (const [gb, v] of Object.entries(table || {})) { num(Number(gb), `kind.${kind}`); num(v, `kind.${kind}.${gb}`); }
    for (const [k, v] of Object.entries(p.hourly)) num(v, `hourly.${k}`, true);
    num(p.ip, 'ip', true);
    num(p.box, 'box', true);
    for (const tier of Object.keys(TIERS)) num(priceOf({ kind: 'plasma', tier }, p).total, `the price of ${tier}`, true);
    return p;
}
function loadPrices(env = process.env) {
    if (!env.BILLING_PRICES) return DEFAULT_PRICES;
    const p = JSON.parse(env.BILLING_PRICES);
    if (p.package) throw new Error('BILLING_PRICES: "package" is gone; set "formula" (base, perGbRam, perVcpu, per10GbDisk)');
    return checkPrices({
        formula: { ...DEFAULT_PRICES.formula, ...p.formula }, kind: { ...DEFAULT_PRICES.kind, ...p.kind },
        hourly: { ...DEFAULT_PRICES.hourly, ...p.hourly }, ip: p.ip ?? DEFAULT_PRICES.ip, box: p.box ?? DEFAULT_PRICES.box,
    });
}

const cents = (n) => Math.round(n * 100) / 100;
// Up to the cent: what a card must bring so the wallet is no longer short (a wallet holds parts of
// a cent). The 1e-6 is the float's noise: 0.15000000000000036 is 15 cents, not 16.
const centsUp = (n) => Math.ceil(n * 100 - 1e-6) / 100;
// The entry of a table by a name that may come from a request: never an inherited property
const own = (table, name) => (table && Object.hasOwn(table, name) ? table[name] : undefined);

// An amount of money is a finite number, 0 or more. Anything else is a mistake in a price: it stops
// here, before it counts as "nothing to pay" (NaN > 0 is false; security review 2026-12-27, M2)
function checkAmount(amount) {
    if (typeof amount !== 'number' || !Number.isFinite(amount) || amount < 0) throw new Error(`not an amount of money: ${amount}`);
    return amount;
}

// Monthly price of the residential IP for this computer: matches monthlyFor (boxes and
// custom-configured computers use the new list; legacy package-only computers keep LEGACY_PRICES.ip)
const ipPriceOf = (d, prices = DEFAULT_PRICES) => {
    if (d.kind === 'box') return prices.ip;
    if (d.vcpus != null && d.ram_gb != null && d.disk_gb != null) return prices.ip;
    return (d.price_list || 1) === 1 ? LEGACY_PRICES.ip : prices.ip;
};

// Disk that comes with a memory size, in GB
const includedDiskGb = (ramGb) => Math.min(5 * ramGb, 50);

function checkConfig({ vcpus, ramGb, diskGb, kind }) {
    for (const [k, v] of [['vcpus', vcpus], ['ramGb', ramGb], ['diskGb', diskGb]]) {
        const [lo, hi] = LIMITS[k];
        if (!Number.isInteger(v) || v < lo || v > hi) throw new Error(`${k} must be a whole number from ${lo} to ${hi}`);
    }
    if (vcpus > ramGb) throw new Error('vcpus: at most one per GB of memory');
    if ((kind === 'windows' || kind === 'android') && ramGb < 8) throw new Error('Windows and Android need 8 GB of memory or more');
}

// What the OS adds, by memory: the largest step at or below ramGb
function kindExtra(table, ramGb) {
    let extra = 0;
    for (const [from, amount] of Object.entries(table || {})) if (ramGb >= Number(from)) extra = amount;
    return extra;
}

// Monthly price of a computer: { total, lines: [{ item, amount }], currency }.
// Give a package (tier) or a configuration (vcpus, ramGb, diskGb). priceList 1 = sold
// before the formula: the old package prices.
// addons: the paid add-on ids (addons.js); each is its own line at its resources' price
function priceOf({ kind, tier, vcpus, ramGb, diskGb, ipCountry = null, priceList = 2, addons = [] }, prices = DEFAULT_PRICES) {
    const lines = [];
    if (kind === 'box') {
        // One size, one price; a residential IP of its own is the usual add-on. Never add-ons.
        if (addons.length) throw new Error('a box has no add-ons');
        lines.push({ item: 'box', amount: prices.box ?? DEFAULT_PRICES.box });
        if (ipCountry) lines.push({ item: 'ip', amount: prices.ip });
    } else if (priceList === 1) {
        const base = own(LEGACY_PRICES.package, tier);
        if (base == null) throw new Error(`no price for tier ${tier}`);
        lines.push({ item: 'package', amount: base });
        const extra = own(own(LEGACY_PRICES.kind, kind), tier);
        if (extra) lines.push({ item: 'kind', amount: extra });
        if (ipCountry) lines.push({ item: 'ip', amount: LEGACY_PRICES.ip });
        for (const id of addons) lines.push({ item: `addon:${id}`, amount: A.addonPrice(id, prices.formula) });
    } else {
        const preset = tierOf(tier);
        if (vcpus == null && ramGb == null && diskGb == null) {
            if (!preset) throw new Error(`no price for tier ${tier}`);
            ({ cpus: vcpus, memoryGb: ramGb, diskGb } = preset);
        } else {
            checkConfig({ vcpus, ramGb, diskGb, kind });
        }
        const f = prices.formula;
        const extraDisk = Math.max(0, diskGb - includedDiskGb(ramGb));
        lines.push({ item: 'package', amount: cents(f.base + ramGb * f.perGbRam + vcpus * f.perVcpu + extraDisk * f.per10GbDisk / 10) });
        const extra = kindExtra(own(prices.kind, kind), ramGb);
        if (extra) lines.push({ item: 'kind', amount: extra });
        if (ipCountry) lines.push({ item: 'ip', amount: prices.ip });
        for (const id of addons) lines.push({ item: `addon:${id}`, amount: A.addonPrice(id, prices.formula) });
    }
    return { total: checkAmount(cents(lines.reduce((s, l) => s + l.amount, 0))), lines, currency: CURRENCY };
}

// The monthly price of a stored computer: its own configuration (new list) when it has one,
// else its package on the list it was sold on
function monthlyFor(d, prices = DEFAULT_PRICES) {
    // A person's own computer is free and never billed (docs/PLAN-home-computer.md H4, I11)
    if (d.kind === 'home') throw new Error('a home computer has no price');
    const ipCountry = d.ip_country || (d.proxy ? 'custom' : null);
    // Its paid add-ons (paid_addons: on, and not one the price already had; store.js)
    const addons = A.idsOf(d.paid_addons);
    if (d.kind === 'box') return priceOf({ kind: 'box', ipCountry, addons }, prices).total;
    if (d.vcpus != null && d.ram_gb != null && d.disk_gb != null) {
        return priceOf({ kind: d.kind, vcpus: d.vcpus, ramGb: d.ram_gb, diskGb: d.disk_gb, ipCountry, priceList: 2, addons }, prices).total;
    }
    return priceOf({ kind: d.kind, tier: d.tier, ipCountry, priceList: d.price_list || 1, addons }, prices).total;
}

// What /api/wallet/prices shows: per package the price, per OS the extra, the IP, and the
// formula with its limits for a custom configuration. Computed here, never in the browser.
function priceTable(prices = DEFAULT_PRICES) {
    const h = prices.hourly || DEFAULT_PRICES.hourly;
    const out = { package: {}, kind: {}, kindByMemory: prices.kind, ip: prices.ip, box: prices.box ?? DEFAULT_PRICES.box, formula: prices.formula, limits: LIMITS, includedDisk: { perGbRam: 5, maxGb: 50 },
        hourly: { hoursPerMonth: h.hoursPerMonth, multiplier: h.multiplier, diskPerGbMonth: h.diskPerGbMonth, package: {} } };
    for (const tier of Object.keys(TIERS)) {
        const plain = priceOf({ kind: 'plasma', tier }, prices);
        out.package[tier] = plain.total;
        out.hourly.package[tier] = plain.total / h.hoursPerMonth * h.multiplier;
        for (const kind of ['windows', 'android']) {
            const extra = priceOf({ kind, tier }, prices).lines.find((l) => l.item === 'kind');
            if (extra) (out.kind[kind] ||= {})[tier] = extra.amount;
        }
    }
    return out;
}

// Part of a monthly price for the rest of a paid period (adding an IP mid-period)
function prorate(monthly, paidUntil, now = Date.now()) {
    const left = Math.max(0, Math.min(PERIOD_MS, paidUntil - now));
    return cents(monthly * left / PERIOD_MS);
}

class InsufficientFunds extends Error {
    constructor(available, needed) {
        super(`insufficient balance: ${available} < ${needed}`);
        Object.assign(this, { available, needed, code: 'insufficient_funds' });
    }
}

// The accounting service's HTTP API (mirza/accounting: /api/accounting/v1), called as the
// gateway's USSO agent (web/usso-agent.js; abrdesk tenant, finance/abrdesk-accounting
// scopes). No API key (owner, 2026-10-30).
class Accounting {
    constructor({ url, agent, fetchImpl = fetch, platformWorkspace = 'abrdesk-platform' }) {
        if (!agent) throw new Error('accounting: no USSO agent');
        Object.assign(this, { url: url.replace(/\/+$/, '') + '/api/accounting/v1', agent, fetchImpl, platformWorkspace });
        this.wallets = new Map();   // workspace id -> wallet id
        this.finding = new Map();   // workspace id -> the lookup in flight (two at once would make two wallets)
        this.depositing = new Map(); // key -> the keyed top-up in flight (a double click waits for the first)
        this.charged = new Map();   // idempotency key -> the done proposal (a retry is a no-op)
    }

    async call(method, path, body, retried = false) {
        const r = await this.fetchImpl(this.url + path, {
            method, signal: AbortSignal.timeout(20000),
            headers: { authorization: 'Bearer ' + await this.agent.token(), accept: 'application/json', ...(body ? { 'content-type': 'application/json' } : {}) },
            body: body ? JSON.stringify(body) : undefined,
        });
        // A token refused before its time (revoked, scopes changed): one new token, one retry
        if (r.status === 401 && !retried) { this.agent.drop(); return this.call(method, path, body, true); }
        const out = await r.json().catch(() => ({}));
        // 200 for a key accounting already had (the transfer was made before), 201 for a new one
        if (out && typeof out === 'object') Object.defineProperty(out, 'httpStatus', { value: r.status, configurable: true });
        if (!r.ok) {
            const e = new Error(`accounting ${method} ${path.split('?')[0]}: ${r.status} ${JSON.stringify(out.detail || out.error_code || out).slice(0, 160)}`);
            e.status = r.status;
            throw e;
        }
        return out;
    }

    // A transfer (compound proposal) that went through, else an error. Accounting answers a
    // refused transfer (a wallet short, a rule) with HTTP 201 and status "error", and a
    // concurrent one may still be "processing": neither is money moved. Nothing is cached
    // for them; accounting tries the same key again on the next call.
    async propose(body, { remember = true } = {}) {
        const done = await this.call('POST', '/compound-proposals', body);
        if (done.status !== 'completed') {
            const e = new Error(`accounting refused transfer ${body.idempotency_key}: ${done.status}`);
            Object.assign(e, { name: 'AccountingRefused', proposal: done.uid, proposalStatus: done.status });
            throw e;
        }
        if (remember) this.charged.set(body.idempotency_key, done);
        return done;
    }

    // The workspace's default USD wallet, created on first use
    walletId(workspaceId, opts = {}) {
        if (this.wallets.has(workspaceId)) return Promise.resolve(this.wallets.get(workspaceId));
        if (!this.finding.has(workspaceId)) this.finding.set(workspaceId, this.findWallet(workspaceId, opts).finally(() => this.finding.delete(workspaceId)));
        return this.finding.get(workspaceId);
    }

    async findWallet(workspaceId, { purpose = 'regular', ownerType = 'user', balanceType } = {}) {
        if (balanceType && !this.wallets.has(workspaceId)) {
            // A wallet that must be of one kind (the money-in wallet may go negative): one
            // found of the other kind would refuse every transfer
            const found = await this.call('GET', '/wallets?workspace_id=' + encodeURIComponent(workspaceId));
            const w = (Array.isArray(found) ? found : (found.items || [])).find(x => x.workspace_id === workspaceId);
            if (w && (w.balance_type || 'positive') !== balanceType) throw new Error(`accounting: wallet of ${workspaceId} is ${w.balance_type || 'positive'}, needs ${balanceType}`);
        }
        if (this.wallets.has(workspaceId)) return this.wallets.get(workspaceId);
        const found = await this.call('GET', '/wallets?workspace_id=' + encodeURIComponent(workspaceId));
        const items = Array.isArray(found) ? found : (found.items || []);
        let w = items.find(x => x.workspace_id === workspaceId && x.is_default) || items.find(x => x.workspace_id === workspaceId);
        if (!w) {
            w = await this.call('POST', '/wallets', {
                workspace_id: workspaceId, is_default: true, owner_type: ownerType, wallet_purpose: purpose,
                main_currency: CURRENCY, meta_data: { product: 'abrdesk' },
                ...(balanceType ? { balance_type: balanceType } : {}),
            });
        }
        this.wallets.set(workspaceId, w.uid);
        return w.uid;
    }

    platformWallet() { return this.walletId(this.platformWorkspace, { purpose: 'treasury', ownerType: 'tenant' }); }

    // Where money from outside comes in, one wallet per payment service ("stripe", later
    // "crypto"): it may go negative, and its total is minus all that service brought in,
    // to be matched against the provider's payouts. (The platform treasury is a positive
    // wallet: accounting refuses to take it below zero.)
    moneyInWallet(source) {
        if (!/^[a-z0-9-]{1,32}$/.test(source)) throw new Error('bad money-in source ' + source);
        return this.walletId(`${this.platformWorkspace.replace(/-platform$/, '')}-${source}`, { purpose: 'treasury', ownerType: 'tenant', balanceType: 'negative' });
    }

    // { total, held, available } in USD (zeros for an empty wallet)
    async balance(workspaceId) {
        const w = await this.call('GET', '/wallets/' + await this.walletId(workspaceId));
        const b = (w.balance || {})[CURRENCY] || {};
        return { total: Number(b.total || 0), held: Number(b.held || 0), available: Number(b.available ?? b.total ?? 0), currency: CURRENCY };
    }

    // The balance of a workspace that has a wallet, else null; never makes one (the owner's
    // panel lists workspaces: a wallet made there would pass creditPayment's typo check)
    async balanceIfAny(workspaceId) {
        if (!this.wallets.has(workspaceId)) {
            const found = await this.call('GET', '/wallets?workspace_id=' + encodeURIComponent(workspaceId));
            if (!(Array.isArray(found) ? found : (found.items || [])).some(w => w.workspace_id === workspaceId)) return null;
        }
        return this.balance(workspaceId);
    }

    // Move `amount` from the workspace wallet to the platform wallet, once per `key`.
    // When `retry` is true (a kept quote from a prior non-customer failure), ask accounting
    // under the same idempotency key first so a transfer that committed before a lost answer
    // is recovered even if the balance fell below `amount`.
    async charge(workspaceId, amount, { key, description, retry = false }) {
        if (checkAmount(amount) === 0) return null;
        if (this.charged.has(key)) return this.charged.get(key);
        if (retry) {
            try { return await this.transfer(workspaceId, amount, { key, description }); }
            catch (e) {
                // Only a refused ("error") proposal can be a shortfall; "processing" is still in flight
                if (e.name !== 'AccountingRefused' || e.proposalStatus !== 'error') throw e;
                const { available } = await this.balance(workspaceId);
                if (available < amount) throw new InsufficientFunds(available, amount);
                throw e;
            }
        }
        const { available } = await this.balance(workspaceId);
        if (available < amount) throw new InsufficientFunds(available, amount);
        return this.transfer(workspaceId, amount, { key, description });
    }

    // The same transfer as charge, without asking the balance first. For hourly periods: a
    // retry after a lost answer finds its own transfer already made, and a balance that fell
    // by that very transfer is not a shortfall. A refusal (status "error") is AccountingRefused.
    async transfer(workspaceId, amount, { key, description, remember = true }) {
        if (checkAmount(amount) === 0) return null;
        if (remember && this.charged.has(key)) return this.charged.get(key);
        const [from, to] = [await this.walletId(workspaceId), await this.platformWallet()];
        return this.propose({
            description, idempotency_key: key, status: 'init', meta_data: { product: 'abrdesk', workspace_id: workspaceId },
            legs: [{ currency: CURRENCY, amount, participants: [{ wallet_id: from, amount: -amount }, { wallet_id: to, amount }] }],
        }, { remember });
    }

    // Money back from the platform wallet to the workspace's (a paid change that could not
    // be made, e.g. a package upgrade that did not start), once per `key`
    async refund(workspaceId, amount, { key, description }) {
        return this.credit(workspaceId, amount, { key, description, meta: { refund: true } });
    }

    // Money into the workspace wallet, once per `key` (accounting keeps one compound
    // proposal per key). from 'treasury' (the platform wallet): refunds of what was paid
    // to it. from a payment service ('stripe'): money that arrived from outside, through
    // that service's money-in wallet (web/ipg; key "stripe:<PaymentIntent>").
    async credit(workspaceId, amount, { key, description, meta = {}, from = 'treasury' }) {
        if (checkAmount(amount) === 0) return null;
        if (!key) throw new Error('a credit needs a key');
        if (this.charged.has(key)) return this.charged.get(key);
        const src = from === 'treasury' ? await this.platformWallet() : await this.moneyInWallet(from);
        const to = await this.walletId(workspaceId);
        return this.propose({
            description, idempotency_key: key, status: 'init', meta_data: { product: 'abrdesk', workspace_id: workspaceId, ...(from === 'treasury' ? {} : { source: from }), ...meta },
            legs: [{ currency: CURRENCY, amount, participants: [{ wallet_id: src, amount: -amount }, { wallet_id: to, amount }] }],
        });
    }

    // A card payment the owner tops up by hand (Stripe payment link, until automatic card
    // payments): through the Stripe money-in wallet, keyed "stripe:<PaymentIntent>" as the
    // automatic path (web/ipg) keys it, so one payment never tops up twice. Always asks
    // accounting (not this process's memory): the same key for another workspace or amount
    // is a 409 there. again: this payment was added before; nothing was added now.
    async creditPayment(workspaceId, amount, { key, description }) {
        checkAmount(amount);
        // Only a workspace that has a wallet (the payer saw the link on the wallet page, which
        // makes it): a mistyped id must not take the payment's key
        const found = await this.call('GET', '/wallets?workspace_id=' + encodeURIComponent(workspaceId));
        if (!(Array.isArray(found) ? found : (found.items || [])).some(w => w.workspace_id === workspaceId)) throw new Error('workspace: no wallet for this workspace id');
        const was = this.charged.has(key);
        const done = await this.propose({
            description, idempotency_key: key, status: 'init',
            meta_data: { product: 'abrdesk', workspace_id: workspaceId, source: 'stripe', manual: true },
            legs: [{ currency: CURRENCY, amount, participants: [{ wallet_id: await this.moneyInWallet('stripe'), amount: -amount }, { wallet_id: await this.walletId(workspaceId), amount }] }],
        });
        return { again: was || done.httpStatus === 200 };
    }

    // Top-up by the platform owner (until online payment): money into the workspace wallet
    async deposit(workspaceId, amount, note) {
        checkAmount(amount);
        return this.call('POST', `/wallets/${await this.walletId(workspaceId)}/deposit`, { amount, currency: CURRENCY, meta_data: { note: note || 'manual top-up' } });
    }

    // The same top-up once per `key` (the form makes one: a double click, or a retry after a lost
    // answer, adds nothing more). Accounting's deposit has no key, so it is a transfer from the
    // money taken by hand (abrdesk-manual, as a paid credit code). The same key for another
    // workspace or amount is a 409. again: it was added before; nothing was added now.
    depositOnce(workspaceId, amount, { key, note }) {
        const first = this.depositing.get(key) || Promise.resolve();
        const run = first.catch(() => {}).then(async () => {
            checkAmount(amount);
            const done = await this.propose({
                description: note, idempotency_key: key, status: 'init',
                meta_data: { product: 'abrdesk', workspace_id: workspaceId, source: 'manual', manual: true, note },
                legs: [{ currency: CURRENCY, amount, participants: [{ wallet_id: await this.moneyInWallet('manual'), amount: -amount }, { wallet_id: await this.walletId(workspaceId), amount }] }],
            }, { remember: false });
            return { again: done.httpStatus === 200 };
        });
        this.depositing.set(key, run);
        const forget = () => { if (this.depositing.get(key) === run) this.depositing.delete(key); };
        run.then(forget, forget);
        return run;
    }

    async transactions(workspaceId, limit = 20) {
        const out = await this.call('GET', `/wallets/${await this.walletId(workspaceId)}/transactions?limit=${limit}`);
        return Array.isArray(out) ? out : (out.items || []);
    }
}

// Which workspace the platform owner's manual top-up goes to: the one a user gave support
// (the wallet page's support message carries it), else the owner's current one
function topUpTarget(requested, current) {
    if (requested == null || (typeof requested === 'string' && requested.trim() === '')) return current;
    const ws = typeof requested === 'string' ? requested.trim() : '';
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(ws)) throw new Error('workspace: give a workspace id');
    return ws;
}

// The Stripe payment link (PAYMENT_LINK) for this workspace: Stripe keeps the workspace as
// client_reference_id (letters, digits, "-" and "_", up to 200) and fills in the email,
// so the owner sees in Stripe whose payment it is. Only a buy.stripe.com link.
function payLinkFor(link, workspaceId, email) {
    let u;
    try { u = new URL(String(link || '')); } catch { return null; }
    if (u.protocol !== 'https:' || u.hostname !== 'buy.stripe.com') return null;
    if (!/^[A-Za-z0-9_-]{1,200}$/.test(String(workspaceId || ''))) return null;
    u.searchParams.set('client_reference_id', workspaceId);
    if (email) u.searchParams.set('prefilled_email', String(email));
    return u.toString();
}

// The payment the owner's top-up is for: a Stripe PaymentIntent id ("pi_…", as Stripe's
// payments list shows it), or none (crypto, bank). Its key is the automatic path's.
function paymentKey(v) {
    if (v == null || (typeof v === 'string' && v.trim() === '')) return null;
    const id = typeof v === 'string' ? v.trim() : '';
    if (!/^pi_[A-Za-z0-9]{8,64}$/.test(id)) throw new Error('payment: give the Stripe payment id (pi_...)');
    return 'stripe:' + id;
}

// The key the owner's top-up form made for this top-up (a UUID; a new one for each form), or null:
// a page from before the form had one
function topUpKey(v) {
    if (v == null) return null;
    if (typeof v !== 'string' || !/^[A-Za-z0-9_-]{16,64}$/.test(v)) throw new Error('key: 16-64 letters, digits, "-" or "_"');
    return 'topup:' + v;
}

// app.abrdesk.com (SaaS) never builds a computer for free (owner, 2026-11-01: a computer
// was made with an empty wallet while the billing agent was not registered). With billing
// off it refuses; the owner's own server (not SaaS) may run without billing.
// The card could not pay what the wallet lacked (docs/SPEC.md 9.5). status: what the
// payment service said: declined | action_required | no_card | autopay_off | paid_not_credited,
// or unavailable (the payment service did not answer), or paid_but_short (the card paid
// this key's shortfall earlier and the wallet spent it on something else meanwhile)
class CardProblem extends Error {
    constructor(status, needed, available, detail = {}) {
        super('card ' + status);
        Object.assign(this, { name: 'CardProblem', status, needed, available, detail });
    }
}

// Pay `amount` from the workspace wallet; when the wallet is short and the workspace has a
// card payment service (ipg), the saved card pays exactly what is missing first. The card's
// charge key follows the wallet charge's key, so a retry never charges the card twice.
async function chargeWithAutopay(accounting, ipg, workspaceId, amount, { key, description, retry = false }) {
    try {
        return await accounting.charge(workspaceId, amount, { key, description, retry });
    } catch (e) {
        if (!(e instanceof InsufficientFunds) || !ipg) throw e;
        // Rounded up: short by less than a cent is still short, and 0 is no amount to ask a card for
        const missing = Math.max(0.01, centsUp(amount - e.available));
        let r;
        try { r = await ipg.charge(workspaceId, missing, { key: 'autopay:' + key, description }); }
        catch (err) { throw new CardProblem('unavailable', amount, e.available, { error: err.message }); }
        if (r.status !== 'succeeded') throw new CardProblem(r.status, amount, e.available, r);
        try { return await accounting.charge(workspaceId, amount, { key, description }); }
        catch (err) {
            // The card paid this key's shortfall before, and that money went to something
            // else meanwhile: not charged twice; ours to look at (the computer stays on)
            if (err instanceof InsufficientFunds && r.again) throw new CardProblem('paid_but_short', amount, err.available, r);
            throw err;
        }
    }
}

// What the gateway and the card payment service (web/ipg) may do in accounting, as the
// abrdesk USSO agent
const ACCOUNTING_SCOPES = [
    'manage:finance/abrdesk-accounting/wallet',
    'create:finance/abrdesk-accounting/compoundproposal',
    'read:finance/abrdesk-accounting/transaction',
];

function billingGate(saas, billingOn) {
    return saas && !billingOn ? 'billing unavailable' : null;
}

// Does starting this computer pay a period first? When its period ended, or (SaaS) when it
// never had one: made while billing was off.
function dueOnStart(d, saas, now = Date.now()) {
    return d.paid_until ? d.paid_until <= now : saas;
}

module.exports = { checkAmount, monthlyFor, ipPriceOf, priceTable, includedDiskGb, LIMITS, LEGACY_PRICES, CardProblem, chargeWithAutopay, ACCOUNTING_SCOPES, billingGate, dueOnStart, topUpTarget, payLinkFor, paymentKey, topUpKey, DEFAULT_PRICES, PERIOD_MS, CURRENCY, loadPrices, priceOf, prorate, Accounting, InsufficientFunds };
