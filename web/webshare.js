// Shared datacenter lines from Webshare (owner, 2026-10-31): the gateway reads the account's
// proxy list into the IP stock, asks Webshare to replace dead proxies, and buys more when
// computers outgrow the lines (WEBSHARE_LINE_COMPUTERS per line). It buys only from the
// account's credit: Webshare needs a reCAPTCHA when a card would be charged, so a purchase
// that is not fully paid by credit is never sent, and the IP page says the credit is short.
// API: https://apidocs.webshare.io (Authorization: Token <key>).
const API = 'https://proxy.webshare.io';
const SOURCE = 'webshare';
const BUY_STEP = 10;           // buy in steps of 10 proxies, not one at a time
const REPLACE_AGAIN_MS = 60 * 60 * 1000;
const BUY_AGAIN_MS = 60 * 60 * 1000;    // after a purchase, wait for Webshare to apply it

class Webshare {
    constructor({ apiKey, fetchImpl = fetch, base = API }) {
        if (!apiKey) throw new Error('Webshare: no API key');
        Object.assign(this, { apiKey, fetchImpl, base });
    }

    async call(method, path, body) {
        const r = await this.fetchImpl(this.base + path, {
            method, signal: AbortSignal.timeout(20000),
            headers: { authorization: 'Token ' + this.apiKey, accept: 'application/json', ...(body ? { 'content-type': 'application/json' } : {}) },
            body: body ? JSON.stringify(body) : undefined,
        });
        const out = await r.json().catch(() => ({}));
        if (!r.ok) {
            // The status and a fixed reason only: Webshare's answer body is never in the message
            // (it goes into events and logs)
            const e = new Error(`Webshare ${method} ${path.split('?')[0]}: refused, HTTP ${r.status}`);
            e.status = r.status;
            throw e;
        }
        return out;
    }

    async proxies() {
        const all = [];
        for (let page = 1; page <= 100; page++) {
            const r = await this.call('GET', `/api/v2/proxy/list/?mode=direct&page=${page}&page_size=100`);
            if (!Array.isArray(r.results)) throw new Error('Webshare: the proxy list has no results');
            all.push(...r.results);
            if (!r.next) break;
        }
        return all;
    }

    subscription() { return this.call('GET', '/api/v2/subscription/'); }
    plan(id) { return this.call('GET', `/api/v2/subscription/plan/${Number(id)}/`); }
    price(cfg, planId) { return this.call('GET', `/api/v2/subscription/pricing/?query=${encodeURIComponent(JSON.stringify(cfg))}&plan_id=${Number(planId)}`); }
    // payment_method null: the credit first; Webshare answers payment_required when it is short
    upgrade(planId, cfg) { return this.call('POST', `/api/v2/subscription/plan/${Number(planId)}/upgrade/`, { ...cfg, payment_method: null }); }
    purchase(cfg) { return this.call('POST', '/api/v2/subscription/checkout/purchase/', { ...cfg, behavior: 'replace', payment_method: null }); }
    replace(addresses) {
        return this.call('POST', '/api/v3/proxy/replace/', {
            to_replace: { type: 'ip_address', ip_addresses: addresses },
            replace_with: [{ type: 'any', count: addresses.length }], dry_run: false,
        });
    }
}

// Webshare's list as stock lines: the working ones, and the addresses of the dead ones.
// SOCKS5 on the same port as HTTP; the sign-in is URL-encoded into the proxy URL.
function linesFrom(results) {
    const lines = [], dead = [];
    for (const p of results || []) {
        if (!p || !p.proxy_address || !p.port) continue;
        if (p.valid === false) { dead.push(p.proxy_address); continue; }
        const auth = p.username ? `${encodeURIComponent(p.username)}:${encodeURIComponent(p.password || '')}@` : '';
        lines.push({ source: `${SOURCE}:${p.id || p.proxy_address}`, country: /^[A-Z]{2}$/.test(p.country_code || '') ? p.country_code : 'ZZ', proxy: `socks5://${auth}${p.proxy_address}:${p.port}` });
    }
    return { lines, dead };
}

// How many proxies the plan should have: one per `perLine` computers, at least one, in
// steps of BUY_STEP
function proxiesWanted(computers, perLine) {
    const lines = Math.max(1, Math.ceil(computers / perLine));
    return Math.ceil(lines / BUY_STEP) * BUY_STEP;
}

// The plan Webshare should sell: the current one with more shared datacenter proxies.
// Webshare's minimums for shared plans: 250 GB (0 is unlimited) and 3 sub-users.
function planFor(plan, sub, count) {
    const bw = Number(plan.bandwidth_limit) || 0;
    return {
        proxy_type: 'shared', proxy_subtype: plan.proxy_type === 'shared' && plan.proxy_subtype ? plan.proxy_subtype : 'default', proxy_countries: { ZZ: count },
        bandwidth_limit: plan.proxy_type === 'shared' ? bw : Math.max(bw, 250),
        on_demand_refreshes_total: plan.on_demand_refreshes_total || 0,
        automatic_refresh_frequency: plan.automatic_refresh_frequency || 0,
        proxy_replacements_total: plan.proxy_replacements_total || 0,
        subusers_total: Math.max(plan.subusers_total || 0, 3),
        is_unlimited_ip_authorizations: !!plan.is_unlimited_ip_authorizations,
        is_high_concurrency: !!plan.is_high_concurrency,
        is_2x_concurrency: !!plan.is_2x_concurrency,
        is_high_priority_network: !!plan.is_high_priority_network,
        high_quality_ips_only: !!plan.high_quality_ips_only,
        term: sub.term === 'yearly' ? 'yearly' : 'monthly',
    };
}

// One run: read the list into the stock, replace dead proxies, buy when short.
// Returns the status the IP page shows. Never throws; an error is the status.
class WebshareSync {
    // record(type, { result, detail }): an event of the owner's panel (a purchase, a replacement asked)
    constructor({ ws, store, perLine = 10, maxMonthly = 20, buy = true, now = () => Date.now(), log = console, record = () => {} }) {
        Object.assign(this, { ws, store, perLine, maxMonthly, buy, now, log, record });
        this.status = { on: true, state: 'waiting' };
        this.replaced = new Map();    // address -> when its replacement was asked
        this.boughtAt = null;         // the last purchase: no second one for an hour
        this.running = null;
    }

    run() {
        if (!this.running) this.running = this.once().finally(() => { this.running = null; });
        return this.running;
    }

    async once() {
        const s = { on: true, at: this.now(), perLine: this.perLine, maxMonthly: this.maxMonthly };
        try {
            const { lines, dead } = linesFrom(await this.ws.proxies());
            // An empty list (a lapsed plan, or just after a purchase) never empties the stock:
            // computers would then go out from the server's IP
            if (!lines.length && this.store.listIpStock().some(l => l.source === SOURCE)) throw new Error('Webshare gave no working proxies; the stock is kept');
            Object.assign(s, this.store.syncSharedLines(SOURCE, lines), { lines: lines.length, dead: dead.length });
            if (this.buy) await this.replaceDead(dead, s);    // one gateway asks, not both
            s.computers = this.store.sharedDemand();
            s.wanted = proxiesWanted(s.computers, this.perLine);
            const sub = await this.ws.subscription();
            const plan = await this.ws.plan(sub.plan);
            Object.assign(s, { plan: plan.proxy_count, monthlyPrice: plan.monthly_price, credit: sub.free_credits ?? null });
            s.state = 'ok';
            // Only a shared plan grows, and a free one becomes shared, both only when computers
            // outgrow the lines (owner, 2026-10-31: start on the free plan, buy when users come).
            // Any other plan (residential, dedicated, ISP) was bought by hand and is never replaced.
            if (plan.proxy_type !== 'shared' && plan.proxy_type !== 'free') s.state = 'other-plan';
            else if (this.buy && plan.proxy_count < s.wanted) {
                if (this.boughtAt != null && this.now() - this.boughtAt < BUY_AGAIN_MS) s.state = 'bought';
                else await this.buyMore(plan, sub, s);
            }
        } catch (e) {
            s.state = 'error';
            s.error = String(e.message).slice(0, 200);
            this.log.warn('webshare:', e.message);
        }
        this.status = s;
        return s;
    }

    async replaceDead(dead, s) {
        const t = this.now();
        const ask = dead.filter(a => !this.replaced.has(a) || t - this.replaced.get(a) >= REPLACE_AGAIN_MS);
        if (!ask.length) return;
        try {
            await this.ws.replace(ask);
            for (const a of ask) this.replaced.set(a, t);
            s.replacing = ask.length;
            this.log.log(`webshare: asked to replace ${ask.length} dead proxies`);
            this.record('webshare.replace', { result: 'asked', detail: { count: ask.length } });
        } catch (e) {
            s.replaceError = String(e.message).slice(0, 200);    // e.g. no replacements left
            this.record('webshare.replace', { result: 'failed', detail: { count: ask.length, error: s.replaceError } });
        }
    }

    // Only when the credit pays it all and the plan stays under the monthly limit
    async buyMore(plan, sub, s) {
        const count = Math.max(s.wanted, plan.proxy_type === 'shared' ? plan.proxy_count : 0);
        const cfg = planFor(plan, sub, count);
        const upgrade = plan.proxy_type === 'shared';
        const p = await this.ws.price({ ...cfg, behavior: upgrade ? 'upgrade' : 'replace' }, plan.id);
        s.buy = { proxies: count, monthly: p.price, payNow: p.paid_today };
        // Unknown numbers count as "no": nothing is bought on a guess
        if (!(Number(p.price) <= this.maxMonthly)) { s.state = 'over-limit'; return; }
        if (Number(p.paid_today) !== 0 || p.paid_today == null) { s.state = 'credit-short'; return; }
        const detail = { proxies: count, monthly: p.price, upgrade };
        let r;
        try { r = upgrade ? await this.ws.upgrade(plan.id, cfg) : await this.ws.purchase(cfg); }
        catch (e) {
            this.record('webshare.buy', { result: 'failed', detail: { ...detail, error: String(e.message).slice(0, 200) } });
            throw e;
        }
        if (r.payment_required) { s.state = 'credit-short'; return; }
        s.state = 'bought';
        this.boughtAt = this.now();
        this.log.log(`webshare: bought a plan of ${count} shared proxies (${p.price} USD a month) from credit`);
        this.record('webshare.buy', { result: 'done', detail });
    }
}

module.exports = { Webshare, WebshareSync, linesFrom, proxiesWanted, planFor, SOURCE };
