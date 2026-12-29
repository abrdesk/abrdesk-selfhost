// The platform owner's panel API (/api/admin;, docs/PLAN-launch.md M4):
// the whole platform in one place, apart from the customer's pages. Only the platform owner
// (the gateway's existing owner check; no new identity or role): signed out 401, anyone
// else 403, on every address below, before anything is read.
//
// Every money action has a key (one payment, one code use, one transfer) and an event.
const express = require('express');
const { topUpTarget, paymentKey, topUpKey } = require('./billing');
const D = require('./desktops');
const { masked } = require('./vouchers');

const desktopRow = (d, { monthlyOf, resourcesOf, memoryOf }) => ({
    id: d.id, name: d.name, workspace: d.workspace_id, owner: d.owner_id, kind: d.kind, tier: d.tier,
    version: D.VERSIONS[d.kind] ? (d.version || D.DEFAULT_VERSION[d.kind]) : null,
    status: d.status, createdAt: d.created_at, resources: resourcesOf(d), custom: d.vcpus != null,
    ip: d.ip_country || null, paidUntil: d.paid_until || null, unpaid: !!d.unpaid_since,
    monthly: d.paid_until ? monthlyOf(d) : null, memory: memoryOf(d),
    // A Linux cloud computer's screen ('guacd' or 'link', docs/cloud-own-screen.md); null for other kinds
    screenPath: d.kind === 'plasma' ? (d.screen_path || 'guacd') : null,
});

// A computer that brings in money each month: paid for the period now, not unpaid (an unpaid
// one is off until it is paid; the overview and every workspace count it the same way)
const bringsIn = (d) => !!d.paid_until && !d.unpaid_since;

// deps: store, accounting (null: billing off), vouchers (null: billing off), isOwner(req),
// requireSignedIn, version, serverMemory() (bytes free, null: unknown), monthlyOf(d),
// resourcesOf(d), memoryOf(d) (last reading or null), changeConfig(d, body, req, res),
// createComputer(spec, byUserId) (makes and pays for a customer's computer: the gateway's own steps),
// record(type, fields) (an event: the log line and the panel's list), personOf(workspace, user)
// (name and e-mail of a member from USSO, null when unknown: web/members.js)
function createAdminApi(deps) {
    const { store, accounting, vouchers, isOwner, requireSignedIn, record } = deps;
    const personOf = deps.personOf || (async () => null);
    const api = express.Router();
    api.use(requireSignedIn, (req, res, next) => (isOwner(req) ? next() : res.status(403).json({ success: false, error: 'only the platform owner' })), express.json({ limit: '16kb' }));
    const money = (res) => (accounting ? false : (res.status(404).json({ success: false, error: 'no billing here' }), true));
    const fail = (res, e, status = 502) => res.status(status).json({ success: false, error: status === 502 ? 'billing unavailable' : e.message });

    api.get('/overview', (req, res) => {
        const all = store.listAllDesktops();
        const paid = all.filter(bringsIn);
        res.json({
            workspaces: store.workspaceIds().length,
            computers: { total: all.length, running: all.filter(d => d.status === 'running').length, error: all.filter(d => d.status === 'error').length, unpaid: all.filter(d => d.unpaid_since).length },
            // What the computers now paid for bring in a month (USD)
            monthlyRevenue: Math.round(paid.reduce((s, d) => s + deps.monthlyOf(d), 0) * 100) / 100,
            serverMemoryAvailable: deps.serverMemory(),
            version: deps.version,
            billing: !!accounting,
            pendingCodeUses: store.pendingVoucherUses().length,
        });
    });

    // Workspaces with their computers, owners (name and e-mail from USSO) and wallet balance
    // (null: accounting did not answer)
    api.get('/workspaces', async (req, res) => {
        const all = store.listAllDesktops();
        const ids = store.workspaceIds();
        const slugs = store.workspaceSlugs(ids);
        const balances = {};
        const people = {};
        for (let i = 0; i < ids.length; i += 5) {
            await Promise.all(ids.slice(i, i + 5).map(async (id) => {
                balances[id] = accounting ? await accounting.balanceIfAny(id).then(b => (b ? b.available : null)).catch(() => null) : null;
                const owners = [...new Set(all.filter(d => d.workspace_id === id).map(d => d.owner_id))].slice(0, 5);
                people[id] = await Promise.all(owners.map(async (uid) => (await personOf(id, uid)) || { id: uid, name: null, email: null }));
            }));
        }
        res.json({
            workspaces: ids.map((id) => {
                const mine = all.filter(d => d.workspace_id === id);
                return {
                    id, slug: slugs[id] || null, owners: [...new Set(mine.map(d => d.owner_id))],
                    people: people[id] || [],
                    computers: mine.length, running: mine.filter(d => d.status === 'running').length,
                    monthly: Math.round(mine.filter(bringsIn).reduce((s, d) => s + deps.monthlyOf(d), 0) * 100) / 100,
                    balance: balances[id],
                };
            }).sort((a, b) => b.computers - a.computers || String(a.id).localeCompare(b.id)),
        });
    });

    // Top-up by hand: a card payment through the payment link (its Stripe id: one payment tops
    // up once), else money taken another way (crypto, bank): `key`, made by the form, keeps a double
    // click from adding it twice; a page without one makes a plain deposit, as before.
    api.post('/topup', async (req, res) => {
        if (money(res)) return;
        const b = req.body || {};
        const amount = Math.round(Number(b.amount) * 100) / 100;
        if (!(amount > 0 && amount <= 10000)) return res.status(400).json({ success: false, error: 'amount: 0-10000 USD' });
        let ws, key, formKey;
        try {
            ws = topUpTarget(b.workspace, null);
            if (!ws) throw new Error('workspace: give a workspace id');
            key = paymentKey(b.payment);
            formKey = topUpKey(b.key);
        } catch (e) { return res.status(400).json({ success: false, error: e.message }); }
        // One form is one top-up: its key keeps what it was first sent with, the payment id too (adding one
        // after an unclear answer would otherwise be a second top-up of the same money)
        let form = null;
        if (formKey) {
            const q = form = store.chargeQuote('form:' + formKey, ws, amount, key || 'manual');
            if (q.workspace_id !== ws || q.amount !== amount || q.description !== (key || 'manual')) return res.status(409).json({ success: false, error: 'form already sent with other details: check the balance, then change the amount or open the page again' });
        }
        const ev = (result, extra = {}) => record('wallet.topup', { result, workspace: ws, user: req.user.id, detail: { amount, payment: key, ...(formKey ? { key: formKey } : {}), ...extra } });
        try {
            let again = false;
            if (key) ({ again } = await accounting.creditPayment(ws, amount, { key, description: 'Card payment (payment link)' }));
            else if (formKey) ({ again } = await accounting.depositOnce(ws, amount, { key: formKey, note: 'manual top-up by the platform owner' }));
            else await accounting.deposit(ws, amount, 'manual top-up by the platform owner');
            ev(again ? 'already' : 'done');
            res.json({ workspace: ws, balance: await accounting.balance(ws), again });
        } catch (e) {
            ev('failed', { error: e.message });
            // Surely nothing was added: the form may be corrected and sent again
            if (form && !form.reused && (e.status === 409 || /^workspace:/.test(e.message))) store.dropChargeQuote(form.key);
            if (e.status === 409) return res.status(409).json({ success: false, error: 'payment already used for another top-up' });
            if (/^workspace:/.test(e.message)) return fail(res, e, 400);
            fail(res, e);
        }
    });

    api.get('/computers', (req, res) => res.json({ computers: store.listAllDesktops().map(d => desktopRow(d, deps)) }));

    // A Linux cloud computer's screen: 'guacd' (the image tiles, the default) or 'link' (the connector's
    // own screen, docs/cloud-own-screen.md). The owner's switch; the change is in the event list.
    api.post('/computers/:id/screen-path', async (req, res) => {
        const d = store.getDesktop(String(req.params.id));
        if (!d) return res.status(404).json({ success: false, error: 'no such computer' });
        const path = String((req.body || {}).path || '');
        try {
            const r = await deps.screenPath(d, path);
            record('computer.screen_path', { result: 'done', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { from: d.screen_path, to: path, enrolled: !!r.enrolled } });
            res.json({ success: true, changed: !!r.changed, enrolled: !!r.enrolled });
        } catch (e) {
            record('computer.screen_path', { result: 'failed', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { to: path, cause: String(e.message).slice(0, 200) } });
            res.status(400).json({ success: false, error: e.message });
        }
    });

    // A cloud computer's dead link device is forgotten, so its connector can enrol again (docs/cloud-own-screen.md,
    // finding 4): a live device is revoked at link first. The owner's call only.
    api.post('/computers/:id/forget-device', async (req, res) => {
        const d = store.getDesktop(String(req.params.id));
        if (!d) return res.status(404).json({ success: false, error: 'no such computer' });
        try {
            const r = await deps.forgetDevice(d);
            record('computer.forget_device', { result: 'done', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { revoked: !!r.revoked } });
            res.json({ success: true, revoked: !!r.revoked });
        } catch (e) {
            record('computer.forget_device', { result: 'failed', workspace: d.workspace_id, desktop: d.id, user: req.user.id, detail: { cause: String(e.message).slice(0, 200) } });
            res.status(502).json({ success: false, error: e.message });
        }
    });

    // Make a computer for a customer (support): into their workspace, owned by them, its first
    // month taken from their wallet (amount: the owner's price for it, else the list price).
    // The gateway does the making (the same steps as the customer's own create). key: a new one per
    // computer; the same request sent again with it answers the computer it made.
    api.post('/computers', async (req, res) => {
        const b = req.body || {};
        const workspace = typeof b.workspace === 'string' ? b.workspace.trim() : '';
        const owner = typeof b.owner === 'string' ? b.owner.trim() : '';
        if (!/^[A-Za-z0-9_-]{1,128}$/.test(workspace)) return res.status(400).json({ success: false, error: 'workspace: give a workspace id' });
        if (!/^[A-Za-z0-9_-]{1,128}$/.test(owner)) return res.status(400).json({ success: false, error: 'owner: give the customer\'s user id' });
        if (b.amount != null && !(typeof b.amount === 'number' && b.amount > 0 && b.amount <= 1000)) return res.status(400).json({ success: false, error: 'amount: a number, 0-1000 USD' });
        if (b.key != null && !(typeof b.key === 'string' && /^[A-Za-z0-9_-]{8,64}$/.test(b.key))) return res.status(400).json({ success: false, error: 'key: 8 to 64 letters, digits, - or _' });
        const spec = { workspace, owner, ...(b.key ? { key: b.key } : {}), name: b.name, vcpus: b.vcpus, ramGb: b.ramGb, diskGb: b.diskGb, ipCountry: b.ipCountry || null, ...(b.amount != null ? { amount: Math.round(b.amount * 100) / 100 } : {}) };
        try {
            const d = await deps.createComputer(spec, req.user.id);
            res.status(201).json({ id: d.id, name: d.name, workspace: d.workspace_id, status: d.status });
        } catch (e) {
            res.status(e.status || 400).json({ success: false, error: e.message, ...(e.desktop ? { desktop: e.desktop } : {}) });
        }
    });

    // Change a computer's size, no charge (the owner's tool; the customer's paid one is the
    // «اندازهٔ دلخواه» card)
    api.put('/computers/:id/config', (req, res) => {
        const d = store.getDesktop(req.params.id);
        // A home computer is its adder's alone (docs/PLAN-home-computer.md 3.1 H3), and has no size
        if (!d || d.kind === 'home') return res.status(404).json({ success: false, error: 'no such desktop' });
        return deps.changeConfig(d, req.body || {}, req, res);
    });

    // ---- Credit codes (web/vouchers.js) ----
    const codeOut = (v) => ({
        code: v.code, amount: v.amount, maxUses: v.max_uses, uses: v.uses, pending: v.pending, workspace: v.workspace_id,
        expiresAt: v.expires_at, disabledAt: v.disabled_at, note: v.note, createdAt: v.created_at,
        source: v.source, receipt: v.receipt,
    });
    api.get('/codes', (req, res) => res.json({ codes: store.listVouchers().map(codeOut) }));
    api.post('/codes', (req, res) => {
        if (!vouchers) return money(res);
        try {
            const v = vouchers.create(req.body || {}, req.user.id);   // its event: vouchers' log
            res.status(201).json(codeOut(v));
        } catch (e) { res.status(400).json({ success: false, error: e.message }); }
    });
    api.post('/codes/:code/disable', (req, res) => {
        const v = store.getVoucher(String(req.params.code).toUpperCase());
        if (!v) return res.status(404).json({ success: false, error: 'no such code' });
        const out = store.disableVoucher(v.code);
        record('voucher.disabled', { result: 'done', user: req.user.id, detail: { code: masked(v.code), source: v.source, receipt: v.receipt } });
        res.json(codeOut(out));
    });
    api.get('/codes/:code/uses', (req, res) => res.json({
        uses: store.voucherUses(String(req.params.code).toUpperCase()).map(u => ({ workspace: u.workspace_id, user: u.user_id, amount: u.amount, status: u.status, error: u.error, at: u.created_at, doneAt: u.done_at })),
    }));

    api.get('/events', (req, res) => res.json({ events: store.recentEvents({ limit: req.query.limit, type: typeof req.query.type === 'string' && /^[a-z._]{1,40}$/.test(req.query.type) ? req.query.type : null }) }));

    // ---- Support chats (web/support-chat.js; card #62): the owner answers here ----
    if (deps.support) {
        const sup = deps.support;
        const chatId = (req) => (/^\d{1,12}$/.test(req.params.id) ? Number(req.params.id) : -1);
        const supportTry = (res, fn) => {
            try { return res.json(fn()); } catch (e) {
                if (e.status) return res.status(e.status).json({ success: false, error: e.message });
                return res.status(500).json({ success: false, error: 'chat unavailable' });
            }
        };
        api.get('/support/chats', (req, res) => supportTry(res, () => ({
            chats: sup.list({ status: typeof req.query.status === 'string' && req.query.status !== 'all' ? req.query.status : null, limit: req.query.limit }),
        })));
        // The AI cost report (card #69): totals only, no text
        api.get('/support/ai-usage', (req, res) => supportTry(res, () => sup.aiUsage({ days: req.query.days })));
        api.get('/support/chats/:id', (req, res) => supportTry(res, () => sup.get(chatId(req))));
        api.post('/support/chats/:id/reply', (req, res) => supportTry(res, () => sup.reply(chatId(req), req.body || {}, req.user.id)));
        api.post('/support/chats/:id/close', (req, res) => supportTry(res, () => sup.close(chatId(req), req.user.id)));
    }
    // A computer's network check sent to support (web/device-support.js), newest first
    api.get('/support/reports', (req, res) => res.json({ reports: store.deviceReports({ limit: req.query.limit }) }));

    return api;
}

module.exports = { createAdminApi };
