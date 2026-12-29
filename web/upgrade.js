// The background part of a package upgrade (server.js POST /api/desktops/:id/package;
// owner 2026-11-03). The gateway has already checked the server's room, charged the
// difference and saved the new package; here the computer is rebuilt with it and must
// become ready in time. If it does not, it goes back to its old package and the charge is
// refunded. The refund is stored together with the return to the old package, before it is sent
// (rollBack, given by the server), so one that fails or a gateway that dies then is sent again.
// A stop asked meanwhile is done at the end and is not a failure.
// Every step is logged as desktop.package_upgrade with the request's op id.
// These steps live in this process. What they need is stored with the change (store.deliver) until
// they end (settled), so a gateway started after a crash runs them again (server.js finishOpenChanges).
function createUpgrader({
    orchestrate, store, buildSpec, wsQuery, building, seenReady, stopAfterBuild, refund, rollBack = (d, paid, back) => back(), settled = () => {},
    readyMs = 5 * 60000, pollMs = 5000, noticeMs = 24 * 3600 * 1000,
    sleep = (ms) => new Promise((r) => setTimeout(r, ms)), now = () => Date.now(),
    log: write = (o) => console.log(JSON.stringify(o)),
}) {
    // desktop id -> { state: running | done | failed, from, to, at, refunded }
    const upgrades = new Map();

    // ready | stopped (a stop was asked meanwhile) | timeout
    async function waitReady(d) {
        const end = now() + readyMs;
        while (now() < end) {
            if (stopAfterBuild.has(d.id)) return 'stopped';
            try { if ((await orchestrate('GET', `/desktops/${d.id}${wsQuery(d)}`)).ready) return 'ready'; } catch (e) { /* asked again */ }
            await sleep(pollMs);
        }
        return 'timeout';
    }

    async function steps(d, from, paid, log, rollback) {
        let result = 'timeout';
        try {
            await orchestrate('POST', `/desktops/${d.id}/recreate`, { id: d.id, ...buildSpec(d) });
            log('applied');
            result = await waitReady(d);
        } catch (e) {
            log('apply_failed', { error: e.message });
        }
        if (result !== 'timeout') {
            if (result === 'ready') seenReady.add(d.id);
            upgrades.set(d.id, { state: 'done', from, to: d.tier, at: now() });
            settled(d.id);
            return log(result === 'ready' ? 'ready' : 'stopped_meanwhile');
        }
        // Not up with the new package (no room after all, or it failed): back to the old one
        log('rolling_back');
        const back = rollBack(d, paid, () => (rollback ? rollback(d.id) : store.setDesktopTier(d.id, from)));
        try {
            await orchestrate('POST', `/desktops/${d.id}/recreate`, { id: d.id, ...buildSpec(back) });
            log('rolled_back');
        } catch (e) {
            log('rollback_failed', { error: e.message });
            store.setDesktopStatus(d.id, 'error');
        }
        settled(d.id);
        let refunded = 0;
        if (paid) {
            try {
                await refund(d, paid);
                refunded = paid.amount;
                log('refunded', { amount: paid.amount });
            } catch (e) {
                log('refund_failed', { amount: paid.amount, error: e.message });
            }
        }
        upgrades.set(d.id, { state: 'failed', from, to: d.tier, at: now(), refunded });
    }

    // Starts in the background; the returned promise is for tests
    // who: { event, user } the stages are recorded as (a package upgrade, or a configuration change)
    function run(d, from, paid, op, rollback = null, who = {}) {
        const log = (stage, extra = {}) => write({ event: who.event || 'desktop.package_upgrade', user: who.user ?? null, op, desktop: d.id, workspace: d.workspace_id, from, to: d.tier, stage, ...extra });
        building.add(d.id);
        seenReady.delete(d.id);
        upgrades.set(d.id, { state: 'running', from, to: d.tier, at: now() });
        return steps(d, from, paid, log, rollback).catch((e) => log('error', { error: e.message })).finally(async () => {
            building.delete(d.id);
            // A stop asked during the upgrade is done now
            if (stopAfterBuild.delete(d.id)) {
                try { await orchestrate('POST', `/desktops/${d.id}/stop${wsQuery(d)}`); } catch (e) { log('stop_failed', { error: e.message }); }
                store.setDesktopStatus(d.id, 'stopped');
            }
        });
    }

    // What the dashboard shows about the last upgrade (for a day)
    function notice(id) {
        const u = upgrades.get(id);
        return u && now() - u.at < noticeMs ? { state: u.state, from: u.from, to: u.to, refunded: u.refunded || 0 } : null;
    }

    return { run, notice };
}

module.exports = { createUpgrader };
