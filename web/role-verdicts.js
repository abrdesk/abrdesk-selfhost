// Current workspace roles of signed-in people, for connections that live longer than their token
// (docs/home/RC-share.md r5.1 2.2, 2.6). One verdict per (workspace, user), from ussoMemberRoles:
//   'grant'  a member, active, with computers.all (owner or admin)
//   'demote' gone, inactive, or without computers.all
//   null     no verdict (never asked, or only unknown answers): the token's roles decide, as before
// An answer is reused for 60 s ± 10 s; calls in flight are shared; a failed call (or 'unknown') is retried
// after 5, 10, 20, 40, 60 s. A grant ends with its 60 s (then the token decides); a demotion is kept. A demotion outlives every token seen with the
// old roles (until its expiresAt, or 10 min when it has none), so an old admin token cannot undo it;
// after 60 s the person is asked again, so a re-promotion takes effect.
// Used only for people whose access comes from workspace membership: never for share-link guests,
// anonymous viewers or a computer's creator (USSO would call them gone).
const R = require('./roles');

function createRoleVerdicts({ ask, now = Date.now, random = Math.random, cacheMs = 60000, jitterMs = 10000,
    backoffMs = [5000, 10000, 20000, 40000, 60000], demoteFloorMs = 10 * 60 * 1000, maxEntries = 10000 } = {}) {
    const entries = new Map();   // ws \0 user -> { verdict, end, fresh, failures, nextTry, inflight }
    const listeners = [];
    const keyOf = (ws, uid) => ws + '\u0000' + uid;
    // The map is bounded: past maxEntries, the oldest entries whose verdict is over and with no call in flight go
    // (a live demotion is kept: forgetting it would let an old admin token in again)
    function prune() {
        if (entries.size < maxEntries) return;
        const t = now();
        for (const [k, e] of entries) {
            if (entries.size < maxEntries) break;
            if (!e.inflight && !(e.verdict && t < e.end)) entries.delete(k);
        }
        // still full: the oldest grants go (the token decides for them again); a live demotion is never dropped
        for (const [k, e] of entries) {
            if (entries.size < maxEntries) break;
            if (!e.inflight && e.verdict === 'grant') entries.delete(k);
        }
    }
    const entry = (ws, uid) => {
        const k = keyOf(ws, uid);
        if (!entries.has(k)) { prune(); entries.set(k, { verdict: null, end: 0, fresh: 0, failures: 0, nextTry: 0, inflight: null }); }
        return entries.get(k);
    };

    function verdict(ws, uid) {
        const e = entries.get(keyOf(ws, uid));
        return e && e.verdict && now() < e.end ? e.verdict : null;
    }

    function apply(ws, uid, e, a) {
        const grant = a.status === 'member' && a.active === true && R.can(R.roleFrom(a.roles), 'computers.all');
        const was = verdict(ws, uid);
        e.verdict = grant ? 'grant' : 'demote';
        e.fresh = now() + cacheMs + Math.round((random() * 2 - 1) * jitterMs);
        // a grant lives as long as the answer is fresh; then the token's roles decide again (a grant never
        // outlives the cache: a demoted admin with a fresh member token is not let in by an old grant)
        e.end = grant ? e.fresh : Math.max(e.verdict === was ? e.end : 0, now() + demoteFloorMs);
        e.failures = 0;
        e.nextTry = 0;
        if (e.verdict === 'demote' && was !== 'demote') for (const fn of listeners) { try { fn(ws, uid); } catch (err) { /* a listener's fault */ } }
    }

    // Asks USSO when the cached answer is stale and no backoff holds; -> a promise of the verdict
    function check(ws, uid) {
        const e = entry(ws, uid);
        if (e.inflight) return e.inflight;
        const t = now();
        if (t < e.fresh || t < e.nextTry) return Promise.resolve(verdict(ws, uid));
        e.inflight = (async () => {
            let a = null;
            try { a = await ask(ws, uid); } catch (err) { a = null; }
            if (a && (a.status === 'member' || a.status === 'gone')) apply(ws, uid, e, a);
            else {
                e.failures++;
                e.nextTry = now() + backoffMs[Math.min(e.failures, backoffMs.length) - 1];
            }
            e.inflight = null;
            return verdict(ws, uid);
        })();
        return e.inflight;
    }

    // A request came with a token that still carries the person's roles: a demotion lasts at least as long
    // as that token (expiresAt in seconds), or 10 min from now when it has none
    function seenToken(ws, uid, expiresAt) {
        const e = entries.get(keyOf(ws, uid));
        if (!e || e.verdict !== 'demote') return;
        const until = expiresAt ? expiresAt * 1000 : now() + demoteFloorMs;
        e.end = Math.max(e.end, until);
    }

    return { verdict, check, seenToken, onDemote: (fn) => listeners.push(fn), size: () => entries.size };
}

module.exports = { createRoleVerdicts };
