// Is the signed-in person still a member of the workspace their session names, and with which role?
// (security audit 2026-12-27, G2.) USSO removes a member from the workspace but leaves their session
// alone: it is renewed for up to 30 days with the workspace and the roles of the day it was made. So
// the gateway asks USSO itself, as its own agent (home.js ussoMemberRoles), and believes that answer
// over the token:
//   gone    USSO's clear "not a member": the session counts as having no workspace
//   member  the roles of now replace the token's; none listed is a plain member (USSO gives every other
//           role by name). In a person's own workspace (its id is theirs) none listed says nothing.
//   no answer (USSO down, never asked, workspace switched off): the last answer, else the token
// The last answers are kept in the database (saved), so a restart while USSO is down does not let a
// removed person in again (review 2026-12-27). An old answer (a saved one, or older than maxStaleMs) may
// only lower the session's role, never raise it: they may have been demoted since, and signed in again
// (second review, N1). Every "no answer" is counted and logged (onAsked).
// An answer is fresh for a minute; a stale one is used while a new one is fetched, for at most
// maxStaleMs. "gone" holds until USSO says "member" again (asked again after 10 s, and waited for: a
// person invited back gets in). A platform administrator visiting a
// workspace (USSO marks the session "workspace_admin") is no member and is not asked about; that is kept
// too, so what they made there stays open (N3), until they come with a session of their own.
const { isUssoId } = require('./members');
const R = require('./roles');
const VISITOR = ':visiting-admin';   // no name of a USSO role

function createMembership({ ask, now = Date.now, freshMs = 60 * 1000, goneFreshMs = 10 * 1000, maxStaleMs = 5 * 60 * 1000, waitMs = 3000, retryMs = 10 * 1000, maxEntries = 10000, saved = null, onAsked = () => {} }) {
    const entries = new Map();   // "ws user" -> { answer: { gone, roles } | null, visitor, at, nextTry, inflight }
    const listeners = [];
    const keyOf = (ws, uid) => ws + ' ' + uid;

    function entry(ws, uid) {
        const key = keyOf(ws, uid);
        let e = entries.get(key);
        if (!e) {
            // bounded: the oldest go first, never a "gone" (it would let the person in again)
            if (entries.size >= maxEntries) for (const [k, v] of entries) { if (entries.size < maxEntries) break; if (!v.inflight && !(v.answer && v.answer.gone)) entries.delete(k); }
            entries.set(key, e = { answer: null, visitor: false, at: 0, nextTry: 0, inflight: null });
        }
        return e;
    }

    if (saved) for (const r of saved.list()) {
        const visitor = r.roles[0] === VISITOR, roles = visitor ? r.roles.slice(1) : r.roles;
        entries.set(keyOf(r.ws, r.uid), { answer: visitor && !r.gone && !roles.length ? null : { gone: r.gone, roles }, visitor, at: -Infinity, nextTry: 0, inflight: null });
    }
    const save = (ws, uid, answer) => { if (saved) { try { saved.set({ ws, uid, ...answer }); } catch (err) { console.error('membership not saved:', err.message); } } };

    // only ids that USSO makes are put into a path of its
    const asks = (ws, uid) => isUssoId(ws) && isUssoId(uid);
    const fresh = (e) => !!e.answer && now() - e.at < (e.answer.gone ? goneFreshMs : freshMs);

    // Asks USSO when the answer is older than a minute (and not right after a failure); now: in any case
    function check(ws, uid, { now: atOnce = false } = {}) {
        if (!asks(ws, uid)) return Promise.resolve();
        const e = entry(ws, uid);
        if (e.visitor) return Promise.resolve();
        if (e.inflight) return atOnce ? e.inflight.then(() => check(ws, uid, { now: true })) : e.inflight;
        if (!atOnce && (now() < e.nextTry || fresh(e))) return Promise.resolve();
        e.inflight = (async () => {
            let a = null;
            try { a = await ask(ws, uid); } catch (err) { /* no answer */ }
            e.inflight = null;
            if (e.visitor) return;
            if (!a || (a.status !== 'member' && a.status !== 'gone')) { e.nextTry = now() + retryMs; onAsked('unknown'); return; }
            onAsked(a.status);
            const before = JSON.stringify(e.answer);
            e.answer = a.status === 'gone' ? { gone: true, roles: [] } : { gone: false, roles: a.roles && a.roles.length ? a.roles : ws === uid ? [] : ['member'] };
            e.at = now();
            if (JSON.stringify(e.answer) === before) return;
            save(ws, uid, e.answer);
            for (const fn of listeners) { try { fn(ws, uid, e.answer); } catch (err) { console.error('membership:', err.message); } }
        })();
        return e.inflight;
    }

    // The person as they are now: changes user.workspaceId and user.roles in place
    async function apply(user) {
        if (!user || !asks(user.workspaceId, user.id)) return user;
        const e = entry(user.workspaceId, user.id);
        if (user.visitingAdmin) {
            // what USSO said of them before is kept beside it, for a session of their own
            if (!e.visitor) { e.visitor = true; save(user.workspaceId, user.id, { gone: !!e.answer && e.answer.gone, roles: [VISITOR, ...(e.answer ? e.answer.roles : [])] }); }
            return user;
        }
        if (e.visitor) { e.visitor = false; if (e.answer) save(user.workspaceId, user.id, e.answer); }
        const wait = !e.answer || now() - e.at > maxStaleMs || (e.answer.gone && !fresh(e));
        const asked = check(user.workspaceId, user.id);
        if (wait) {
            let timer;
            await Promise.race([asked, new Promise((r) => { timer = setTimeout(r, waitMs); })]);
            clearTimeout(timer);
        }
        if (e.answer && e.answer.gone) { user.workspaceId = null; user.roles = []; }
        else if (e.answer && e.answer.roles.length) {
            if (now() - e.at <= maxStaleMs) { user.roles = e.answer.roles; return user; }
            const was = R.roleFrom(e.answer.roles), says = R.roleFrom(user.roles), low = R.lower(was, says);
            if (low === null) { user.workspaceId = null; user.roles = []; }      // neither is known to be less: nothing, until USSO answers
            else if (low !== says) user.roles = e.answer.roles;
        }
        return user;
    }

    const gone = (ws, uid) => { const e = entries.get(keyOf(ws, uid)); return !!(e && !e.visitor && e.answer && e.answer.gone); };
    // Gone, or with a role that may not use computers: what they made or shared opens for nobody through them
    const left = (ws, uid) => { const e = entries.get(keyOf(ws, uid)); return !!(e && !e.visitor && e.answer && (e.answer.gone || !R.can(R.roleFrom(e.answer.roles), 'computers.use'))); };
    return { check, apply, gone, left, onChange: (fn) => listeners.push(fn) };
}

module.exports = { createMembership };
