// Workspace members and their invitations (task #61; docs/PLAN-tasks.md). USSO owns them:
// this module keeps no copy of a member. Each call passes the signed-in user's own token to
// USSO's workspace routes, so USSO decides who may do what (owner, admin, or a manager of the
// workspace). A refusal from USSO comes back as the same status.
//
// USSO's routes (usso-ci-backend apps/access_control/workspace/routes.py), all under /api/sso/v1:
//   GET    /workspaces/{ws}/users                       members with their roles
//   GET    /workspaces/{ws}/users/search                find a person by e-mail (exact match here)
//   GET    /workspaces/{ws}/invitations?status=pending  open invitations
//   POST   /workspaces/{ws}/invitations                 invite a user (by user id, not e-mail)
//   DELETE /workspaces/{ws}/invitations/{id}            revoke an invitation
//   DELETE /workspaces/{ws}/members/{user}              remove a member
// Not in USSO: an invitation link to copy. The invitation has no link or token, so the page
// does not offer one (nothing is invented here).
//
// Owner names and e-mails for the platform owner's panel (task #64) come from the gateway's own
// USSO agent (deploy/usso-agent), asked for one member record at a time and cached briefly.
const express = require('express');

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
// USSO's ids (users, workspaces, invitations) are UUIDs, lower case. An id goes into a path of
// USSO's API, so only this form may: no "." or "..", no slash, no percent-encoding (express has
// decoded the path by the time the route sees it, so an encoded slash is a slash here)
const USSO_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const isUssoId = (x) => typeof x === 'string' && USSO_ID_RE.test(x);
// The roles the panel offers. USSO checks that the role exists and that the inviter may grant
// it (assert_assignable_workspace_role); owner is not offered here.
const ROLES = ['member', 'accountant', 'admin'];
const PEOPLE_TTL_MS = 5 * 60 * 1000;     // a person's name and e-mail, kept this long
const MISSING_TTL_MS = 60 * 1000;        // a failed look-up is tried again after this

const enc = encodeURIComponent;
const items = (out) => (Array.isArray(out) ? out : (out && out.items) || []);
const emailOf = (u) => {
    const e = (u.identifiers || []).find((i) => i.type === 'email' && i.is_active !== false);
    return e ? e.identifier : null;
};

const memberOut = (m) => ({ id: m.uid, name: m.name || null, email: emailOf(m), roles: m.roles || [], active: m.is_active !== false });
const invitationOut = (i) => ({
    id: i.uid, role: i.role, status: i.status, expiresAt: i.expires_at || null,
    // USSO gives the invited person's name, not their e-mail (only the name is shown)
    invitedName: i.invited_name || null, invitedBy: i.invited_by_name || null,
});

// deps: ussoCall(token, method, path, body) (web/auth.js), workspaceOf(req) (the session's
// workspace or null), requireSignedIn, record(type, fields) (an event), saas (boolean).
function createMembersApi({ ussoCall, workspaceOf, requireSignedIn, record, saas, onRemoved = () => {} }) {
    const api = express.Router();
    api.use(requireSignedIn, express.json({ limit: '4kb' }), (req, res, next) => (saas ? next() : res.status(404).json({ success: false, error: 'one workspace here' })));

    // The session's workspace, or the answer that there is none (403) or that it is not a USSO id (400)
    const wsOf = (req, res) => {
        const ws = workspaceOf(req);
        if (!ws) res.status(403).json({ success: false, error: 'no workspace' });
        else if (!isUssoId(ws)) { res.status(400).json({ success: false, error: 'bad workspace id' }); return null; }
        return ws;
    };
    // The id of a member or an invitation from the path: refused (400) before USSO is asked
    const idOf = (req, res, value) => {
        if (isUssoId(value)) return true;
        res.status(400).json({ success: false, error: 'bad id' });
        return false;
    };
    // USSO's refusal, as it is (its status and its own words); anything else is 502
    const fail = (res, e, what) => {
        const status = e.status >= 400 && e.status < 500 ? e.status : 502;
        if (status === 502) console.warn(`${what}:`, e.message);
        res.status(status).json({ success: false, error: status === 502 ? 'workspace members unavailable' : e.message, code: e.code || null });
    };
    const audit = (type, req, ws, result, detail) => { if (record) record(type, { result, workspace: ws, user: req.user.id, detail }); };

    api.get('/', async (req, res) => {
        const ws = wsOf(req, res);
        if (!ws) return;
        try {
            const out = await ussoCall(req.ussoToken, 'GET', `/workspaces/${enc(ws)}/users?limit=100`);
            res.json({ members: items(out).map(memberOut), total: out.total ?? items(out).length });
        } catch (e) { fail(res, e, 'members'); }
    });

    api.get('/invitations', async (req, res) => {
        const ws = wsOf(req, res);
        if (!ws) return;
        try {
            const out = await ussoCall(req.ussoToken, 'GET', `/workspaces/${enc(ws)}/invitations?status=pending&limit=100`);
            res.json({ invitations: items(out).map(invitationOut) });
        } catch (e) { fail(res, e, 'invitations'); }
    });

    // Invite by e-mail: USSO finds the person by that exact address, then invites their user id
    api.post('/invitations', async (req, res) => {
        const ws = wsOf(req, res);
        if (!ws) return;
        const body = req.body || {};
        const email = String(body.email || '').trim().toLowerCase();
        const role = String(body.role || 'member');
        if (!EMAIL_RE.test(email) || email.length > 254) return res.status(400).json({ success: false, error: 'Enter a valid e-mail address.' });
        if (!ROLES.includes(role)) return res.status(400).json({ success: false, error: 'Choose member, accountant or admin.' });
        try {
            const found = await ussoCall(req.ussoToken, 'GET', `/workspaces/${enc(ws)}/users/search?identifier=${enc(email)}&identifier_type=email&limit=10`);
            const person = items(found).find((x) => String(x.matched_identifier || '').toLowerCase() === email);
            if (!person) {
                audit('workspace.invite', req, ws, 'no_user', { role });
                return res.status(404).json({ success: false, error: 'No account has this e-mail. The person must sign up first.', code: 'no_such_user' });
            }
            const inv = await ussoCall(req.ussoToken, 'POST', `/workspaces/${enc(ws)}/invitations`, { invited_id: person.uid, role });
            audit('workspace.invite', req, ws, 'sent', { role, invitee: person.uid });
            res.status(201).json({ invitation: invitationOut(inv) });
        } catch (e) {
            audit('workspace.invite', req, ws, 'refused', { role, code: e.code || null });
            fail(res, e, 'invite');
        }
    });

    api.delete('/invitations/:id', async (req, res) => {
        const ws = wsOf(req, res);
        if (!ws || !idOf(req, res, req.params.id)) return;
        try {
            const inv = await ussoCall(req.ussoToken, 'DELETE', `/workspaces/${enc(ws)}/invitations/${enc(req.params.id)}`);
            audit('workspace.invite_cancel', req, ws, 'done', { invitation: req.params.id });
            res.json({ invitation: invitationOut(inv) });
        } catch (e) {
            audit('workspace.invite_cancel', req, ws, 'refused', { invitation: req.params.id, code: e.code || null });
            fail(res, e, 'cancel invitation');
        }
    });

    api.delete('/:uid', async (req, res) => {
        const ws = wsOf(req, res);
        if (!ws || !idOf(req, res, req.params.uid)) return;
        try {
            await ussoCall(req.ussoToken, 'DELETE', `/workspaces/${enc(ws)}/members/${enc(req.params.uid)}`);
            audit('workspace.member_remove', req, ws, 'done', { member: req.params.uid });
            onRemoved(ws, req.params.uid);
            res.json({ removed: true });
        } catch (e) {
            audit('workspace.member_remove', req, ws, 'refused', { member: req.params.uid, code: e.code || null });
            fail(res, e, 'remove member');
        }
    });

    return api;
}

// The name and e-mail of a member of a workspace, for the platform owner's panel (task #64).
// Asked as the gateway's USSO agent (GET /workspaces/{ws}/members/{user}: the agent needs read on
// sso/usso/workspace). Cached: PEOPLE_TTL_MS for an answer, MISSING_TTL_MS for a failure, so a
// panel refresh does not ask USSO again. Never throws: null means "unknown now".
// deps: ussoUrl, agent (UssoAgent or null: no agent, always null), fetchImpl, now, log.
function createPersonLookup({ ussoUrl, agent, fetchImpl = (...a) => fetch(...a), now = () => Date.now(), log = (m) => console.warn(m) }) {
    const base = String(ussoUrl || '').replace(/\/+$/, '');
    const cache = new Map();   // "workspace user" -> { at, ttl, value }
    return async function personOf(workspaceId, userId) {
        if (!agent || !base) return null;
        if (!isUssoId(workspaceId) || !isUssoId(userId)) return null;   // never sent to USSO
        const key = `${workspaceId} ${userId}`;
        const hit = cache.get(key);
        if (hit && now() - hit.at < hit.ttl) return hit.value;
        let value = null;
        let ttl = MISSING_TTL_MS;
        try {
            const r = await fetchImpl(`${base}/api/sso/v1/workspaces/${enc(workspaceId)}/members/${enc(userId)}`, {
                method: 'GET', signal: AbortSignal.timeout(15000), redirect: 'error',
                headers: { authorization: 'Bearer ' + await agent.token(), accept: 'application/json' },
            });
            const body = await r.json().catch(() => ({}));
            if (r.status === 401) agent.drop();
            if (r.ok && body && body.user) {
                value = { id: userId, name: body.user.name || null, email: emailOf(body.user) };
                ttl = PEOPLE_TTL_MS;
            } else if (r.status !== 404) {
                log(`owner lookup: USSO answered ${r.status}`);
            }
        } catch (e) {
            log(`owner lookup: ${e.message}`);
        }
        cache.set(key, { at: now(), ttl, value });
        return value;
    };
}

module.exports = { createMembersApi, createPersonLookup, ROLES, emailOf, isUssoId };
