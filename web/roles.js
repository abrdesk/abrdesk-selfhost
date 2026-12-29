// Workspace roles (docs/SPEC.md 9.2 D10, owner 2026-10-29): four roles.
//   owner      everything
//   admin      everything except making someone admin
//   member     own computers (and those shared with them)
//   accountant finance only
// Owner and admin see and manage every computer of the workspace, except home computers
// (kind 'home'), which only the person who added them sees. The role comes from the
// user's USSO roles in the session's workspace; the highest one wins.

const RANK = ['member', 'accountant', 'admin', 'owner'];
const FROM_USSO = { CEO: 'owner', owner: 'owner', admin: 'admin', accountant: 'accountant', finance: 'accountant' };

function roleFrom(ussoRoles) {
    let best = 'member';
    for (const r of ussoRoles || []) {
        const role = FROM_USSO[r];
        if (role && RANK.indexOf(role) > RANK.indexOf(best)) best = role;
    }
    return best;
}

const RULES = {
    'computers.all': ['owner', 'admin'],
    'computers.use': ['owner', 'admin', 'member'],
    finance: ['owner', 'admin', 'accountant'],
    'workspace.manage': ['owner', 'admin'],
    'roles.grantAdmin': ['owner'],
};

const can = (role, action) => (RULES[action] || []).includes(role);
// The one of two roles with fewer rights; null when neither holds all the rights of the other (member, accountant)
const holds = (a, b) => Object.keys(RULES).every((action) => !can(b, action) || can(a, action));
const lower = (a, b) => (holds(a, b) ? b : holds(b, a) ? a : null);

// May this user use and manage this computer? user: { id, role }
// A home computer (kind 'home'): only the person who added it, whatever the others' roles
// (docs/PLAN-home-computer.md 3.1 H3: workspace owners and admins do not see it).
const mayUse = (d, user) => (d.kind === 'home'
    ? can(user.role, 'computers.use') && d.owner_id === user.id
    : can(user.role, 'computers.all') || (can(user.role, 'computers.use') && d.owner_id === user.id));

const visibleComputers = (list, user) => list.filter(d => mayUse(d, user));

module.exports = { ROLES: RANK, roleFrom, can, lower, mayUse, visibleComputers };
