// Who may do what in one session (layer 2 of docs/SPEC.md "6. Access Control").
// Pure, no I/O: the API, the presence channel and the gateway's input gate all ask these
// helpers, so they can never disagree. Same pattern as umedia's
// apps/media/app/apps/resources/permissions.py (owner, per-user ACL, public permission,
// workspace hook; no admin override).
//
// Resolution order (first match wins):
//   1. session.owner_id === user            -> OWNER
//   2. an entry in session.permissions      -> that entry's level
//   3. (workspace hook: session.workspace_id is stored, not consulted yet)
//   4. session.public_permission === 'view' -> VIEW (also without signing in)
//   5. otherwise                            -> NONE
// A closed session lets nobody in; its owner still holds OWNER (to see and manage it).

const Level = Object.freeze({ NONE: 0, VIEW: 10, POINT: 20, EDIT: 30, MANAGE: 40, OWNER: 100 });
const LEVEL_NAMES = Object.freeze(Object.fromEntries(Object.entries(Level).map(([k, v]) => [v, k.toLowerCase()])));
const PUBLIC_PERMISSIONS = Object.freeze(['none', 'view']);
// What can be stored in the ACL (NONE is not stored: granting NONE removes the entry)
const GRANTABLE = Object.freeze([Level.VIEW, Level.POINT, Level.EDIT, Level.MANAGE]);

// 'edit' | 30 -> 30; anything else -> null
function parseLevel(value) {
    if (typeof value === 'number') return Object.values(Level).includes(value) ? value : null;
    if (typeof value === 'string') {
        const v = Level[value.trim().toUpperCase()];
        return v === undefined ? null : v;
    }
    return null;
}

function effectiveLevel(session, userId) {
    if (!session) return Level.NONE;
    if (userId && session.owner_id === userId) return Level.OWNER;
    if (session.closed_at) return Level.NONE;
    if (userId) {
        for (const entry of session.permissions || []) {
            if (entry && entry.user_id === userId) {
                // An unknown stored level (writes are validated) fails closed
                return GRANTABLE.includes(entry.level) ? entry.level : Level.NONE;
            }
        }
    }
    // Workspace hook (later): if session.workspace_id is one of the caller's workspaces
    if (session.public_permission === 'view') return Level.VIEW;
    return Level.NONE;
}

const atLeast = (min) => (session, userId) => effectiveLevel(session, userId) >= min;
const canEnter = atLeast(Level.VIEW);
const canPoint = atLeast(Level.POINT);
const canRequestControl = atLeast(Level.EDIT);
const canManage = atLeast(Level.MANAGE);
const isOwner = (session, userId) => !!userId && !!session && session.owner_id === userId;

// May `actorId` set `targetId` to `level` (NONE = remove)? The owner may set anyone but
// themselves; a manager may set people below their own level, and only up to it.
function canGrant(session, actorId, targetId, level) {
    if (!session || session.closed_at || !targetId || targetId === session.owner_id) return false;
    if (level !== Level.NONE && !GRANTABLE.includes(level)) return false;
    const actor = effectiveLevel(session, actorId);
    if (actor === Level.OWNER) return true;
    if (actor < Level.MANAGE || actorId === targetId) return false;
    const entry = (session.permissions || []).find(e => e.user_id === targetId);
    const current = entry ? entry.level : Level.NONE;
    return current < actor && level <= actor;
}

module.exports = {
    Level, LEVEL_NAMES, PUBLIC_PERMISSIONS, GRANTABLE, parseLevel, effectiveLevel,
    canEnter, canPoint, canRequestControl, canManage, isOwner, canGrant,
};
