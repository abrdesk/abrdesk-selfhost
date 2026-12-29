// One live room per desktop (docs/SPEC.md 8.2): the desktop it connects to, who is there
// and who has control (ShareSession), and its live guacd connections. The deployment's own
// desktop (from the environment) is the default room, key ''; each dashboard desktop is a
// room keyed by its id, made when first entered. Who may enter which room: resolve().
const { ShareSession } = require('./share');
const P = require('./permissions');
const { Level } = P;
const R = require('./roles');
const D = require('./desktops');

class Room {
    constructor({ key, desktop, ownerId, holdMs, idleMs = 0, workspaceId = null, home = null, screenLink = false }) {
        this.key = key;
        this.desktop = desktop;
        // A cloud computer whose screen is the connector's, through link (docs/cloud-own-screen.md):
        // it keeps the cloud rules (workspace members, the owner) and only its screen is link's
        this.screenLink = !!screenLink;
        // A home computer (docs/PLAN-home-computer.md 3.1 H3): { workspaceId } (null: owner
        // mode). Only its adder enters, and the people it is lent to (invitations, resolve());
        // no workspace members, no public link.
        this.home = home;
        // A lent computer (home or cloud, owner 2026-11-27) is not ended when its owner leaves: the
        // guest has it while the time lasts. The deployment's own desktop (no key) keeps the old rule.
        this.session = new ShareSession({ ownerId, ownerGraceMs: holdMs || 60000, keepWithoutOwner: !!home || !!key, idleMs });
        // A workspace computer (docs/SPEC.md 9.2 D10): the workspace's owners and admins
        // count as owners too (use it, may take control); the creator stays the session's owner
        this.workspaceId = workspaceId;
        this.members = new Set();
        if (workspaceId) {
            const own = this.session.isOwnerUser.bind(this.session);
            this.session.isOwnerUser = (uid) => own(uid) || this.members.has(uid);
        }
        this.held = null;                 // the owner's guacd connection kept through a short drop
        this.liveGuacd = new Set();       // every guacd connection of this desktop with an id
        this.clientConnections = new Set();
        // desktop connections handed on but not yet registered (server.js upgrade): { userId, cancelled }
        this.pendingOpens = new Set();
        this.mediaConns = new Set();      // the shared screen's connections (RC-share, media-fanout.js)
        this.presenceSockets = new Map(); // pid -> ws
        this.dropped = false;
    }

    // Any live connection of this desktop can be joined (guacd's "join")
    liveConnectionId() {
        for (const g of this.liveGuacd) if (g.connectionId && g.state !== g.STATE_CLOSED) return g.connectionId;
        return null;
    }
}

class Rooms {
    // desktopFor(record) -> the connection settings of a dashboard desktop (desktop.js shape)
    // saas: every user signs in to a workspace (UDESK_SAAS=1); else owner mode, one owner
    // verdicts: the role verdict cache (role-verdicts.js), or null: the token's roles alone decide
    // sharedScreenOf(room, pid): that tab of the room is on the shared screen (RC-share); asked by its share session when
    // control moves
    // hasLeft(workspaceId, userId): USSO says this person is no longer a member (web/membership.js)
    constructor({ store, defaultDesktop, defaultOwner, holdMs, idleMs = 0, desktopFor, onRoom = () => {}, saas = false, now = Date.now, verdicts = null, sharedScreenOf = () => false, hasLeft = () => false }) {
        Object.assign(this, { store, desktopFor, holdMs, idleMs, onRoom, saas, now, verdicts, sharedScreenOf, hasLeft });
        this.byKey = new Map();
        this.add(new Room({ key: '', desktop: defaultDesktop, ownerId: defaultOwner || 'owner', holdMs, idleMs }));
    }

    add(room) {
        room.session.sharedScreen = (pid, gone) => !!this.sharedScreenOf(room, pid, gone);
        this.byKey.set(room.key, room);
        this.onRoom(room);
        return room;
    }

    // The room of a dashboard desktop ('' = the default room), or null if there is no such desktop
    room(key) {
        if (this.byKey.has(key)) return this.byKey.get(key);
        const d = this.store.getDesktop(key);
        if (!d) return null;
        // owner mode: workspace_id is the owner's id, so no other members
        const ws = d.workspace_id && d.workspace_id !== d.owner_id ? d.workspace_id : null;
        if (D.isHome(d)) return this.add(new Room({ key, desktop: this.desktopFor(d), ownerId: d.owner_id, holdMs: this.holdMs, idleMs: this.idleMs, home: { workspaceId: d.workspace_id } }));
        return this.add(new Room({ key, desktop: this.desktopFor(d), ownerId: d.owner_id, holdMs: this.holdMs, idleMs: this.idleMs, workspaceId: ws, screenLink: D.screenLinkOf(d) }));
    }

    // Which room `user` (or nobody) enters, at what level, through session `sid` or by desktop
    // id. A session names its own desktop: a desktop id given with it is ignored.
    // -> { room, level, rec }
    resolve(user, { sid = null, desktopId = null } = {}) {
        const rec = sid ? this.store.get(sid) : null;
        const key = rec ? (rec.desktop_id || '') : (desktopId || '');
        const room = this.room(key);
        if (!room) return { room: null, level: Level.NONE, rec: null };
        // A home computer: its adder and nobody else, by any session or link. SaaS: signed in
        // to its workspace with a role that may use computers (as R.mayUse); owner mode: the owner
        if (room.home) {
            // Removed (perhaps by another gateway): no room, at once
            if (!this.store.getDesktop(key)) { this.drop(key); return { room: null, level: Level.NONE, rec: null }; }
            const ok = !!user && user.id === room.session.ownerId
                && (!this.saas || (user.workspaceId === room.home.workspaceId && R.can(R.roleFrom(user.roles), 'computers.use')));
            if (ok) return { room, level: Level.OWNER, rec };
            // A person it is lent to (owner, 2026-11-26): through the session of that loan, and
            // only while an accepted invitation of theirs has not run out. A raw ACL entry or a
            // public link opens nothing: the invitation is checked here, not the session's list.
            if (user && rec && rec.desktop_id === key && this.store.hasInviteAccess(rec.uid, user.id, this.now())) {
                const level = P.effectiveLevel(rec, user.id);
                if (level >= Level.VIEW) return { room, level, rec };
            }
            // Anyone else learns nothing of it, not even that it exists (/api/session shows a room's name)
            return { room: null, level: Level.NONE, rec: null };
        }
        // Owner/admin of its workspace as of this request's token: leaving the workspace or
        // losing the role ends it. A cached USSO verdict (RC-share r5.1 2.6) overrides the token's roles:
        // 'grant' adds, 'demote' removes whatever the token says (and outlives that token); no verdict
        // leaves the token to decide. Only people whose access comes from the workspace are asked, never
        // the creator or a share-link guest.
        if (user && room.workspaceId) {
            const ws = room.workspaceId;
            const inWs = user.workspaceId === ws;
            const byToken = inWs && R.can(R.roleFrom(user.roles), 'computers.all');
            const asked = !!this.verdicts && inWs && user.id !== room.session.ownerId;
            const v = asked ? this.verdicts.verdict(ws, user.id) : null;
            if (v === 'grant') room.members.add(user.id);
            else if (v === 'demote') {
                room.members.delete(user.id);
                if (byToken) this.verdicts.seenToken(ws, user.id, user.expiresAt || null);
            } else if (byToken) room.members.add(user.id);
            else room.members.delete(user.id);
            if (asked && (byToken || v)) Promise.resolve(this.verdicts.check(ws, user.id)).catch(() => {});
        }
        // The creator, as everyone else: in this workspace now, with a role that may use computers. A
        // person removed from the workspace, or made its accountant, does not keep the computers they
        // made there, and what they had shared ends with them (audit 2026-12-27, G2).
        if (this.saas && room.workspaceId) {
            const creator = room.session.ownerId;
            const may = !!user && user.workspaceId === room.workspaceId && R.can(R.roleFrom(user.roles), 'computers.use');
            if (user && user.id === creator && !may) return { room, level: Level.NONE, rec: null };
            if (rec && this.hasLeft(room.workspaceId, creator) && !(user && room.session.isOwnerUser(user.id))) return { room, level: Level.NONE, rec: null };
        }
        if (user && room.session.isOwnerUser(user.id)) return { room, level: Level.OWNER, rec };
        if (!rec || rec.owner_id !== room.session.ownerId) return { room, level: Level.NONE, rec: null };
        return { room, level: P.effectiveLevel(rec, user ? user.id : null), rec };
    }

    // A workspace admin lost the role (a 'demote' verdict, RC-share r5.1 2.6): in every room of that workspace,
    // out of room.members first, then their presence tabs demoted, each through its own share
    // (levelThrough(room, participant) -> the level). -> the rooms touched (the caller re-checks their media)
    demote(workspaceId, userId, levelThrough) {
        const touched = [];
        for (const room of this.byKey.values()) {
            if (room.workspaceId !== workspaceId || room.session.ownerId === userId) continue;
            room.members.delete(userId);
            room.session.demoteUser(userId, (p) => levelThrough(room, p));
            touched.push(room);
        }
        return touched;
    }

    // A desktop was deleted or stopped: forget its room (the caller closes its connections)
    drop(key) {
        const room = this.byKey.get(key);
        if (!room || key === '') return null;
        this.byKey.delete(key);
        room.dropped = true;
        return room;
    }

    // Someone is on the computer now: presence, a desktop connection or a shared-screen connection (hourly billing's idle rule)
    connected(key) {
        const r = this.byKey.get(key);
        return !!r && (r.presenceSockets.size > 0 || r.clientConnections.size > 0 || r.mediaConns.size > 0);
    }

    all() { return [...this.byKey.values()]; }
}

// Nobody watches unseen (audit 2026-12-27, L7): a connection of someone other than the owner whose
// tab has not been on presence for graceMs (its page lists every viewer to the owner) is over.
// open: [{ conn, pid }]; -> the ones to close. The time is kept on conn.
function unseen(session, open, { now, graceMs }) {
    return open.filter(({ conn, pid }) => {
        const p = session.participants.get(pid);
        if (p && p.online) { conn.unseenSince = null; return false; }
        if (!conn.unseenSince) conn.unseenSince = now;
        return now - conn.unseenSince >= graceMs;
    }).map((x) => x.conn);
}

module.exports = { Room, Rooms, unseen };
