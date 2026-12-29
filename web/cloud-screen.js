// The connector of a cloud computer (docs/cloud-own-screen.md): the gateway makes the enrolment that
// link needs, hands its one-time code to the orchestrator (for that computer's Secret only), and
// approves the enrolment when the connector has said yes. No person sits at a cloud computer, so
// the approval is the gateway's, and only for the first use of the code, for this computer (D2).
//
// enrol(desktop, { account, workspace }) -> { enrolmentId, code, expiresIn }
//   The code goes to the orchestrator (pushCode) before it is returned. If that fails the enrolment
//   is cancelled at link. One open enrolment per computer.
// reconcile() -> { approved, waiting, failed, dropped, refused }
//   Each open enrolment: confirmed -> approved (device stored, code taken back); a confirmed one for
//   a computer that already has its device is refused and logged (a second use); created or claimed
//   -> waiting; expired, refused, cancelled or unknown -> dropped (code taken back; the computer
//   keeps the guacd path). A failed call is tried again at the next reconcile.
// revokeOnRemove(desktop, { reason, userId, requestId }) -> { queued, revoked }   (I18)
//
// pushCode(desktop, code) and dropCode(desktop): the orchestrator calls (web/server.js). Defaults do nothing.
const crypto = require('crypto');
const D = require('./desktops');
// Failures are logged and stored as codes only, never an error's text (link's own words): home.js
// errorCode (link's code, else the error's class name). Required late: home.js is large and loads link.
const errorCode = (e) => require('./home').errorCode(e);

// onLinked(desktop): the computer's device changed (approved, or forgotten): the caller makes its rooms again
function createCloudScreen({ store, link, log = () => {}, pushCode = async () => {}, dropCode = async () => {}, pollMs = 3000, onLinked = () => {} }) {
    const busy = new Set();   // desktop ids with a call to link in progress
    // The open code's poll: while a cloud computer's enrolment is open the gateway asks link every pollMs,
    // so the approval follows the connector's confirm at once (link needs confirmed; the connector polls 3 s).
    // The 60 s reconcile stays as the catch-up for a poll that failed.
    const timers = new Map();   // desktop id -> interval
    const pollOne = async (id) => {
        const d = store.getDesktop(id);
        if (!d || !d.link_enrolment_id) { stopPoll(id); return; }
        if (busy.has(id)) return;
        busy.add(id);
        try {
            const r = await one(d);
            if (r !== 'waiting') stopPoll(id);
        } catch (e) {
            log({ event: 'cloud.screen.failed', result: 'failed', desktop: id, cause: errorCode(e) });
        } finally {
            busy.delete(id);
        }
    };
    function startPoll(id) {
        if (timers.has(id)) return;
        const t = setInterval(() => { pollOne(id); }, pollMs);
        if (t.unref) t.unref();
        timers.set(id, t);
    }
    function stopPoll(id) {
        const t = timers.get(id);
        if (t) clearInterval(t);
        timers.delete(id);
    }
    function stop() { for (const id of [...timers.keys()]) stopPoll(id); }
    // After a gateway restart: every open enrolment is polled again (finding 9). -> how many were polled
    function resume() {
        const open = store.listAllDesktops().filter((x) => x.kind === 'plasma' && x.link_enrolment_id && !x.link_device_id);
        for (const x of open) startPoll(x.id);
        return open.length;
    }
    // one id per call to link, as the home path makes them (link-client.js: 1 to 64 of [A-Za-z0-9_-])
    const requestId = () => 'cs' + crypto.randomBytes(12).toString('base64url');

    async function enrol(d, { account, workspace } = {}) {
        if (!d || d.kind !== 'plasma') throw new Error('only a Linux cloud computer has a connector');
        if (d.link_device_id) throw new Error('this computer already has its connector');
        if (d.link_enrolment_id) throw new Error('an enrolment is already open for this computer');
        const workspaceId = d.workspace_id || d.owner_id;
        const e = await link.createEnrolment({ userId: d.owner_id, workspaceId, account, workspace }, { requestId: requestId() });
        store.setDesktopEnrolment(d.id, e.enrolment_id);
        try {
            await pushCode(d, e.code);
        } catch (err) {
            // the code did not reach the computer: nothing may stay open with a code nobody holds
            try { await link.dropEnrolment(e.enrolment_id, { requestId: requestId() }); } catch (x) { /* gone */ }
            store.setDesktopEnrolment(d.id, null);
            throw err;
        }
        log({ event: 'cloud.screen.enrol', result: 'ok', desktop: d.id });
        startPoll(d.id);
        return { enrolmentId: e.enrolment_id, code: e.code, expiresIn: e.expires_in };
    }

    async function takeBack(d) {
        try { await dropCode(d); } catch (e) { log({ event: 'cloud.screen.code_drop', result: 'failed', desktop: d.id, cause: errorCode(e) }); throw e; }
    }

    async function one(d) {
        const id = d.link_enrolment_id;
        const v = await link.getEnrolment(id, { requestId: requestId() });
        // the code is taken back first: if that fails, the enrolment stays open and the next reconcile tries again (finding 6)
        if (!v) { await takeBack(d); store.setDesktopEnrolment(d.id, null); return 'dropped'; }
        if (v.state === 'approved') { await takeBack(d); store.setDesktopLinkDevice(d.id, v.device_id); onLinked(store.getDesktop(d.id)); return 'approved'; }
        if (v.state === 'created' || v.state === 'claimed') return 'waiting';
        if (v.state === 'confirmed') {
            // the code's first use only: a computer with its device takes no second one (D2)
            if (d.link_device_id) {
                await takeBack(d);
                store.setDesktopEnrolment(d.id, null);
                log({ event: 'cloud.screen.refused', result: 'refused', desktop: d.id, cause: 'second_use' });
                return 'refused';
            }
            const r = await link.approveEnrolment(id, { userId: d.owner_id, requestId: requestId() });
            await takeBack(d);
            store.setDesktopLinkDevice(d.id, r.device_id);
            onLinked(store.getDesktop(d.id));
            return 'approved';
        }
        // expired, refused, cancelled
        await takeBack(d);
        store.setDesktopEnrolment(d.id, null);
        return 'dropped';
    }

    async function reconcile() {
        const out = { approved: 0, waiting: 0, failed: 0, dropped: 0, refused: 0 };
        const open = store.listAllDesktops().filter((d) => d.kind === 'plasma' && d.link_enrolment_id);
        for (const d of open) {
            if (busy.has(d.id)) continue;
            busy.add(d.id);
            try {
                const r = await one(d);
                out[r]++;
                if (r === 'approved' || r === 'dropped') log({ event: 'cloud.screen.' + r, result: 'ok', desktop: d.id });
            } catch (e) {
                out.failed++;
                log({ event: 'cloud.screen.failed', result: 'failed', desktop: d.id, cause: errorCode(e) });
            } finally {
                busy.delete(d.id);
            }
        }
        return out;
    }

    // Removing a cloud computer (I18; PLAN-home-computer S15): its link device is revoked. The
    // revocation is queued in the store first, so it survives a failed call; one try now, and
    // reconcile retries what is still queued (Home.retryRevocations). An open enrolment is dropped.
    async function revokeOnRemove(d, { reason, userId = null, requestId: rid, queueOnly = false }) {
        if (d.link_enrolment_id) {
            try { await link.dropEnrolment(d.link_enrolment_id, { requestId: requestId() }); } catch (e) { /* refused or gone: forgotten below */ }
            store.setDesktopEnrolment(d.id, null);
            // A removal (queueOnly) or a computer that is gone takes no code back: the take-back is a Secret apply at the
            // orchestrator, which would re-create the deleted computer's Secret (review 3 A). The Secret goes with the computer.
            if (!queueOnly && store.getDesktop(d.id)) { try { await takeBack(d); } catch (e) { /* the computer goes with its Secret */ } }
        }
        if (!d.link_device_id) return { queued: false, revoked: false };
        store.queueRevocation({ deviceId: d.link_device_id, desktopId: d.id, workspaceId: d.workspace_id, userId: userId || d.owner_id, name: d.name, reason, requestId: rid });
        // queueOnly: the revocation waits for the delete to commit; the cloud timer sends it (finding 4)
        if (queueOnly) return { queued: true, revoked: false };
        try {
            await link.revokeDevice(d.link_device_id, { requestId: rid });
            store.revocationDone(d.link_device_id, rid);
            return { queued: true, revoked: true };
        } catch (e) {
            store.revocationFailed(d.link_device_id, errorCode(e), Date.now());
            return { queued: true, revoked: false };
        }
    }

    // A removed computer's device, queued for the cloud timer (finding 3): called only after the orchestrator's delete
    // succeeded, so a failed delete queues nothing. Never sends now (queueOnly).
    function queueRemoval(d, userId = null) {
        return revokeOnRemove(d, { reason: 'removed', userId, queueOnly: true, requestId: requestId() });
    }

    // A computer whose device is dead (revoked or lost) forgets it, so it can enrol again (finding 4). Local only.
    function forgetDevice(d) {
        store.db.query('UPDATE desktops SET link_device_id = NULL WHERE id = ?').run(d.id);
        store.setDesktopEnrolment(d.id, null);
    }

    // The owner's "forget the device" (admin route, finding 4): an open enrolment is dropped and its code
    // taken back (a failed take-back throws: nothing local changes, the owner tries again); a device link
    // still knows as live is revoked first (a failed revoke throws the same way); then the computer forgets
    // it, so enrol() can run again. -> { revoked }
    async function forget(d) {
        if (d.link_enrolment_id) {
            try { await link.dropEnrolment(d.link_enrolment_id, { requestId: requestId() }); } catch (e) { /* gone or refused: nothing to drop */ }
            await takeBack(d);
        }
        let revoked = false;
        if (d.link_device_id && await link.getDevice(d.link_device_id, { requestId: requestId() })) {
            await link.revokeDevice(d.link_device_id, { requestId: requestId() });
            revoked = true;
        }
        forgetDevice(d);
        onLinked(store.getDesktop(d.id));
        log({ event: 'cloud.screen.forget', result: 'ok', desktop: d.id, cause: revoked ? 'revoked' : 'dead' });
        return { revoked };
    }

    // The owner's screen switch (admin route). 'guacd': the path changes; the connector keeps running and the
    // page uses guacd, so the session stays the same (no new pod). 'link': the path changes; a computer
    // without a device gets its enrolment (the code goes to its Secret); a running computer is applied again
    // (recreate: its pod starts with the own-screen image and joins with the code). Changed on failure: back.
    // account, workspace: the enrolment's texts (link shows them). recreate(d): the orchestrator apply.
    async function switchScreen(d, path, { account, workspace, recreate = async () => {} } = {}) {
        if (!D.SCREEN_PATHS.includes(path)) throw new Error('screen path must be guacd or link');
        if (!d || d.kind !== 'plasma') throw new Error('only a Linux cloud computer has a screen path');
        const was = d.screen_path || 'guacd';
        const changed = store.setDesktopScreenPath(d.id, path);
        if (path === 'guacd') return { changed, enrolled: false };
        let cur = store.getDesktop(d.id);
        let enrolled = false;
        try {
            if (!cur.link_device_id && !cur.link_enrolment_id) {
                await enrol(cur, { account, workspace });
                enrolled = true;
            }
        } catch (e) {
            store.setDesktopScreenPath(d.id, was);
            throw e;
        }
        cur = store.getDesktop(d.id);
        // finding 8: a recreate that fails leaves nothing behind: the path is the old one, and the enrolment this call made is dropped
        if (cur.status === 'running') {
            try { await recreate(cur); } catch (e) {
                store.setDesktopScreenPath(d.id, was);
                if (enrolled) await cancelEnrolment(store.getDesktop(d.id));
                throw e;
            }
        }
        return { changed, enrolled };
    }

    // An open enrolment is dropped at link and its code taken back; a failure here is not raised (the enrolment is
    // dead at link, and the next reconcile finds nothing open)
    async function cancelEnrolment(d) {
        if (!d.link_enrolment_id) return;
        try { await link.dropEnrolment(d.link_enrolment_id, { requestId: requestId() }); } catch (e) { /* gone or refused */ }
        store.setDesktopEnrolment(d.id, null);
        try { await takeBack(d); } catch (e) { /* logged by takeBack; the code is dead at link */ }
    }

    // Reinstall with reset (finding 5): the disk goes with the connector's key, so the device is revoked (queued
    // first, as for a removal, and retried if link is down) and forgotten here, and an open enrolment is dropped.
    // The computer enrols again once the reset has run (enrolAfterReset). -> revokeOnRemove's answer
    async function forgetForReset(d, { userId = null, requestId: rid } = {}) {
        if (!d.link_device_id && !d.link_enrolment_id) return { queued: false, revoked: false };
        const r = await revokeOnRemove(d, { reason: 'reset', userId, requestId: rid });
        forgetDevice(d);
        onLinked(store.getDesktop(d.id));
        return r;
    }

    // After the reset (the computer's Secret is made again by the reset): a computer on the link screen enrols for its
    // new disk. A failure puts the path back to guacd, so the page never waits for a device that will not come (finding 5).
    async function enrolAfterReset(d, { account, workspace } = {}) {
        const cur = store.getDesktop(d.id);
        if (!cur || cur.kind !== 'plasma' || cur.screen_path !== 'link') return { enrolled: false, reverted: false };
        try {
            await enrol(cur, { account, workspace });
            return { enrolled: true, reverted: false };
        } catch (e) {
            resetFailed(cur);
            log({ event: 'cloud.screen.reset_enrol', result: 'failed', desktop: d.id, cause: errorCode(e) });
            return { enrolled: false, reverted: true };
        }
    }

    // A reset whose build failed: the computer has no device, so its path is guacd (the one the page can use)
    function resetFailed(d) {
        const cur = store.getDesktop(d.id);
        if (cur && cur.kind === 'plasma' && cur.screen_path === 'link') store.setDesktopScreenPath(d.id, 'guacd');
    }

    return { enrol, reconcile, revokeOnRemove, queueRemoval, stop, resume, forgetDevice, forget, switchScreen, forgetForReset, enrolAfterReset, resetFailed, pollMs };
}

// The one remove hook of the hourly cleanup, the unpaid cleanup and the user's delete (finding 3): the orchestrator
// deletes the computer (closeRoom first, as always), and only when that succeeds is the link device queued. A failed
// delete throws and queues nothing. A failed queue is reported (onQueueFailed) and does not undo the delete.
// -> async (d, userId) ; cloudScreen may be null (no link here): then only the delete happens.
function createComputerRemover({ cloudScreen = null, orchestrateDelete, closeRoom = () => {}, forgetSeen = () => {}, onQueueFailed = () => {} }) {
    // -> async (d, userId, requestId): requestId goes to the orchestrator's delete (a user's request carries its own)
    return async (d, userId = null, requestId = null) => {
        closeRoom(d.id, 'deleted');
        forgetSeen(d.id);
        await orchestrateDelete(d, requestId);
        if (!cloudScreen) return;
        try { await cloudScreen.queueRemoval(d, userId); } catch (e) { onQueueFailed(d, e); }
    };
}

module.exports = { createCloudScreen, createComputerRemover };
