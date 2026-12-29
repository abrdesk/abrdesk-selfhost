// What the gateway holds for browsers that take their picture slowly. guacamole-lite reads guacd as
// fast as it draws and never waits for the browser, so a viewer that stops reading would fill the
// gateway's memory, and with it everyone's (audit 2026-12-27). guacd cannot be made to wait instead:
// it draws for all viewers of a computer in turn, and one that waits stops the others.
// Over `max` in all, the person whose viewers hold the most loses the one that holds the most, until
// the rest fits; the page connects again and gets the picture as it is now.
const MIB = 1024 * 1024;
const VIEWER_BUFFER_MAX = 96 * MIB;     // of the 512 MiB of the gateway's container; a burst passes it before the next look
const LOOK_MS = 50;

// viewers() -> what is open now; heldBy(v) -> bytes; personOf(v) -> whose it is; cut(v, held, total)
// ends it for good. -> look(): call it after bytes were sent to a viewer
function createViewerBudget({ viewers, heldBy, personOf, cut, max = VIEWER_BUFFER_MAX, lookMs = LOOK_MS, now = () => performance.now() }) {
    let lookedAt = -Infinity;
    return function look() {
        if (now() - lookedAt < lookMs) return;
        lookedAt = now();
        let total = 0;
        const people = new Map();       // person -> { held, viewers: [[viewer, bytes]] }
        for (const v of viewers()) {
            const held = heldBy(v);
            if (!held) continue;
            total += held;
            const who = personOf(v);
            if (!people.has(who)) people.set(who, { held: 0, viewers: [] });
            const p = people.get(who);
            p.held += held;
            p.viewers.push([v, held]);
        }
        while (total > max) {
            const p = [...people.values()].reduce((a, b) => (b.held > a.held ? b : a));
            p.viewers.sort((a, b) => a[1] - b[1]);
            const [v, held] = p.viewers.pop();
            try { cut(v, held, total); } catch (e) { console.error('viewer budget: the cut failed:', e); }   // never the sender's fault
            p.held -= held;
            total -= held;
        }
    };
}

module.exports = { createViewerBudget, VIEWER_BUFFER_MAX };
