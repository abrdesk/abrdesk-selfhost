// The orchestrator's answer about the computers' server, once a minute (web/server.js monitorPass):
// whether it answers (up: 1 or 0) and the free memory in bytes (memAvailable; null when it is not
// known now). When it does not answer, the last reading is not kept: the owner's panel and the
// gauges show "unknown", not an old number as if it were current.
async function checkCapacity(ask) {
    try {
        const cap = await ask();
        return { up: 1, memAvailable: cap && typeof cap.memAvailable === 'number' ? cap.memAvailable : null };
    } catch (e) {
        return { up: 0, memAvailable: null };
    }
}

module.exports = { checkCapacity };
