// What a computer's pods say (the orchestrator's health call, orchestrator/kube.js) as the
// problem reasons of the gateway's gauge abrdesk_computer_problem (web/server.js monitorTick;
// the alerts in deploy/monitoring/abrdesk.rules.yml). A problem that is over (the last
// failure or termination is old) is no problem any more.
const RECENT_MS = 30 * 60 * 1000;

const recent = (iso, now) => !!iso && now - Date.parse(iso) < RECENT_MS;

// The reasons that hold now: crash_loop, image_pull, oom (restarting), evicted or rejected
// (the cluster removed a pod in the last 30 minutes). Restarts counted over time and the
// not-ready time are gauges of their own (see the server), not reasons.
function problemsOf(h, now = Date.now()) {
    if (!h) return [];
    const out = [];
    if (h.waitingReason === 'CrashLoopBackOff') out.push('crash_loop');
    if (h.waitingReason === 'ImagePullBackOff' || h.waitingReason === 'ErrImagePull') out.push('image_pull');
    if (h.lastTerminated && h.lastTerminated.reason === 'OOMKilled' && recent(h.lastTerminated.finishedAt, now)) out.push('oom');
    if (h.failed && h.failed.count > 0 && recent(h.failed.lastAt, now)) out.push(h.failed.lastReason === 'Evicted' ? 'evicted' : 'rejected');
    return out;
}

// Disk used / its size, from the orchestrator's disk reading ({used, at, limit}), or null
// when there is no reading, no size, or the reading is older than 15 minutes (the disk
// container reads every 5 minutes: an old one means it stopped, not that the disk is fine)
const DISK_FRESH_MS = 15 * 60 * 1000;
function diskRatio(v, now = Date.now()) {
    if (!v || typeof v.used !== 'number' || !(v.limit > 0) || !v.at) return null;
    const at = Date.parse(v.at);
    if (Number.isNaN(at) || now - at > DISK_FRESH_MS) return null;
    return v.used / v.limit;
}

module.exports = { problemsOf, diskRatio, RECENT_MS, DISK_FRESH_MS };
