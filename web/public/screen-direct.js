// The direct path of the screen/1 viewer, the pure rules (SCREEN-PROTOCOL 2.2 `signal`, 7.8; task
// D1 of docs/PLAN-own-screen.md). No browser API here: the viewer (screen-viewer.js) wires the
// RTCPeerConnection. Tested in web/test/screen-direct.test.js with the same rules as the device
// (connector/internal/media/direct: privateIPv4 and the candidate rule of the codec).
//
// Loaded as a classic script (window.ScreenDirect) or as a CommonJS module.
(function () {
'use strict';

// A candidate line the device and the viewer may send or add: it starts with `candidate:`, and its
// address (the fifth field) is an mDNS name (`.local`), a private IPv4 address (10/8, 172.16/12,
// 192.168/16, 169.254/16), or a private IPv6 address (fc00::/7, fe80::/10). Anything else is
// left out (N2: the peers are on the local network only).
function privateIPv4(a) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(a);
    if (!m) return false;
    const o = m.slice(1).map(Number);
    if (o.some((x) => x > 255)) return false;
    return o[0] === 10 || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) || (o[0] === 192 && o[1] === 168) || (o[0] === 169 && o[1] === 254);
}
function privateIPv6(a) {
    const s = a.toLowerCase();
    return /^f[cd][0-9a-f]{0,2}:/.test(s) || /^fe[89ab][0-9a-f]:/.test(s);
}
function candidateAllowed(line) {
    if (typeof line !== 'string' || !line.startsWith('candidate:')) return false;
    const f = line.split(' ');
    const addr = f[4] || '';
    if (addr.endsWith('.local')) return true;
    return privateIPv4(addr) || privateIPv6(addr);
}

// The viewer's offer goes without candidates: they follow one by one, each checked (trickle).
function stripCandidates(sdp) {
    return String(sdp).split(/\r?\n/).filter((l) => !l.startsWith('a=candidate')).join('\r\n');
}

const api = { candidateAllowed, stripCandidates, privateIPv4, privateIPv6 };
if (typeof module !== 'undefined' && module.exports) module.exports = api;
else (typeof window !== 'undefined' ? window : globalThis).ScreenDirect = api;
})();
