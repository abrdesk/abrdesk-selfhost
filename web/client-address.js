// Which proxy hop's X-Forwarded-For entry is the client address (req.ip) for every per-address
// limit. Hosted: Traefik (no published port of the gateway; it replaces any X-Forwarded-For the
// caller sent with its own TCP peer, docs/home/D1-deploy.md "Route"); self-host: Caddy. Either
// way only the last entry is written by our proxy. One hop: an entry a client wrote before it is
// never the address, also if the proxy is ever set to pass the client's header on.
// Behind Cloudflare that address is the Cloudflare edge (D1-deploy.md 2): limits per address are
// then per edge (coarse, never forgeable).
const TRUST_PROXY = 1;

const net = require('net');
const { canonicalIp } = require('./cloudflare');

// The client of the support and link look-up limits, by link's rule (link/http.js clientAddress):
// the single, well-formed CF-Connecting-IP when the peer our proxy reported (req.ip) is inside
// Cloudflare's ranges (cloudflare.js, CLOUDFLARE_RANGES); otherwise req.ip. A peer outside the
// ranges cannot change its address with the header; two headers (joined with a comma) or a bad
// value leave the edge. ranges null: off.
function clientAddress(req, ranges) {
    const peer = canonicalIp(req.ip) || req.ip || '';
    if (!ranges || !ranges.has(peer)) return peer;
    const header = req.headers['cf-connecting-ip'];
    if (typeof header !== 'string' || !net.isIP(header)) return peer;
    return canonicalIp(header) || peer;
}

module.exports = { TRUST_PROXY, clientAddress };
