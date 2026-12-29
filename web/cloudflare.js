// A copy of link/cloudflare.js (with link/http.js canonicalIp), so the gateway's limits count
// the same client as link's; test/client-address.test.js checks the ranges stay link's. The
// gateway reads CLOUDFLARE_RANGES the way link reads LINK_CLOUDFLARE_RANGES.
// LINK_CLOUDFLARE_RANGES (D1 doc 2): the address ranges Cloudflare's edges connect from. When a
// request's peer (the one the trusted proxy reports, PROTOCOL 4.3) is inside them, link takes the
// client address from CF-Connecting-IP (http.js clientAddress). A peer outside them cannot change
// its address with that header: our server's port 443 is open to everyone, so anyone can forge it.
const net = require('net');

// One text form per address, so "::1" and "0:0::1" compare equal (D4 S-5): IPv6 compressed and
// lower case (WHATWG URL serialisation); an IPv4-mapped IPv6 address in any form is the IPv4
// address; brackets are removed. null for anything that is not an IP address.
function canonicalIp(ip) {
    if (typeof ip !== 'string') return null;
    const v = ip.replace(/^\[(.*)\]$/, '$1');
    if (net.isIPv4(v)) return v;
    if (!net.isIPv6(v)) return null;
    let c;
    try { c = new URL(`http://[${v}]/`).hostname.slice(1, -1); } catch (e) { return null; }
    const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(c);
    if (mapped) {
        const hi = parseInt(mapped[1], 16);
        const lo = parseInt(mapped[2], 16);
        return `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
    }
    return c;
}


// Cloudflare's published ranges, copied from https://www.cloudflare.com/ips-v4 and
// https://www.cloudflare.com/ips-v6 on 2026-11-12 (the same as api.cloudflare.com/client/v4/ips,
// etag 38f79d050aa027e3be3865e495dcc9bc). Cloudflare changes them rarely and announces it;
// to update: fetch both lists, replace this array and the test in test/cloudflare.test.js.
const CLOUDFLARE_RANGES = Object.freeze([
    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
    '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
    '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
    '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
    '2a06:98c0::/29', '2c0f:f248::/32',
]);

// A range wider than these is refused: it would let most of the internet set its own address
// with a forged header (Cloudflare's widest are /13 and /29)
const MIN_BITS = { 4: 8, 6: 16 };

class RangeError_ extends Error {}

// An address in canonical form (http.js canonicalIp) as { v, n } with n a BigInt; null otherwise
function toNumber(ip) {
    if (net.isIPv4(ip)) return { v: 4, n: ip.split('.').reduce((a, o) => (a << 8n) | BigInt(Number(o)), 0n) };
    if (!net.isIPv6(ip)) return null;
    const [head, tail] = ip.includes('::') ? ip.split('::') : [ip, null];
    const h = head ? head.split(':') : [];
    const t = tail ? tail.split(':') : [];
    const groups = tail === null ? h : [...h, ...Array(8 - h.length - t.length).fill('0'), ...t];
    if (groups.length !== 8) return null;
    return { v: 6, n: groups.reduce((a, g) => (a << 16n) | BigInt(parseInt(g, 16)), 0n) };
}

// One "address/bits" with no host bits set; throws RangeError_ with the reason
function parseRange(text) {
    const m = /^([^/]+)\/(0|[1-9]\d{0,2})$/.exec(text);
    if (!m) throw new RangeError_(`"${text}" is not address/bits`);
    if (!net.isIP(m[1])) throw new RangeError_(`"${text}" does not start with an IP address`);
    const ip = canonicalIp(m[1]);
    const a = ip && toNumber(ip);
    // an IPv4-mapped IPv6 range would be read as IPv4 by canonicalIp: refused, write it as IPv4
    if (!a || (a.v === 4) !== net.isIPv4(m[1])) throw new RangeError_(`"${text}" must be plain IPv4 or IPv6`);
    const size = a.v === 4 ? 32 : 128;
    const bits = Number(m[2]);
    if (bits > size) throw new RangeError_(`"${text}" has more than ${size} bits`);
    if (bits < MIN_BITS[a.v]) throw new RangeError_(`"${text}" is wider than /${MIN_BITS[a.v]}`);
    const hostMask = (1n << BigInt(size - bits)) - 1n;
    if (a.n & hostMask) throw new RangeError_(`"${text}" has host bits set`);
    return { v: a.v, net: a.n, shift: BigInt(size - bits) };
}

// A set of ranges: has(ip) is true when the canonical address is inside one of them
class RangeSet {
    constructor(ranges) {
        this.ranges = Object.freeze(ranges);
        Object.freeze(this);
    }

    get size() { return this.ranges.length; }

    has(ip) {
        const a = typeof ip === 'string' ? toNumber(ip) : null;
        if (!a) return false;
        return this.ranges.some((r) => r.v === a.v && (a.n >> r.shift) === (r.net >> r.shift));
    }
}

// The setting's value as a RangeSet, or null when off (unset or empty). `cloudflare` is the
// built-in list; otherwise a comma-separated list of CIDRs. Throws RangeError_ when invalid.
function parseRanges(value) {
    if (value === undefined || value === null || value === '') return null;
    const items = value === 'cloudflare' ? CLOUDFLARE_RANGES : value.split(',').map((s) => s.trim());
    if (items.some((s) => s === '')) throw new RangeError_('has an empty item');
    return new RangeSet(items.map(parseRange));
}

module.exports = { CLOUDFLARE_RANGES, parseRanges, RangeSet, RangeError: RangeError_, canonicalIp };
