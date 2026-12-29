// A guest of a lent computer, with no account (owner, 2026-11-27: "a unique link is enough").
// The browser that presses Connect on a link without an address gets a random cookie; its guest
// id is derived from it (a hash), so nothing is stored for it. The cookie is no account: it is
// read only on a share session's page, its screen token and its WebSockets (server.js), and it
// reaches only what an invitation accepted by that id gives (invites.js, rooms.js).
const crypto = require('crypto');

// Over HTTPS the name has the __Host- prefix: a browser then refuses it from any other host, so a
// page on a sibling address (an AI box, box-edge.js) cannot plant a guest it knows. Plain HTTP
// (a self-host without TLS) has the plain name; each mode reads only its own name.
const COOKIE = 'abrdesk_guest';
const nameOf = (secure) => (secure ? '__Host-' + COOKIE : COOKIE);
const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;          // 32 random bytes, base64url
const MAX_AGE_S = 8 * 24 * 3600;                 // a little longer than the longest lending (7 days)
const NAME = 'Guest (no account)';

const idOf = (token) => 'guest_' + crypto.createHash('sha256').update(token).digest('base64url').slice(0, 32);
const userOf = (token) => ({ id: idOf(token), name: NAME, guest: true });

// -> the guest of this request's cookie, or null
function guestOf(req, { secure = false } = {}) {
    const name = nameOf(secure).replace(/[-_]/g, '\\$&');
    const m = new RegExp('(?:^|;\\s*)' + name + '=([^;]*)').exec(req.headers.cookie || '');
    return m && TOKEN_RE.test(m[1]) ? userOf(m[1]) : null;
}

// A new guest, not yet given: the cookie is set only once the link is really accepted
function mintGuest() {
    const token = crypto.randomBytes(32).toString('base64url');
    return {
        user: userOf(token),
        give: (res, { secure }) => res.append('Set-Cookie', `${nameOf(secure)}=${token}; Path=/; Max-Age=${MAX_AGE_S}; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`),
    };
}

module.exports = { COOKIE, NAME, guestOf, mintGuest };
