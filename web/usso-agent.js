// The gateway's own identity at USSO: an agent (USSO's machine identity), not an API key
// (owner, 2026-10-30). It signs a short Ed25519 assertion with its private key and
// trades it at USSO (POST /api/sso/v1/agents/auth) for an access token with the scopes it
// needs; services such as accounting check that token like a user's. The private key
// stays on this server (a file mounted read-only); USSO keeps only the public key.
//
// USSO's rules for the assertion (usso-io-app: apps/identity/agent/services.py):
// EdDSA, kid = SHA-256 of the public key, jti used once, exp - iat <= the tenant's
// access timeout (600 s by default). The token has no refresh: a new assertion each time.
// Registering the agent: deploy/usso-agent/README.md.
const crypto = require('crypto');

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const ASSERTION_S = 120;
const RENEW_BEFORE_MS = 60 * 1000;

// The key id USSO stores for an agent: SHA-256 (hex) of the public key's SPKI DER
function kidOf(key) {
    const pub = key.type === 'private' ? crypto.createPublicKey(key) : key;
    return crypto.createHash('sha256').update(pub.export({ type: 'spki', format: 'der' })).digest('hex');
}

// The `exp` of a JWT (seconds), without checking it: USSO just gave it to us
function expOf(jwt) {
    try { return JSON.parse(Buffer.from(String(jwt).split('.')[1], 'base64url').toString()).exp || 0; }
    catch (e) { return 0; }
}

class UssoAgent {
    constructor({ ussoUrl, agentId, privateKeyPem, scopes, fetchImpl = fetch, now = () => Date.now() }) {
        if (!ussoUrl) throw new Error('USSO agent: no USSO address');
        if (!agentId) throw new Error('USSO agent: no agent id');
        const key = crypto.createPrivateKey(privateKeyPem);
        if (key.asymmetricKeyType !== 'ed25519') throw new Error('USSO agent: the key must be Ed25519');
        Object.assign(this, { url: ussoUrl.replace(/\/+$/, '') + '/api/sso/v1/agents/auth', agentId, key, kid: kidOf(key), scopes, fetchImpl, now });
        this.current = null;    // { token, expMs }
        this.pending = null;    // one request at a time (USSO rate-limits this route)
    }

    assertion() {
        const iat = Math.floor(this.now() / 1000);
        const head = b64({ alg: 'EdDSA', typ: 'JWT', kid: this.kid });
        const body = b64({ iss: this.agentId, jti: crypto.randomUUID(), iat, exp: iat + ASSERTION_S, scopes: this.scopes });
        const sig = crypto.sign(null, Buffer.from(`${head}.${body}`), this.key).toString('base64url');
        return `${head}.${body}.${sig}`;
    }

    async fetchToken() {
        const r = await this.fetchImpl(this.url, {
            method: 'POST', signal: AbortSignal.timeout(15000),
            headers: { authorization: 'Bearer ' + this.assertion(), accept: 'application/json' },
        });
        const out = await r.json().catch(() => ({}));
        const token = out.tokens && out.tokens.access;
        if (!r.ok || !token) {
            const e = new Error(`USSO agent auth: ${r.status} ${JSON.stringify(out.error_code || out.detail || out).slice(0, 160)}`);
            e.status = r.status;
            throw e;
        }
        return { token, expMs: (expOf(token) || out.exp || 0) * 1000 };
    }

    // A token with at least a minute left
    async token() {
        if (this.current && this.current.expMs - this.now() > RENEW_BEFORE_MS) return this.current.token;
        if (!this.pending) {
            this.pending = this.fetchToken()
                .then((t) => { this.current = t; return t.token; })
                .finally(() => { this.pending = null; });
        }
        return this.pending;
    }

    // The service refused the token (revoked, scopes changed): get a new one next time
    drop() { this.current = null; }
}

module.exports = { UssoAgent, kidOf };
