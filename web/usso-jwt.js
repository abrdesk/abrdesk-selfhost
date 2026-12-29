// usso-jwt for the gateway: a port of the Python package ~/Projects/pkgs/usso-jwt
// (src/usso_jwt/verify.py, schemas.py, algorithms/) to Bun/Node, with node:crypto only.
// Same checks, in the same order, with the same error names:
//   format -> JWK by kid from the JWKS (cached 1 h) -> signature -> exp/nbf/iat ->
//   aud, acr, iss, token_type (each only when the claim is present and expected) ->
//   maximum age.
// Why not a generic JWT library: USSO signs with Ed25519 (JWK alg "EdDSA"), and jose
// rejected the tenant's JWKS ("Unsupported alg value for a JSON Web Key Set"), which
// turned every sign-in into a 401. This module accepts exactly what usso-jwt accepts.
const crypto = require('crypto');

// ---- Errors (names and messages as in usso_jwt/exceptions.py) ----------------------
class JWTError extends Error {
    constructor(message) { super(message); this.name = this.code = this.constructor.name; }
}
const err = (name, message) => ({ [name]: class extends JWTError { constructor(m = message) { super(m); } } }[name]);
const JWTExpiredError = err('JWTExpiredError', 'JWT has expired');
const JWTNotValidYetError = err('JWTNotValidYetError', 'JWT is not valid yet');
const JWTMaximumAgeError = err('JWTMaximumAgeError', 'JWT is older than the maximum age');
const JWTIssuedInFutureError = err('JWTIssuedInFutureError', 'JWT is issued in the future');
const JWTInvalidSignatureError = err('JWTInvalidSignatureError', 'JWT signature is invalid');
const JWTInvalidFormatError = err('JWTInvalidFormatError', 'JWT has an invalid format');
const JWKNotFoundError = err('JWKNotFoundError', 'JWK with the specified kid is not found');
const JWTMissingAudienceError = err('JWTMissingAudienceError', 'JWT is missing the audience claim');
const JWTInvalidAudienceError = err('JWTInvalidAudienceError', 'JWT audience is invalid');
const JWTInvalidACRError = err('JWTInvalidACRError', 'JWT acr is invalid');
const JWTInvalidIssuerError = err('JWTInvalidIssuerError', 'JWT issuer is invalid');
class JWTInvalidTokenTypeError extends JWTError {
    constructor({ expectedTokenType, providedTokenType } = {}) {
        super(`JWT token type is invalid: expected ${JSON.stringify(expectedTokenType)}, got ${JSON.stringify(providedTokenType)}`);
    }
}

// ---- Algorithms (usso_jwt/enums.py Algorithm.kty, algorithms/*) --------------------
// JWS alg -> the JWK key type it needs and how node:crypto verifies it
const ALGORITHMS = {
    HS256: { kty: 'oct', hash: 'sha256' }, HS384: { kty: 'oct', hash: 'sha384' }, HS512: { kty: 'oct', hash: 'sha512' },
    RS256: { kty: 'RSA', hash: 'sha256' }, RS384: { kty: 'RSA', hash: 'sha384' }, RS512: { kty: 'RSA', hash: 'sha512' },
    PS256: { kty: 'RSA', hash: 'sha256', pss: true }, PS384: { kty: 'RSA', hash: 'sha384', pss: true }, PS512: { kty: 'RSA', hash: 'sha512', pss: true },
    ES256: { kty: 'EC', hash: 'sha256', crv: 'P-256' }, ES384: { kty: 'EC', hash: 'sha384', crv: 'P-384' }, ES512: { kty: 'EC', hash: 'sha512', crv: 'P-521' },
    EDDSA: { kty: 'OKP', crv: 'Ed25519' }, ED25519: { kty: 'OKP', crv: 'Ed25519' },
};

function getAlgorithm(alg) {
    const a = ALGORITHMS[String(alg).toUpperCase()];
    if (!a) throw new Error('Unsupported algorithm: ' + alg);
    return a;
}

const b64urlDecode = (s) => Buffer.from(String(s), 'base64url');

function extractJwtParts(token) {
    try {
        const parts = String(token).split('.');
        if (parts.length !== 3) throw new Error('not 3 parts');
        const [h, p, s] = parts;
        const header = JSON.parse(b64urlDecode(h).toString('utf8'));
        const payload = JSON.parse(b64urlDecode(p).toString('utf8'));
        if (!header || typeof header !== 'object' || !payload || typeof payload !== 'object') throw new Error('not objects');
        return { header, payload, signature: b64urlDecode(s), signingInput: Buffer.from(h + '.' + p, 'ascii') };
    } catch (e) {
        throw new JWTInvalidFormatError();
    }
}

// JWKS fetch cached per (url, kid) for an hour, as the Python TTLCache does
const JWK_TTL_MS = 3600 * 1000;
// The key list is fetched at most once in 10 s, by one request at a time given up after 10 s: a
// caller who invents key ids must not make a request out of each one. A failure is kept for 3 s.
const JWKS_FRESH_MS = 10 * 1000, JWKS_FAILED_MS = 3000;
const jwkCache = new Map();
const jwksCache = new Map();         // url -> { keys, at, job, failed: { error, at } }
async function jwksOf(url) {
    let c = jwksCache.get(url);
    if (!c) jwksCache.set(url, c = { keys: null, at: 0, job: null, failed: null });
    if (c.keys && Date.now() - c.at < JWKS_FRESH_MS) return c.keys;
    if (!c.job && c.failed && Date.now() - c.failed.at < JWKS_FAILED_MS) throw c.failed.error;
    c.job = c.job || (async () => {
        try {
            const r = await fetch(url, { signal: AbortSignal.timeout(10000) });
            if (!r.ok) throw new Error('JWKS HTTP ' + r.status);
            c.keys = (await r.json()).keys || [];
            c.at = Date.now();
            c.failed = null;
            return c.keys;
        } catch (error) {
            c.failed = { error, at: Date.now() };
            throw error;
        } finally { c.job = null; }
    })();
    return c.job;
}
async function fetchJwk({ jwksUrl, kid }) {
    const cacheKey = jwksUrl + '\n' + kid;
    const hit = jwkCache.get(cacheKey);
    if (hit && hit.until > Date.now()) return hit.jwk;
    const jwk = (await jwksOf(jwksUrl)).find(k => k.kid === kid);
    if (!jwk) throw new JWKNotFoundError();
    jwkCache.set(cacheKey, { jwk, until: Date.now() + JWK_TTL_MS });
    return jwk;
}

function verifyTemporalClaims({ payload }) {
    const now = Math.floor(Date.now() / 1000);
    if ('exp' in payload && now >= payload.exp) throw new JWTExpiredError();
    if ('nbf' in payload && now < payload.nbf) throw new JWTNotValidYetError();
    if ('iat' in payload && now < payload.iat - 60) throw new JWTIssuedInFutureError();
    return true;
}

const asList = (v) => (Array.isArray(v) ? v : [v]);

function verifyClaims({ payload, expectedAudience = null, expectedAcr = null, expectedIssuer = null, expectedTokenType = null }) {
    if (expectedAudience !== null) {
        if (!('aud' in payload)) throw new JWTMissingAudienceError();
        if (!asList(expectedAudience).includes(payload.aud)) throw new JWTInvalidAudienceError();
    }
    if ('acr' in payload && expectedAcr !== null && !asList(expectedAcr).includes(payload.acr)) throw new JWTInvalidACRError();
    if ('iss' in payload && expectedIssuer !== null && !asList(expectedIssuer).includes(payload.iss)) throw new JWTInvalidIssuerError();
    if ('token_type' in payload && expectedTokenType !== null && !asList(expectedTokenType).includes(payload.token_type)) {
        throw new JWTInvalidTokenTypeError({ expectedTokenType, providedTokenType: payload.token_type });
    }
    return true;
}

function verifyMaximumAge({ payload, maximumAge }) {
    if ('iat' in payload && payload.iat + maximumAge < Date.now() / 1000) throw new JWTMaximumAgeError();
}

// The JWK must be of the key type the algorithm needs: a token whose header says
// HS256 is never checked with a public key as the secret (algorithm confusion)
function verifySignature({ alg, key, data, signature }) {
    const a = getAlgorithm(alg);
    const jwk = typeof key === 'string' ? JSON.parse(key) : key;
    if (!jwk || jwk.kty !== a.kty || (a.crv && jwk.crv !== a.crv)) throw new JWTInvalidSignatureError();
    const input = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
    let ok = false;
    try {
        if (a.kty === 'oct') {
            const mac = crypto.createHmac(a.hash, b64urlDecode(jwk.k)).update(input).digest();
            ok = mac.length === signature.length && crypto.timingSafeEqual(mac, signature);
        } else {
            const pub = crypto.createPublicKey({ key: jwk, format: 'jwk' });
            if (a.kty === 'OKP') ok = crypto.verify(null, input, pub, signature);
            else if (a.kty === 'EC') ok = crypto.verify(a.hash, input, { key: pub, dsaEncoding: 'ieee-p1363' }, signature);
            else if (a.pss) ok = crypto.verify(a.hash, input, { key: pub, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST }, signature);
            else ok = crypto.verify(a.hash, input, pub, signature);
        }
    } catch (e) {
        ok = false;
    }
    if (!ok) throw new JWTInvalidSignatureError();
    return true;
}

async function verifyJwt({ token, jwksUrl = null, kid = null, jwk = null, expectedAudience = null, expectedAcr = null,
    expectedIssuer = null, expectedTokenType = null, maximumAge = null }) {
    const { header, payload, signature, signingInput } = extractJwtParts(token);
    if (jwk === null) jwk = await fetchJwk({ jwksUrl, kid });
    verifySignature({ alg: header.alg, key: jwk, data: signingInput, signature });
    verifyTemporalClaims({ payload });
    verifyClaims({ payload, expectedAudience, expectedAcr, expectedIssuer, expectedTokenType });
    if (maximumAge !== null) verifyMaximumAge({ payload, maximumAge });
    return true;
}

// usso_jwt.schemas.JWT: config = { jwksUrl, key, issuer, audience, maximumAge }
class JWT {
    constructor({ token, config = {} }) {
        if (!config.jwksUrl && !config.key) throw new Error('Either jwksUrl or key must be provided');
        this.token = token;
        this.config = config;
        this._parts = extractJwtParts(token);
    }
    get unverifiedHeader() { return this._parts.header; }
    get unverifiedPayload() { return this._parts.payload; }
    get isExpired() { return 'exp' in this._parts.payload && Math.floor(Date.now() / 1000) >= this._parts.payload.exp; }
    // -> true, or throws a JWTError
    verify({ expectedAcr = null, expectedTokenType = null } = {}) {
        const c = this.config;
        return verifyJwt({
            token: this.token, jwk: c.key || null, jwksUrl: c.jwksUrl || null, kid: this._parts.header.kid || null,
            expectedAudience: c.audience ?? null, expectedIssuer: c.issuer ?? null, expectedAcr, expectedTokenType,
            maximumAge: c.maximumAge ?? null,
        });
    }
    // The verified payload
    async payload() { await this.verify(); return this._parts.payload; }
}

module.exports = {
    JWT, verifyJwt, verifySignature, verifyClaims, verifyTemporalClaims, extractJwtParts, fetchJwk, getAlgorithm,
    JWTError, JWTExpiredError, JWTNotValidYetError, JWTMaximumAgeError, JWTIssuedInFutureError, JWTInvalidSignatureError,
    JWTInvalidFormatError, JWKNotFoundError, JWTMissingAudienceError, JWTInvalidAudienceError, JWTInvalidACRError,
    JWTInvalidIssuerError, JWTInvalidTokenTypeError,
};
