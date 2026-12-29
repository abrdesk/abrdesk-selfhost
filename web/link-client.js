// The gateway's client of link's internal API (docs/home/PROTOCOL.md 7; plan
// docs/PLAN-home-computer.md 4.3, 4.4), like ipg-client.js. Tests replace it with
// test/link-fake.js, or run it against a real link (test/home-i5.test.js).
//
// The gateway has already checked that the user may act; link checks only what it owns.
// Every call: the bearer token, the request id in the body (where PROTOCOL has it) and in
// `x-request-id` (so link's own request line carries the same id: plan 6), no redirects, a
// short timeout (openStream: 15 s, because link may wait 10 s for the computer: 7.3).
// Every id is checked before it is sent, and every answer is checked before it is used: a
// field that is missing, extra or of the wrong form is an error (LinkError 'bad_answer'),
// never passed on. Nothing here logs the token, a body or an answer.
const DEVICE_ID_RE = /^d_[A-Za-z0-9_-]{21}[AQgw]$/;   // PROTOCOL 2.1
const ENROLMENT_ID_RE = /^e_[A-Za-z0-9_-]{21}[AQgw]$/;
const STREAM_ID_RE = /^s_[A-Za-z0-9_-]{21}[AQgw]$/;
const TICKET_RE = /^t_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const REQUEST_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const CODE_RE = /^[0-9A-HJKMNP-TV-Z]{3}-[0-9A-HJKMNP-TV-Z]{3}-[0-9A-HJKMNP-TV-Z]{3}$/;   // 2.2, shown form
const FINGERPRINT_RE = /^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/;                 // 2.3
const SEMVER_RE = /^\d{1,9}\.\d{1,9}\.\d{1,9}$/;
const OS_RE = /^(windows|linux|macos|android)(?: .+)?$/;   // PROTOCOL 2.4; android: A1
const PASSWORD_RE = /^[\x20-\x7E]{1,64}$/;                                              // 5.5
const CAP_RE = /^[a-z][a-z0-9]{0,15}\/[0-9]{1,3}$/;                                     // 7.1: screen/1
const RDP_USER_RE = /^[a-z][a-z0-9]{0,31}$/;                                            // 5.5, C7
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
// 2.4: no control characters, no bidi controls
const REFUSED_CHARS = /[\u0000-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069]/;
// Characters that show nothing (zero-width, soft hyphen, joiners, BOM, fillers): taken out of
// what a computer says about itself before the panel shows it (D4 minor: look-alike names)
const INVISIBLE = /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u2028-\u202F\u205F-\u2064\u206A-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0]/;
const INVISIBLE_ALL = new RegExp(INVISIBLE.source, 'g');
const visible = (v) => String(v).replace(INVISIBLE_ALL, '');
// link's token rule (PROTOCOL 8): 32+ characters, printable ASCII, no space
const LINK_TOKEN_RE = /^[\x21-\x7e]{32,}$/;
const STATES = new Set(['created', 'claimed', 'confirmed', 'approved', 'refused', 'expired', 'cancelled']);
const MAX_ANSWER = 256 * 1024;

const SHORT_MS = 5000;
const STREAM_MS = 15000;

class LinkError extends Error {
    // status: link's HTTP status (0: no answer); code: link's error word, or 'bad_answer',
    // 'timeout', 'unreachable'; state: the enrolment's state on 409 wrong_state
    constructor(message, { status = 0, code = null, state = null } = {}) {
        super(message);
        Object.assign(this, { status, code, state });
    }
}

const isText = (v) => typeof v === 'string' && [...v].length >= 1 && [...v].length <= 64 && !REFUSED_CHARS.test(v);
const isInt = (v, min, max) => Number.isInteger(v) && v >= min && v <= max;
function badAnswer(what) { return new LinkError(`link answered badly: ${what}`, { status: 502, code: 'bad_answer' }); }
// Exactly these keys (optional ones may be missing), else bad_answer
function keysOnly(o, required, optional = []) {
    if (!o || typeof o !== 'object' || Array.isArray(o)) throw badAnswer('not an object');
    for (const k of required) if (!(k in o)) throw badAnswer('missing ' + k);
    for (const k of Object.keys(o)) if (!required.includes(k) && !optional.includes(k)) throw badAnswer('unexpected ' + k);
    return o;
}
function need(ok, what) { if (!ok) throw badAnswer(what); }

function checkId(re, v, what) {
    if (!re.test(String(v || ''))) throw new Error('bad ' + what);
    return v;
}

// One device as link describes it (7.2)
const DEVICE_KEYS = ['device_id', 'user_id', 'online', 'paused', 'screen', 'version', 'update_needed', 'last_seen_s_ago', 'replaced_recently'];
function checkDevice(d) {
    keysOnly(d, DEVICE_KEYS);
    need(DEVICE_ID_RE.test(d.device_id), 'device_id');
    need(typeof d.user_id === 'string' && d.user_id.length >= 1 && d.user_id.length <= 256, 'user_id');
    need(typeof d.online === 'boolean' && typeof d.paused === 'boolean' && typeof d.update_needed === 'boolean' && typeof d.replaced_recently === 'boolean', 'flags');
    need(d.screen === null || d.screen === 'up' || d.screen === 'down', 'screen');
    need(typeof d.version === 'string' && SEMVER_RE.test(d.version), 'version');
    need(d.last_seen_s_ago === null || isInt(d.last_seen_s_ago, 0, 1e10), 'last_seen_s_ago');
    return d;
}

class LinkClient {
    constructor({ url, token, fetchImpl = (...a) => fetch(...a), timeoutMs = SHORT_MS, streamTimeoutMs = STREAM_MS }) {
        if (!url) throw new Error('LINK_API_URL is needed');
        if (!LINK_TOKEN_RE.test(token || '')) throw new Error('LINK_API_TOKEN must be 32+ printable characters without spaces');
        Object.assign(this, { url: url.replace(/\/+$/, ''), token, fetchImpl, timeoutMs, streamTimeoutMs });
    }

    // -> { status, json }. Throws LinkError for a non-2xx answer, a timeout or no answer.
    async call(method, path, { body, requestId, timeoutMs = this.timeoutMs } = {}) {
        checkId(REQUEST_ID_RE, requestId, 'request id');
        // the same id in x-request-id and in the body's request_id: link (L6) refuses a call
        // whose two differ
        let r;
        try {
            r = await this.fetchImpl(this.url + '/internal/v1' + path, {
                method, signal: AbortSignal.timeout(timeoutMs), redirect: 'error',
                headers: { authorization: 'Bearer ' + this.token, 'x-request-id': requestId, ...(body ? { 'content-type': 'application/json' } : {}) },
                body: body ? JSON.stringify(body) : undefined,
            });
        } catch (e) {
            const timeout = e && (e.name === 'TimeoutError' || e.name === 'AbortError');
            throw new LinkError(timeout ? 'link did not answer in time' : 'link is unreachable', { code: timeout ? 'timeout' : 'unreachable' });
        }
        const text = await r.text().catch(() => '');
        if (text.length > MAX_ANSWER) throw badAnswer('too long');
        let json = null;
        try { json = text ? JSON.parse(text) : null; } catch (e) { /* not JSON */ }
        if (!r.ok) {
            const code = json && typeof json.error === 'string' ? json.error.slice(0, 40) : null;
            const state = json && typeof json.state === 'string' && STATES.has(json.state) ? json.state : null;
            throw new LinkError(`link answered ${r.status}${code ? ': ' + code : ''}`, { status: r.status, code, state });
        }
        return { status: r.status, json };
    }

    // ---- enrolments (7.1) ------------------------------------------------------------------

    // account: already masked (m•••@gmail.com); workspace: its name, 1-64 characters (2.4)
    async createEnrolment({ userId, workspaceId, account, workspace }, { requestId } = {}) {
        // link keeps both at most 128 characters (link store)
        if (typeof userId !== 'string' || !userId || userId.length > 128) throw new Error('bad user id');
        if (typeof workspaceId !== 'string' || !workspaceId || workspaceId.length > 128) throw new Error('bad workspace id');
        if (!isText(account) || !isText(workspace)) throw new Error('bad account or workspace text');
        const { status, json } = await this.call('POST', '/enrolments', { requestId, body: { user_id: userId, workspace_id: workspaceId, account, workspace, request_id: requestId } });
        need(status === 201, 'status ' + status);
        keysOnly(json, ['enrolment_id', 'code', 'expires_in']);
        need(ENROLMENT_ID_RE.test(json.enrolment_id), 'enrolment_id');
        need(CODE_RE.test(json.code), 'code');
        need(isInt(json.expires_in, 0, 600), 'expires_in');
        return json;
    }

    // -> { state, expires_in, hostname?, os?, version?, fingerprint?, device_id? }, or null when
    // link no longer knows it (a final record is answered for 15 minutes only: 4.1)
    async getEnrolment(enrolmentId, { requestId } = {}) {
        checkId(ENROLMENT_ID_RE, enrolmentId, 'enrolment id');
        let json;
        try { ({ json } = await this.call('GET', `/enrolments/${enrolmentId}`, { requestId })); }
        catch (e) { if (e.status === 404 && e.code === 'not_found') return null; throw e; }
        keysOnly(json, ['state', 'expires_in'], ['hostname', 'os', 'version', 'fingerprint', 'device_id']);
        need(STATES.has(json.state), 'state');
        need(isInt(json.expires_in, 0, 600), 'expires_in');
        // hostname, os, version and fingerprint come together, once the computer said yes
        const about = ['hostname', 'os', 'version', 'fingerprint'].filter((k) => k in json);
        need(about.length === 0 || about.length === 4, 'computer fields');
        need(about.length === 0 || ['confirmed', 'approved', 'refused', 'expired'].includes(json.state), 'computer fields before confirm');
        need(about.length === 4 || !['confirmed', 'approved'].includes(json.state), 'computer fields missing');
        if (about.length) {
            // control and bidi characters refuse the answer (2.4); characters that show
            // nothing are then taken out, and something visible must be left
            need(isText(json.hostname) && isText(json.os), 'hostname or os');
            json.hostname = visible(json.hostname).trim();
            json.os = visible(json.os);
            need(isText(json.hostname), 'hostname');
            need(isText(json.os) && OS_RE.test(json.os), 'os');
            need(isText(json.version) && SEMVER_RE.test(json.version), 'version');
            need(FINGERPRINT_RE.test(json.fingerprint), 'fingerprint');
        }
        need(json.state === 'approved' ? DEVICE_ID_RE.test(json.device_id || '') : !('device_id' in json), 'device_id');
        return json;
    }

    async approveEnrolment(enrolmentId, { userId, requestId } = {}) {
        checkId(ENROLMENT_ID_RE, enrolmentId, 'enrolment id');
        const { status, json } = await this.call('POST', `/enrolments/${enrolmentId}/approve`, { requestId, body: { user_id: String(userId || ''), request_id: requestId } });
        need(status === 201, 'status ' + status);
        keysOnly(json, ['device_id', 'fingerprint']);
        need(DEVICE_ID_RE.test(json.device_id), 'device_id');
        need(FINGERPRINT_RE.test(json.fingerprint), 'fingerprint');
        return json;
    }

    async refuseEnrolment(enrolmentId, { userId, requestId } = {}) {
        checkId(ENROLMENT_ID_RE, enrolmentId, 'enrolment id');
        const { json } = await this.call('POST', `/enrolments/${enrolmentId}/refuse`, { requestId, body: { user_id: String(userId || ''), request_id: requestId } });
        keysOnly(json, ['state']);
        need(json.state === 'refused', 'state');
        return json;
    }

    // The user closed "Add my computer" (7.1): only from created or claimed
    async dropEnrolment(enrolmentId, { userId, requestId } = {}) {
        checkId(ENROLMENT_ID_RE, enrolmentId, 'enrolment id');
        const { json } = await this.call('POST', `/enrolments/${enrolmentId}/drop`, { requestId, body: { user_id: String(userId || ''), request_id: requestId } });
        keysOnly(json, ['state']);
        need(json.state === 'expired', 'state');
        return json;
    }

    // ---- browser link (4.4): the computer asked first ----------------------------------------

    // The computer waiting with this token (the address it opened: /link?t=TOKEN), or null when the
    // token does not work (404). The token is never logged.
    async lookupLinkRequest(token, { userId, requestId } = {}) {
        if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(token)) return null;
        if (typeof userId !== 'string' || !userId || userId.length > 128) throw new Error('bad user id');
        let json;
        try { ({ json } = await this.call('POST', '/link-requests/lookup', { requestId, body: { token, user_id: userId, request_id: requestId } })); }
        catch (e) { if (e instanceof LinkError && e.status === 404) return null; throw e; }
        keysOnly(json, ['enrolment_id', 'code', 'hostname', 'os', 'version', 'fingerprint', 'expires_in']);
        need(ENROLMENT_ID_RE.test(json.enrolment_id), 'enrolment_id');
        need(typeof json.code === 'string' && /^[2-9A-HJKMNP-TV-Z]{3}-[2-9A-HJKMNP-TV-Z]{3}$/.test(json.code), 'code');
        need(isText(json.hostname) && isText(json.os) && OS_RE.test(json.os), 'hostname/os');
        need(typeof json.version === 'string' && SEMVER_RE.test(json.version), 'version');
        need(FINGERPRINT_RE.test(json.fingerprint), 'fingerprint');
        need(isInt(json.expires_in, 0, 900), 'expires_in');
        return { ...json, hostname: visible(json.hostname), os: visible(json.os) };
    }

    // account: masked; workspace: its name (2.4). The device gets the computer's own key.
    async approveLinkRequest(enrolmentId, { userId, workspaceId, account, workspace, requestId } = {}) {
        checkId(ENROLMENT_ID_RE, enrolmentId, 'enrolment id');
        if (typeof userId !== 'string' || !userId || userId.length > 128) throw new Error('bad user id');
        if (typeof workspaceId !== 'string' || !workspaceId || workspaceId.length > 128) throw new Error('bad workspace id');
        const { status, json } = await this.call('POST', `/link-requests/${enrolmentId}/approve`, { requestId, body: { user_id: userId, workspace_id: workspaceId, account, workspace, request_id: requestId } });
        need(status === 201, 'status ' + status);
        keysOnly(json, ['device_id', 'fingerprint']);
        need(DEVICE_ID_RE.test(json.device_id), 'device_id');
        need(FINGERPRINT_RE.test(json.fingerprint), 'fingerprint');
        return json;
    }

    async refuseLinkRequest(enrolmentId, { userId, requestId } = {}) {
        checkId(ENROLMENT_ID_RE, enrolmentId, 'enrolment id');
        const { json } = await this.call('POST', `/link-requests/${enrolmentId}/refuse`, { requestId, body: { user_id: String(userId || ''), request_id: requestId } });
        keysOnly(json, ['state']);
        need(json.state === 'refused', 'state');
        return json;
    }

    // ---- devices (7.2) ---------------------------------------------------------------------

    // Every device of a workspace that is not revoked (the caller keeps only its user's own)
    async listDevices(workspaceId, { requestId } = {}) {
        if (typeof workspaceId !== 'string' || !workspaceId || workspaceId.length > 256) throw new Error('bad workspace id');
        const { json } = await this.call('GET', `/devices?workspace_id=${encodeURIComponent(workspaceId)}`, { requestId });
        need(Array.isArray(json) && json.length <= 1000, 'not a list');
        return json.map(checkDevice);
    }

    // One device, or null when link does not know it or it is revoked
    async getDevice(deviceId, { requestId } = {}) {
        checkId(DEVICE_ID_RE, deviceId, 'device id');
        try { return checkDevice((await this.call('GET', `/devices/${deviceId}`, { requestId })).json); }
        catch (e) { if (e.status === 404 && e.code === 'not_found') return null; throw e; }
    }

    // Bytes through its streams per UTC day, the last 92 days, oldest first (PROTOCOL 7.2, L6;
    // also for a revoked device). null for a device link does not know.
    async getTraffic(deviceId, { requestId } = {}) {
        checkId(DEVICE_ID_RE, deviceId, 'device id');
        let json;
        try { ({ json } = await this.call('GET', `/devices/${deviceId}/traffic`, { requestId })); }
        catch (e) { if (e.status === 404 && e.code === 'not_found') return null; throw e; }
        keysOnly(json, ['device_id', 'days']);
        need(json.device_id === deviceId, 'device_id');
        need(Array.isArray(json.days) && json.days.length <= 93, 'days');
        for (const d of json.days) {
            keysOnly(d, ['day', 'bytes_from_device', 'bytes_to_device']);
            need(/^\d{4}-\d{2}-\d{2}$/.test(d.day), 'day');
            need(isInt(d.bytes_from_device, 0, Number.MAX_SAFE_INTEGER) && isInt(d.bytes_to_device, 0, Number.MAX_SAFE_INTEGER), 'bytes');
        }
        return json;
    }

    // Revoke a device (PROTOCOL 7.2): 204, also when it is already revoked or unknown
    // (idempotent), so a retry is always safe. link closes its control channel and streams
    // within 2 s (I5).
    async revokeDevice(deviceId, { requestId } = {}) {
        if (!DEVICE_ID_RE.test(String(deviceId || ''))) throw new Error('bad device id');
        if (!REQUEST_ID_RE.test(String(requestId || ''))) throw new Error('bad request id');
        const { status } = await this.call('DELETE', `/devices/${deviceId}`, { requestId, body: { request_id: requestId } });
        need(status === 204, 'status ' + status);
    }

    // A computer asks to be removed (PROTOCOL 7.2 unlink-check): link checks the device's own
    // signature (3.1 purpose `unlink`) and says whose device it is; it revokes nothing.
    // -> { device_id, user_id, workspace_id, revoked }, or null when link refuses the signature
    // (401). The nonce and signature are never logged (I12).
    async checkUnlink(deviceId, { nonce, sig, requestId } = {}, kind = 'unlink') {
        checkId(DEVICE_ID_RE, deviceId, 'device id');
        if (typeof nonce !== 'string' || typeof sig !== 'string') throw new Error('bad nonce or signature');
        let status, json;
        try { ({ status, json } = await this.call('POST', `/devices/${deviceId}/${kind}-check`, { requestId, body: { nonce, sig, request_id: requestId } })); }
        catch (e) { if (e.status === 401 && e.code === 'unauthorized') return null; throw e; }
        need(status === 200, 'status ' + status);
        keysOnly(json, ['device_id', 'user_id', 'workspace_id', 'revoked']);
        need(json.device_id === deviceId, 'device_id');
        need(typeof json.user_id === 'string' && json.user_id.length >= 1 && json.user_id.length <= 256, 'user_id');
        need(typeof json.workspace_id === 'string' && json.workspace_id.length >= 1 && json.workspace_id.length <= 256, 'workspace_id');
        need(typeof json.revoked === 'boolean', 'revoked');
        return json;
    }

    // The Android app signs in to the gateway (session-check, purpose `session`): the same answer
    async checkSession(deviceId, auth = {}) { return this.checkUnlink(deviceId, auth, 'session'); }

    // ---- streams (7.3; task G3 calls it) -----------------------------------------------------

    // -> { stream_id, ticket, host, port, screen_password, protocol, screen_username? }.
    // protocol is vnc or rdp (C7: GNOME Remote Desktop speaks RDP); a link from before C7
    // sends none, which is vnc. The answer holds the ticket, the screen password and the RDP
    // user name: the caller keeps them in memory only and never logs them (I12).
    // 409 errors carry link's word (offline, paused, screen_down, busy, revoked, timeout, traffic_cap).
    async openStream(deviceId, { requestId } = {}) {
        checkId(DEVICE_ID_RE, deviceId, 'device id');
        const { status, json } = await this.call('POST', '/streams', { requestId, timeoutMs: this.streamTimeoutMs, body: { device_id: deviceId, request_id: requestId } });
        need(status === 201, 'status ' + status);
        keysOnly(json, ['stream_id', 'ticket', 'host', 'port', 'screen_password'], ['protocol', 'screen_username']);
        if (json.protocol === undefined) json.protocol = 'vnc';
        need(json.protocol === 'vnc' || json.protocol === 'rdp', 'protocol');
        need(json.protocol === 'rdp' ? typeof json.screen_username === 'string' && RDP_USER_RE.test(json.screen_username) : json.screen_username === undefined, 'screen_username');
        need(STREAM_ID_RE.test(json.stream_id), 'stream_id');
        need(TICKET_RE.test(json.ticket), 'ticket');
        need(IPV4_RE.test(json.host), 'host');
        need(isInt(json.port, 1, 65535), 'port');
        need(typeof json.screen_password === 'string' && PASSWORD_RE.test(json.screen_password), 'screen_password');
        return json;
    }

    // ---- media streams (SCREEN-PROTOCOL 7.7, 7.9, 7.1; task R3) ---------------------------

    // A viewer's stream to a computer that can do screen/1: -> { stream_id, ticket, lease_s }.
    // The ticket goes on the media pass-through line (7.5) and is never logged (I12).
    async openMediaStream(deviceId, { requestId } = {}) {
        checkId(DEVICE_ID_RE, deviceId, 'device id');
        const { status, json } = await this.call('POST', '/media-streams', { requestId, timeoutMs: this.streamTimeoutMs, body: { device_id: deviceId, request_id: requestId } });
        need(status === 201, 'status ' + status);
        keysOnly(json, ['stream_id', 'ticket', 'lease_s']);
        need(STREAM_ID_RE.test(json.stream_id), 'stream_id');
        need(TICKET_RE.test(json.ticket), 'ticket');
        need(isInt(json.lease_s, 1, 600), 'lease_s');
        return json;
    }

    // One operation on a computer's shared folder (F1 2.4): -> { stream_id, ticket }. 409 with
    // link's word (unsupported, files_off, no_session, offline, busy, ...) when it cannot open.
    // The ticket goes on the files pass-through line and is never logged.
    async openFilesStream(deviceId, { requestId } = {}) {
        checkId(DEVICE_ID_RE, deviceId, 'device id');
        const { status, json } = await this.call('POST', '/files-streams', { requestId, timeoutMs: this.streamTimeoutMs, body: { device_id: deviceId, request_id: requestId } });
        need(status === 201, 'status ' + status);
        keysOnly(json, ['stream_id', 'ticket']);
        need(STREAM_ID_RE.test(json.stream_id), 'stream_id');
        need(TICKET_RE.test(json.ticket), 'ticket');
        return json;
    }

    // -> true: the lease runs again (204). false: link does not know the stream (404 not_found).
    async refreshMediaLease(streamId, { requestId } = {}) {
        checkId(STREAM_ID_RE, streamId, 'stream id');
        try {
            const { status } = await this.call('POST', `/media-streams/${streamId}/lease`, { requestId, body: { request_id: requestId } });
            need(status === 204, 'status ' + status);
            return true;
        } catch (e) { if (e.status === 404 && e.code === 'not_found') return false; throw e; }
    }

    // Ends a media stream at link (204; also for a stream link does not know: idempotent)
    // GET /media-streams/{id} (internal): 'live', or 'held' while link keeps the session for a rejoin
    // after the device's path went silent (7.7). null: link does not know the stream.
    async mediaStreamState(streamId, { requestId } = {}) {
        checkId(STREAM_ID_RE, streamId, 'stream id');
        try {
            const { json } = await this.call('GET', `/media-streams/${streamId}`, { requestId });
            return json && typeof json.state === 'string' ? json.state : null;
        } catch (e) { if (e.status === 404 && e.code === 'not_found') return null; throw e; }
    }

    async endMediaStream(streamId, { requestId } = {}) {
        checkId(STREAM_ID_RE, streamId, 'stream id');
        const { status } = await this.call('DELETE', `/media-streams/${streamId}`, { requestId, body: { request_id: requestId } });
        need(status === 204, 'status ' + status);
    }

    // What a computer can do (7.1): e.g. ['screen/1']. [] for a computer link does not know
    // (404) and for an old one that announces nothing.
    async deviceCaps(deviceId, { requestId } = {}) {
        checkId(DEVICE_ID_RE, deviceId, 'device id');
        let json;
        try { ({ json } = await this.call('GET', `/devices/${deviceId}/caps`, { requestId })); }
        catch (e) { if (e.status === 404 && e.code === 'not_found') return []; throw e; }
        keysOnly(json, ['caps']);
        need(Array.isArray(json.caps) && json.caps.length <= 16 && json.caps.every((c) => typeof c === 'string' && CAP_RE.test(c)), 'caps');
        return json.caps;
    }
}

// The gateway's configuration of link is checked in home.js homeConfig (D4 S-7)
module.exports = { LinkClient, LinkError, DEVICE_ID_RE, ENROLMENT_ID_RE, REQUEST_ID_RE, FINGERPRINT_RE, LINK_TOKEN_RE, INVISIBLE, isText };
