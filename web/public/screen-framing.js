// screen/1 framing for the browser (docs/home/SCREEN-PROTOCOL.md sections 1 to 3, 9). A port of
// link/screenproto.js to Uint8Array (no Buffer in a browser). The same rules, error words and
// vectors (docs/home/screen-vectors.json); tests: web/test/screen-framing.test.js. No I/O, no
// logging (N7). Loaded as a classic script (window.ScreenFraming) or as a CommonJS module.
(function () {
'use strict';

const MAX_FRAME = 32768;             // 1.2: a frame is at most 32 768 bytes
const MAX_BODY = MAX_FRAME - 5;      // 32 763
const PIECE_MAX = MAX_FRAME - 5 - 1; // 32 762: every non-last piece of a chunked frame
const MAX_PAYLOAD = 4194304;         // 4 MiB of encoded frame
const MAX_LOGICAL = 9 + MAX_PAYLOAD; // 4 194 313: a chunked frame's body
const MAX_TS = 9007199254740991;     // 2^53 - 1
const CODE_CHUNK = 0x30;
const MAX_CANDS = 32;                // candidate messages per sender per stream
const CODECS = ['avc1.42E01F', 'avc1.640028', 'vp8'];

const utf8 = new TextEncoder();
const utf8Len = (s) => utf8.encode(s).length;

class ScreenError extends Error {
    constructor(word) {
        super('screen/1: ' + word);
        this.name = 'ScreenError';
        this.word = word; // one of the words of SCREEN-PROTOCOL section 9
    }
}
const bad = (word) => new ScreenError(word);

// ---- bytes ----
const toBytes = (x) => (x instanceof Uint8Array ? x : new Uint8Array(x));
const u32 = (b, off) => ((b[off] << 24) >>> 0) + (b[off + 1] << 16) + (b[off + 2] << 8) + b[off + 3];
function concat(a, b) {
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
}
const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
const BOM = [0xef, 0xbb, 0xbf];

// ---- message table (section 2) ----
const RE_ID = /^[0-9a-z]{1,16}$/;
const RE_INT = /^-?(0|[1-9][0-9]*)$/;
const RE_TOKEN = /^[A-Za-z0-9_-]{22}$/;
const RE_OPT_TOKEN = /^([A-Za-z0-9_-]{22})?$/;
const int = (name, lo, hi) => ({ name, kind: 'int', lo, hi });
const bool = (name) => ({ name, kind: 'bool' });
const en = (name, values, cond) => ({ name, kind: 'enum', enum: values, cond });
const text = (name) => ({ name, kind: 'text' });
const data = (name) => ({ name, kind: 'data' });
const id = (name) => ({ name, kind: 'id' });
const token = (name) => ({ name, kind: 'token' });
const optToken = (name) => ({ name, kind: 'optToken' });
const codecs = (name) => ({ name, kind: 'codecs' });
const codecF = en('codec', CODECS);
const endedOnly = (o) => o.state === 'ended';
const POINTER = [int('x', 0, 8191), int('y', 0, 8191), int('buttons', 0, 31), int('wheel', -8, 8)];
const KEY = [int('keysym', 1, 4294967295), bool('down')];

// kind, code, name, froms, fields, binary, hello, ended
const SPECS = [
    { kind: 'session', code: 0x01, name: 'hello', froms: ['device'], hello: true, fields: [int('protocol', 1, 1), codecF, int('width', 1, 8192), int('height', 1, 8192), int('dpr', 100, 400), bool('pointer'), bool('keys'), bool('clipboard'), token('session')] },
    { kind: 'session', code: 0x10, name: 'video', froms: ['device'], binary: true },
    { kind: 'session', code: 0x11, name: 'state', froms: ['device'], fields: [en('state', ['waiting_permission', 'live', 'paused', 'ended']), en('reason', ['user_ended', 'left', 'swept', 'removed', 'revoked', 'time_limit', 'error', 'no_helper', 'denied', 'stale'], endedOnly)] },
    { kind: 'session', code: 0x12, name: 'clipboard', froms: ['device', 'viewer'], fields: [text('text')] },
    { kind: 'session', code: 0x13, name: 'path', froms: ['device', 'viewer'], fields: [en('op', ['direct_ready', 'use_direct', 'use_relay'])] },
    { kind: 'session', code: 0x14, name: 'ping', froms: ['device', 'viewer'], fields: [id('id')] },
    { kind: 'session', code: 0x15, name: 'pong', froms: ['device', 'viewer'], fields: [id('id')] },
    { kind: 'session', code: 0x16, name: 'stats', froms: ['device', 'viewer'], fields: [int('frames', 0, MAX_TS), int('dropped', 0, MAX_TS), int('bytes_relay', 0, MAX_TS), int('bytes_direct', 0, MAX_TS)] },
    { kind: 'session', code: 0x17, name: 'signal', froms: ['device', 'viewer'], fields: [en('kind', ['offer', 'answer', 'candidate']), data('data')] },
    { kind: 'session', code: 0x02, name: 'viewer_hello', froms: ['viewer'], hello: true, fields: [int('protocol', 1, 1), codecs('codecs'), optToken('session')] },
    { kind: 'session', code: 0x20, name: 'pointer', froms: ['viewer'], fields: POINTER },
    { kind: 'session', code: 0x21, name: 'key', froms: ['viewer'], fields: KEY },
    { kind: 'session', code: 0x22, name: 'want', froms: ['viewer'], fields: [int('max_width', 1, 8192), int('max_height', 1, 8192), bool('keyframe')] },
    { kind: 'session', code: CODE_CHUNK, name: 'chunk', froms: ['device'] },

    { kind: 'helper', code: 0x80, name: 'hello', froms: ['device'], hello: true, fields: [int('protocol', 1, 1)] },
    { kind: 'helper', code: 0x81, name: 'start', froms: ['device'], fields: [codecF, int('max_width', 1, 8192), int('max_height', 1, 8192), int('fps', 1, 60), int('bitrate_kbps', 100, 50000)] },
    { kind: 'helper', code: 0x82, name: 'keyframe', froms: ['device'], fields: [] },
    { kind: 'helper', code: 0x83, name: 'bitrate', froms: ['device'], fields: [int('bitrate_kbps', 100, 50000)] },
    { kind: 'helper', code: 0x84, name: 'pointer', froms: ['device'], fields: POINTER },
    { kind: 'helper', code: 0x85, name: 'key', froms: ['device'], fields: KEY },
    { kind: 'helper', code: 0x86, name: 'clipboard', froms: ['device'], fields: [text('text')] },
    { kind: 'helper', code: 0x87, name: 'stop', froms: ['device'], fields: [] },
    { kind: 'helper', code: 0x88, name: 'pause', froms: ['device'], fields: [] },
    { kind: 'helper', code: 0x89, name: 'resume', froms: ['device'], fields: [] },
    { kind: 'helper', code: 0x8A, name: 'credit', froms: ['device'], fields: [int('captures', 1, 60)] },
    { kind: 'helper', code: 0xA0, name: 'hello', froms: ['helper'], hello: true, fields: [int('protocol', 1, 1)] },
    { kind: 'helper', code: 0xA1, name: 'info', froms: ['helper'], fields: [codecF, int('width', 1, 8192), int('height', 1, 8192), int('dpr', 100, 400)] },
    { kind: 'helper', code: 0xA2, name: 'frame', froms: ['helper'], binary: true },
    { kind: 'helper', code: 0xA3, name: 'clipboard', froms: ['helper'], fields: [text('text')] },
    { kind: 'helper', code: 0xA4, name: 'state', froms: ['helper'], fields: [en('state', ['waiting_permission', 'live', 'paused'])] },
    { kind: 'helper', code: 0xA5, name: 'error', froms: ['helper'], ended: true, fields: [en('word', ['denied', 'no_capture', 'no_encoder', 'no_input', 'failed'])] },
    { kind: 'helper', code: 0xA6, name: 'credit_ok', froms: ['helper'], fields: [] },
    { kind: 'helper', code: CODE_CHUNK, name: 'chunk', froms: ['helper'] },
];

const BY_CODE = {};
for (const s of SPECS) (BY_CODE[s.kind] = BY_CODE[s.kind] || {})[s.code] = s;
const CHUNKABLE = { session: 0x10, helper: 0xA2 };
const tableKind = (k) => (k === 'direct' ? 'session' : k);
const specOf = (kind, from, name) => SPECS.find((s) => s.kind === tableKind(kind) && s.name === name && s.froms.includes(from));

// ---- body (1.3, 1.4) ----
const NON_SCALAR = Symbol('non-scalar');
const WS = ' \t\r\n';

// Reads the top-level members of one flat object of valid JSON: [key, kind, raw] per member
function topMembers(s) {
    const out = [];
    let i = 0;
    const ws = () => { while (i < s.length && WS.includes(s[i])) i++; };
    const str = () => {
        const start = i;
        i++;
        while (s[i] !== '"') i += s[i] === '\\' ? 2 : 1;
        i++;
        return s.slice(start, i);
    };
    const value = () => {
        const start = i;
        if (s[i] === '"') return ['string', str()];
        if (s[i] === '{' || s[i] === '[') {
            let depth = 0;
            do {
                if (s[i] === '"') { str(); continue; }
                if (s[i] === '{' || s[i] === '[') depth++;
                else if (s[i] === '}' || s[i] === ']') depth--;
                i++;
            } while (depth > 0);
            return ['nonscalar', s.slice(start, i)];
        }
        while (i < s.length && !',}]'.includes(s[i]) && !WS.includes(s[i])) i++;
        const raw = s.slice(start, i);
        return [raw === 'true' || raw === 'false' ? 'bool' : raw === 'null' ? 'null' : 'number', raw];
    };
    ws();
    i++; // {
    ws();
    if (s[i] === '}') return out;
    for (;;) {
        ws();
        const key = JSON.parse(str());
        ws();
        i++; // :
        ws();
        const [kind, raw] = value();
        out.push([key, kind, raw]);
        ws();
        if (s[i] !== ',') return out;
        i++;
    }
}

// The four JSON checks of 1.3: UTF-8, no byte order mark, valid JSON, no lone surrogate
function parseObject(body) {
    if (same(body.subarray(0, 3), BOM)) throw bad('bad_json');
    let s;
    let parsed;
    try {
        s = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(body);
        parsed = JSON.parse(s);
    } catch (e) {
        throw bad('bad_json');
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw bad('bad_json');
    const obj = Object.create(null);
    for (const [k, kind, raw] of topMembers(s)) {
        if (k in obj) throw bad('duplicate_field');
        if (kind === 'string') {
            const v = JSON.parse(raw);
            if (!v.isWellFormed() || !k.isWellFormed()) throw bad('bad_json');
            obj[k] = v;
        } else if (kind === 'number') obj[k] = { num: raw };
        else if (kind === 'bool') obj[k] = raw === 'true';
        else obj[k] = NON_SCALAR; // null, object, array: wrong_type
    }
    return obj;
}

function checkBody(spec, obj) {
    const known = new Map(spec.fields.map((f) => [f.name, f]));
    const active = (f) => !f.cond || f.cond(obj);
    for (const k of Object.keys(obj)) {
        const f = known.get(k);
        if (!f || !active(f)) throw bad('unknown_field');
    }
    for (const f of spec.fields) if (active(f) && !(f.name in obj)) throw bad('missing_field');
    for (const f of spec.fields) {
        if (!(f.name in obj)) continue;
        const v = obj[f.name];
        const ok = f.kind === 'int' ? (v !== null && typeof v === 'object' && typeof v.num === 'string' && RE_INT.test(v.num))
            : f.kind === 'bool' ? typeof v === 'boolean'
                : typeof v === 'string';
        if (!ok) throw bad('wrong_type');
    }
    for (const f of spec.fields) {
        if (!(f.name in obj)) continue;
        if (!valueOK(f, obj[f.name])) throw bad('value');
    }
}

function valueOK(f, v) {
    switch (f.kind) {
        case 'int': { const n = Number(v.num); return n >= f.lo && n <= f.hi; }
        case 'bool': return true;
        case 'enum': return f.enum.includes(v);
        case 'text': {
            const n = utf8Len(v);
            return n >= 1 && n <= 4096 && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(v);
        }
        case 'data': { const n = utf8Len(v); return n >= 1 && n <= 4096 && !v.includes('\u0000'); }
        case 'id': return RE_ID.test(v);
        case 'token': return RE_TOKEN.test(v);
        case 'optToken': return RE_OPT_TOKEN.test(v);
        case 'codecs': {
            const parts = v.split(',');
            if (parts.length < 1 || parts.length > 3) return false;
            const seen = new Set();
            for (const p of parts) {
                if (!CODECS.includes(p) || seen.has(p)) return false;
                seen.add(p);
            }
            return true;
        }
        default: return false;
    }
}

// 2.2 candidate: a candidate in the local network only (an mDNS name, or a private or link-local address)
const isIPv4 = (a) => {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(a);
    return !!m && m.slice(1).every((x) => Number(x) <= 255);
};
const isIPv6 = (a) => /^[0-9a-fA-F:.]+$/.test(a) && a.includes(':') && a.split(':').length <= 8;
function candidateOK(data) {
    if (!data.startsWith('candidate:')) return false;
    const fields = data.slice('candidate:'.length).trim().split(/[ \t\r\n]+/);
    if (fields.length < 5) return false;
    const addr = fields[4];
    if (addr.endsWith('.local') && addr.length > '.local'.length) return true;
    if (isIPv4(addr)) {
        const [a, b] = addr.split('.').map(Number);
        return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
    }
    if (isIPv6(addr)) {
        const first = parseInt(addr.split(':')[0] || '0', 16);
        return (first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80;
    }
    return false;
}

// The fields a caller sees: numbers as numbers
function fieldsOut(obj) {
    const out = {};
    for (const k of Object.keys(obj)) {
        const v = obj[k];
        out[k] = v !== null && typeof v === 'object' ? Number(v.num) : v;
    }
    return out;
}

// ---- framing (1.1) ----
function frame(code, body) {
    const b = new Uint8Array(5 + body.length);
    b[0] = code;
    b[1] = body.length >>> 24;
    b[2] = (body.length >>> 16) & 0xff;
    b[3] = (body.length >>> 8) & 0xff;
    b[4] = body.length & 0xff;
    b.set(body, 5);
    return b;
}

// ---- decoding (1.2, 1.4, 3) ----
class Decoder {
    constructor(kind, from) {
        this.kind = kind;
        this.from = from;
        this.hello = false;  // this sender's hello has been accepted
        this.ended = false;  // this sender has sent its last message
        this.state = '';     // the last state of the screen side
        this.cands = 0;      // candidate messages from this sender
        this.open = false;   // a chunked frame is open
        this.head = null;    // its first bytes, until its length is known
        this.whole = null;   // its frame, preallocated once its length is known
        this.filled = 0;     // bytes of whole so far
        this.need = -1;      // its frame length, once known
    }

    screenSide() {
        return this.kind === 'helper' ? this.from === 'helper' : this.from === 'device';
    }

    // One whole frame in. Returns the message it completes, null while a chunked frame is open, or
    // throws a ScreenError (the carrier is over after one).
    push(input) {
        const f = toBytes(input);
        if (f.length < 5) throw bad('bad_length');
        const code = f[0];
        const n = u32(f, 1);
        if (this.open && code !== CODE_CHUNK) throw bad('chunk_order');
        const tk = tableKind(this.kind);
        if (code === CODE_CHUNK) {
            if (!BY_CODE[tk][CODE_CHUNK].froms.includes(this.from)) throw bad('wrong_sender');
            if (n > MAX_BODY) throw bad('oversize');
            if (5 + n !== f.length) throw bad('bad_length');
            return this.chunk(f.subarray(5));
        }
        const s = (BY_CODE[tk] || {})[code];
        if (!s) throw bad('unknown_type');
        if (!s.froms.includes(this.from)) throw bad('wrong_sender');
        if (this.kind === 'direct' && s.name === 'signal') throw bad('wrong_carrier');
        if (n > MAX_BODY) throw bad('oversize');
        if (5 + n !== f.length) throw bad('bad_length');
        return this.complete(s, f.subarray(5));
    }

    // One chunk frame: its body is the flags byte and the piece (1.2). The logical frame is kept in
    // one buffer of its declared length, so nothing is copied twice.
    chunk(body) {
        if (body.length === 0) throw bad('bad_length');
        const flags = body[0];
        if (flags & ~1) throw bad('chunk_flags');
        const piece = body.subarray(1);
        if (piece.length === 0) throw bad('bad_length');
        const last = (flags & 1) === 1;
        this.open = true;
        if (this.need < 0) {
            this.head = this.head ? concat(this.head, piece) : new Uint8Array(piece);
            if (this.head.length >= 5) {
                if (this.head[0] !== CHUNKABLE[tableKind(this.kind)]) throw bad('chunk_type');
                const cn = u32(this.head, 1);
                if (cn > MAX_LOGICAL) throw bad('oversize');
                this.need = 5 + cn;
                this.whole = new Uint8Array(this.need);
                this.whole.set(this.head, 0);
                this.filled = this.head.length;
                this.head = null;
            }
        } else {
            if (this.filled + piece.length > this.need) throw bad('chunk_overflow');
            this.whole.set(piece, this.filled);
            this.filled += piece.length;
        }
        if (this.need >= 0 && this.filled > this.need) throw bad('chunk_overflow');
        if (!last) {
            if (piece.length !== PIECE_MAX) throw bad('chunk_size');
            return null;
        }
        if (this.need < 0 || this.filled !== this.need) throw bad('bad_length');
        const whole = this.whole;
        this.open = false;
        this.head = null;
        this.whole = null;
        this.need = -1;
        this.filled = 0;
        return this.complete(BY_CODE[tableKind(this.kind)][whole[0]], whole.subarray(5));
    }

    // SECTION 3.2 rule 1: the device may end its session before its hello (a session state `ended`)
    endsBeforeHello(s, obj) {
        return s.name === 'state' && tableKind(this.kind) === 'session' && this.from === 'device' && !!obj && obj.state === 'ended';
    }

    complete(s, body) {
        let msg;
        let obj = null;
        if (s.binary) {
            if (body.length < 10) throw bad('value');
            const flags = body[8];
            if (flags & ~1) throw bad('video_flags');
            const ts = new DataView(body.buffer, body.byteOffset, body.byteLength).getBigUint64(0);
            if (ts > BigInt(MAX_TS)) throw bad('timestamp');
            msg = { name: s.name, fields: { timestamp_us: Number(ts), key: (flags & 1) === 1 }, payload: body.subarray(9) };
        } else {
            obj = parseObject(body);
            checkBody(s, obj);
            msg = { name: s.name, fields: fieldsOut(obj) };
        }
        if (this.ended) throw bad('after_ended');
        if (s.hello) {
            if (this.hello) throw bad('second_hello');
            this.hello = true;
        } else if (!this.hello && !this.endsBeforeHello(s, obj)) {
            throw bad('before_hello');
        }
        if (s.name === 'clipboard' && this.screenSide() && this.state !== 'live') throw bad('not_live');
        if (s.name === 'signal') {
            const kind = obj.kind;
            if ((kind === 'offer' && this.from === 'device') || (kind === 'answer' && this.from === 'viewer')) throw bad('wrong_sender');
            if (kind === 'candidate') {
                if (!candidateOK(obj.data)) throw bad('value');
                this.cands++;
                if (this.cands > MAX_CANDS) throw bad('limit');
            }
        }
        if (s.name === 'state' && this.screenSide()) this.state = obj.state;
        if (s.ended || (s.name === 'state' && tableKind(this.kind) === 'session' && obj && obj.state === 'ended')) this.ended = true;
        return msg;
    }
}

// ---- the byte stream (1.1, 1.5) ----
// Reads frames from bytes. A violation (an oversize header) throws a ScreenError whose `frames`
// property holds the frames completed before it.
class Splitter {
    constructor() {
        this.hdr = new Uint8Array(5);
        this.hdrHave = 0;
        this.cur = null;
        this.have = 0;
        this.need = -1;
    }

    push(input) {
        const b = toBytes(input);
        const out = [];
        let off = 0;
        const fail = (word) => { const e = bad(word); e.frames = out; return e; };
        while (off < b.length) {
            if (this.need < 0) {
                const take = Math.min(5 - this.hdrHave, b.length - off);
                this.hdr.set(b.subarray(off, off + take), this.hdrHave);
                this.hdrHave += take;
                off += take;
                if (this.hdrHave < 5) break;
                const n = u32(this.hdr, 1);
                if (n > MAX_BODY) throw fail('oversize');
                this.need = 5 + n;
                this.cur = new Uint8Array(this.need);
                this.cur.set(this.hdr, 0);
                this.have = 5;
                this.hdrHave = 0;
            }
            const take = Math.min(this.need - this.have, b.length - off);
            this.cur.set(b.subarray(off, off + take), this.have);
            this.have += take;
            off += take;
            if (this.have === this.need) {
                out.push(this.cur);
                this.cur = null;
                this.need = -1;
                this.have = 0;
            }
        }
        return out;
    }
}

// ---- encoding ----
// Canonical JSON for writing: keys in byte order (any order is accepted when reading)
const canon = (fields) => JSON.stringify(Object.fromEntries(Object.keys(fields).sort().map((k) => [k, fields[k]])));

// A JSON message as one frame (bytes)
function encode(kind, from, name, fields) {
    const s = specOf(kind, from, name);
    if (!s || s.binary || name === 'chunk') throw bad('wrong_sender');
    const body = utf8.encode(canon(fields));
    if (body.length > MAX_BODY) throw bad('oversize');
    return frame(s.code, body);
}

// One video or frame message: one frame if it fits in 32 768 bytes, else the chunks of 1.2
function encodeMedia(kind, from, name, ts, key, payload) {
    const s = specOf(kind, from, name);
    if (!s || !s.binary) throw bad('wrong_sender');
    if (!(ts <= MAX_TS) || payload.length < 1 || payload.length > MAX_PAYLOAD) throw bad('value');
    const body = new Uint8Array(9 + payload.length);
    new DataView(body.buffer).setBigUint64(0, BigInt(ts));
    body[8] = key ? 1 : 0;
    body.set(payload, 9);
    const logical = frame(s.code, body);
    if (logical.length <= MAX_FRAME) return [logical];
    const out = [];
    for (let off = 0; off < logical.length; off += PIECE_MAX) {
        const end = Math.min(off + PIECE_MAX, logical.length);
        const flag = end === logical.length ? 1 : 0;
        out.push(frame(CODE_CHUNK, concat(Uint8Array.of(flag), logical.subarray(off, end))));
    }
    return out;
}

const api = {
    Decoder, Splitter, ScreenError, encode, encodeMedia, CODECS,
    MAX_FRAME, MAX_BODY, PIECE_MAX, MAX_PAYLOAD, MAX_LOGICAL, MAX_TS,
};
if (typeof module !== 'undefined' && module.exports) module.exports = api;
else (typeof window !== 'undefined' ? window : globalThis).ScreenFraming = api;
})();
