// Problem reports from the apps (owner, 2026-12-20; docs/monitoring/device-reports.md). The
// Android app and the connector sign in with the device's own key (the session of
// web/device-asks.js) and send a small report. device-reports.schema.json is the whole contract:
// every value is a fixed word, a release of the list, a number in a range or a counter's step, so
// nothing a person typed, copied or showed,
// no address, path or key can pass; anything else is refused whole, never cut. Limits: requests
// per address before sign-in and before the body is read; events per device. Errors go to
// GlitchTip (project abrdesk-devices); every event taken is one log line (stdout, Loki), never a
// database row. Without a destination the reports are taken and dropped: only a counter.
const express = require('express');
const SCHEMA = require('./device-reports.schema.json');

const MAX_EVENTS_PER_HOUR = 60;
const MAX_REQUESTS_PER_ADDRESS = 600; // many devices may share one address (NAT)
const HOUR = 3600_000;

// a release of the list, or one of its candidates (-rc, -beta, -alpha and 1 to 99)
const RELEASES = new Set(SCHEMA.top.version.release);
const releaseOk = (v) => { const m = /^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})(?:-(?:rc|beta|alpha)([1-9][0-9]?))?$/.exec(v); return !!m && RELEASES.has(m[1]); };
const BUCKETS = new Set(SCHEMA.buckets);
const ENUMS = {};
for (const part of [SCHEMA.top, SCHEMA.event]) for (const [k, r] of Object.entries(part)) if (r.enum) ENUMS[k] = new Set(r.enum);
const COUNTERS = new Set(SCHEMA.event.n.counters);

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

// One field by its rule; ctx: the whole event (for of_code) and now
function fieldOk(k, rule, v, ctx) {
    if (rule.enum) return typeof v === 'string' && ENUMS[k].has(v);
    if (rule.release) return typeof v === 'string' && releaseOk(v);
    if (rule.int) return Number.isSafeInteger(v) && v >= rule.int[0] && v <= rule.int[1];
    if (rule.time) return Number.isSafeInteger(v) && v % 60_000 === 0 && Math.abs(ctx.now - v) <= SCHEMA.max_age_ms;
    if (rule.of_code) return typeof v === 'string' && SCHEMA.kinds[ctx.e.code] === v;
    if (rule.counters) return isObj(v) && Object.keys(v).every((c) => COUNTERS.has(c) && BUCKETS.has(v[c]));
    if (rule.events) return Array.isArray(v) && v.length >= 1 && v.length <= SCHEMA.max_events && v.every((e) => objOk(e, SCHEMA.event, { ...ctx, e }));
    return false;
}

// Only the schema's keys, each present unless optional, each by its rule
function objOk(o, part, ctx) {
    if (!isObj(o) || !Object.keys(o).every((k) => own(part, k))) return false;
    return Object.entries(part).every(([k, rule]) => (own(o, k) && o[k] !== undefined ? fieldOk(k, rule, o[k], ctx) : !!rule.optional));
}

// -> { ok: true, report } or { ok: false }
function checkReport(b, now = Date.now()) {
    return objOk(b, SCHEMA.top, { now }) ? { ok: true, report: b } : { ok: false };
}

// At most `limit` in an hour per key; left() looks without taking
class Hourly {
    constructor(limit, now, max = 20000) { Object.assign(this, { limit, now, max }); this.by = new Map(); }
    // a key with nothing in the last hour is not kept: looking at a key (a refused device) adds nothing
    seen(key) {
        const since = this.now() - HOUR; const s = (this.by.get(key) || []).filter((x) => x > since);
        if (s.length) this.by.set(key, s); else this.by.delete(key);
        return s;
    }
    left(key) { return Math.max(0, this.limit - this.seen(key).length); }
    take(key, n = 1) {
        const s = this.seen(key); const k = Math.max(0, Math.min(n, this.limit - s.length)); const t = this.now();
        for (let i = 0; i < k; i++) s.push(t);
        if (k && !this.by.has(key)) this.by.set(key, s);
        while (this.by.size > this.max) this.by.delete(this.by.keys().next().value);
        return k;
    }
}

// who(req) -> the device id of a signed-in device, or null; sink: a GlitchTip reporter
// (web/errors.js); log: one line per event taken (stdout only); count(result): a counter;
// addressOf(req): the client's address -> handlers for POST
function createReportIntake({ who, sink, addressOf, log = (e) => console.log(JSON.stringify(e)), count = () => {}, now = Date.now }) {
    const byAddress = new Hourly(MAX_REQUESTS_PER_ADDRESS, now);
    const byDevice = new Hourly(MAX_EVENTS_PER_HOUR, now);
    // before the body is read: the address, the sign-in, the device's quota
    const gate = (req, res, next) => {
        if (!byAddress.take(addressOf(req))) { count('address_limited'); return res.status(429).json({ error: 'too_many_requests' }); }
        const device = who(req);
        if (!device) return res.status(401).json({ error: 'unauthorized' });
        if (!byDevice.left(device)) { count('rate_limited'); return res.status(429).json({ error: 'too_many_requests' }); }
        req.reportDevice = device;
        next();
    };
    const parse = express.json({ limit: '4kb' });
    const parsed = (req, res, next) => parse(req, res, (err) => {
        if (err) return res.status(err.status === 413 ? 413 : 400).json({ error: err.status === 413 ? 'too_large' : 'malformed' });
        next();
    });
    const handler = (req, res) => {
        const device = req.reportDevice;
        const c = checkReport(req.body, now());
        if (!c.ok) return res.status(400).json({ error: 'malformed' });
        const r = c.report;
        if (!sink.enabled) { count('no_dsn'); return res.status(204).end(); }
        const taken = byDevice.take(device, r.events.length);
        if (taken < r.events.length) count('rate_limited');
        for (const e of r.events.slice(0, taken)) {
            count('taken');
            log({ event: 'device.report', device, app: r.app, version: r.version, os: r.os, api: r.api, brand: r.brand, kind: e.kind, code: e.code, cause: e.cause, ...(e.n || {}) });
            if (e.kind === 'error') {
                sink.capture(new Error(e.code), {
                    level: 'warning', release: `${r.app}@${r.version}`,
                    tags: { source: 'device', app: r.app, device, code: e.code, cause: e.cause, os: r.os, brand: r.brand, api: r.api === undefined ? undefined : String(r.api) },
                    extra: e.n,
                });
            }
        }
        if (taken === 0) return res.status(429).json({ error: 'too_many_requests' });
        res.status(204).end();
    };
    return [gate, parsed, handler];
}

module.exports = { checkReport, createReportIntake, Hourly, SCHEMA, MAX_EVENTS_PER_HOUR, MAX_REQUESTS_PER_ADDRESS };
