// Errors to GlitchTip (sentry.example.com, project abrdesk; owner 2026-11-03), with no
// outside library: Sentry's store API takes one JSON event per error. GlitchTip groups
// them and its "new errors to chat" alert sends new ones to Telegram and Bale through the
// shared relay (deploy/monitoring/README.md).
// Never sent: anything whose key looks secret (tokens, cookies, passwords, proxies, keys),
// request bodies, e-mail addresses. Long text is cut. The same error goes at most once
// per 5 minutes, so a broken loop cannot flood GlitchTip or the chat.
const crypto = require('crypto');

const SECRET_KEY = /token|secret|password|passwd|cookie|authorization|auth|proxy|dsn|key|email/i;
const MAX_TEXT = 500;

function parseDsn(dsn) {
    const m = /^(https?):\/\/([^@/]+)@([^/]+)\/(\d+)$/.exec(String(dsn || '').trim());
    return m ? { url: `${m[1]}://${m[3]}/api/${m[4]}/store/`, key: m[2] } : null;
}

const cut = (v) => (typeof v === 'string' && v.length > MAX_TEXT ? v.slice(0, MAX_TEXT) : v);
function clean(obj) {
    const out = {};
    for (const [k, v] of Object.entries(obj || {})) {
        if (SECRET_KEY.test(k) || v === undefined) continue;
        out[k] = typeof v === 'object' && v !== null ? cut(JSON.stringify(v)) : cut(typeof v === 'string' ? v : String(v));
    }
    return out;
}

// "    at fn (/app/server.js:12:5)" -> frames, oldest first (Sentry's order)
function framesOf(stack) {
    const frames = [];
    for (const line of String(stack || '').split('\n').slice(1)) {
        const m = /^\s*at (?:(.+?) \()?(.+?):(\d+):(\d+)\)?$/.exec(line);
        if (m) frames.push({ function: m[1] || '?', filename: m[2], lineno: Number(m[3]), colno: Number(m[4]), in_app: !m[2].includes('node_modules') });
    }
    return frames.reverse();
}

function createReporter({
    dsn, environment = 'production', release = null, serverName = null, platform = 'node',
    fetchImpl = (...a) => fetch(...a), now = () => Date.now(), minGapMs = 5 * 60000,
    log = (msg) => console.warn(msg),
    // fixed: the apps' reports (web/device-reports.js): the event holds only what the report
    // gave, never the gateway's own stack or file names (third privacy review, item 6)
    fixed = false,
}) {
    const target = parseDsn(dsn);
    const lastSent = new Map();

    // error: an Error or a message; ctx: { tags, extra, level, platform, user, release }
    async function capture(error, ctx = {}) {
        if (!target) return;
        const type = error instanceof Error ? (error.name || 'Error') : 'Error';
        const value = cut(error instanceof Error ? error.message : String(error));
        // the same error of another version (or cause) is its own event
        const print = `${type}:${value}:${ctx.release || release || ''}:${JSON.stringify(clean(ctx.tags))}`;
        const t = now();
        if (t - (lastSent.get(print) || -Infinity) < minGapMs) return;
        lastSent.set(print, t);
        if (lastSent.size > 500) lastSent.clear();
        const stack = error instanceof Error ? error.stack : ctx.stack;
        const event = {
            event_id: crypto.randomUUID().replace(/-/g, ''),
            timestamp: t / 1000,
            platform: ctx.platform || platform,
            level: ctx.level || 'error',
            logger: 'abrdesk',
            environment,
            ...((ctx.release || release) ? { release: ctx.release || release } : {}),
            ...(serverName ? { server_name: serverName } : {}),
            exception: { values: [fixed ? { type, value } : { type, value, stacktrace: { frames: framesOf(stack) } }] },
            // an app's report is grouped by its code, its app and its version, never by the
            // gateway's stack (fourth privacy review, item 4)
            ...(fixed ? { fingerprint: [value, String((ctx.tags && ctx.tags.app) || ''), ctx.release || release || ''] } : {}),
            tags: clean(ctx.tags),
            extra: clean(ctx.extra),
            ...(ctx.user ? { user: { id: String(ctx.user) } } : {}),
        };
        try {
            const r = await fetchImpl(target.url, {
                method: 'POST',
                // a redirect is never followed: the report and the key go to this host only
                // (seventh privacy review, item 5); a 3xx is logged as an answer
                redirect: 'manual',
                signal: AbortSignal.timeout(5000),
                headers: {
                    'content-type': 'application/json',
                    'x-sentry-auth': `Sentry sentry_version=7, sentry_client=abrdesk-gateway/1, sentry_key=${target.key}`,
                },
                body: JSON.stringify(event),
            });
            if (r && r.ok === false) log(`glitchtip: answered ${r.status}`);
        } catch (e) {
            log(`glitchtip: not sent (${e.name})`);
        }
    }

    return { capture, enabled: !!target };
}

// The page a browser gets when a page of the gateway breaks: plain words and a way forward,
// never the error text or a stack (owner, 2026-11-16). Same words as the panel's
// (dashboard/src/sections/error/error-view.tsx).
const ERROR_PAGE = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Something went wrong · abrdesk</title>
<style>
:root{--bg:#F6F7F9;--card:#fff;--text:#1C252E;--muted:#5B6170;--line:#E3E5EA;--brand:#0E7FA6}
@media (prefers-color-scheme: dark){:root{--bg:#141A21;--card:#1C252E;--text:#EDEEF0;--muted:#9BA1AE;--line:#2E3742}}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px;box-sizing:border-box;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{width:100%;max-width:440px;background:var(--card);border:1px solid var(--line);border-radius:18px;padding:32px 24px;text-align:center;box-sizing:border-box}
h1{font-size:20px;margin:0 0 8px}p{font-size:15px;line-height:1.6;margin:0 0 24px;color:var(--muted)}
a{display:inline-block;font-weight:600;padding:10px 18px;border-radius:10px;text-decoration:none;background:var(--brand);color:#fff}
</style></head>
<body><main role="alert"><h1>Something went wrong.</h1>
<p>This page could not open. Your computers are not affected. Try again in a minute. If it happens again, tell us in Support.</p>
<a href="/w/">Go to computers</a></main></body></html>
`;

// A path as it may be written down: a credit code in it is money (/api/admin/codes/<code>/...)
const logPath = (p) => String(p).replace(/(\/codes\/)[^/]+/g, '$1***');

// The gateway's last error handler (server.js): a route that threw answers 500 and the
// error goes to GlitchTip. The API answers JSON; a browser opening a page gets ERROR_PAGE.
function routeErrorHandler(reporter, { log = console.error } = {}) {
    return (err, req, res, next) => {
        log('route error:', req.method, logPath(req.path), err);
        reporter.capture(err, { tags: { source: 'route', route: `${req.method} ${req.route ? req.route.path : logPath(req.path)}` }, user: req.user ? req.user.id : null });
        if (res.headersSent) return next(err);
        const page = !req.path.startsWith('/api/') && req.accepts(['json', 'html']) === 'html';
        if (page) return res.status(500).type('html').send(ERROR_PAGE);
        res.status(500).json({ success: false, error: 'server error' });
    };
}

module.exports = { createReporter, parseDsn, framesOf, routeErrorHandler, logPath };
