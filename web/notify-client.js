// The sender for web/notices.js: the abrdesk notification service (notify/, card #68).
// createNotifySender(url) returns send({ to, subject, text, id }), which resolves when the service has
// accepted the message and throws an error whose code is short and safe for the log (never the
// address or the text): the service's code (smtp_auth, recipient_refused, ...), or notify_down,
// notify_timeout, notify_http_<status>. e.permanent is true when the service says another try cannot
// help (a refused address): notices.js then fails the message at once. With no url there is no
// sender: messages wait in the queue. The service checks NOTIFY_TOKEN (Authorization: Bearer).
const crypto = require('crypto');

function fail(code, permanent = false) {
    const e = new Error(code);
    e.code = code;
    e.permanent = permanent;
    return e;
}

// The 90 s wait is above the service's own limit for one delivery (75 s, notify/notify.py), so a slow
// delivery is not given up here while it can still succeed there (that would send it twice). id (the
// notice row) is the request id on every try, so the e-mail's Message-ID is the same on each.
function createNotifySender(url, { token = '', channel = 'email', timeoutMs = 90000, fetchImpl = fetch } = {}) {
    if (!url) return null;
    const endpoint = url.replace(/\/+$/, '') + '/v1/send';
    return async function send({ to, subject, text, id = null }) {
        let res;
        try {
            res = await fetchImpl(endpoint, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-Request-Id': id != null ? `notice-${id}` : crypto.randomUUID(), Authorization: `Bearer ${token}` },
                body: JSON.stringify({ channel, to, subject, text }),
                signal: AbortSignal.timeout(timeoutMs),
            });
        } catch (e) {
            throw fail(e && e.name === 'TimeoutError' ? 'notify_timeout' : 'notify_down');
        }
        let body = null;
        try { body = await res.json(); } catch { /* not JSON */ }
        if (res.ok && body && body.accepted === true) return { id: body.id };
        throw fail((body && body.code) || `notify_http_${res.status}`, !!body && body.retryable === false);
    };
}

module.exports = { createNotifySender };
