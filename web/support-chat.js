// The support chat (card #62; docs/support-chat-options.md). A visitor writes in the dashboard's
// support page; the AI provider (web/chat-ai.js) answers first. When it hands off, or fails, the
// owner is told on Telegram (web/telegram.js) and answers from the admin panel. Conversations
// are kept in our own database (store.js, migrations 24 and 25); closed ones are deleted 90 days
// after closing (purgeClosed, run by the monitor pass in server.js).
// Only the visitor's own conversations are read or written. No message text, reply or token goes
// into an event, a log line or a Telegram message: the Telegram notice only names the chat.
const express = require('express');
const chatAi = require('./chat-ai');

const { WAIT_TEXT } = chatAi;
const DAY_MS = 24 * 3600 * 1000;
const LIMITS = {
    textMax: 2000,                 // characters in one message
    perMinute: 10,                 // messages a visitor may send in one minute
    dayMax: 200,                   // messages a visitor may send in one day (all chats)
    chatMessagesMax: 500,          // visitor messages in one conversation
    chatsMax: 30,                  // conversations a visitor may start in the window below
    chatsWindowMs: 30 * DAY_MS,    // the window for chatsMax
    notifyPerHour: 20,             // Telegram notices in one hour (all chats); the rest are skipped_cap
    retentionMs: 90 * DAY_MS,      // closed conversations are deleted this long after closing
    historyMax: 20,                // messages the AI sees
    aiPerWindow: 30,               // AI answers a visitor gets in aiWindowMs (all chats); then a person answers
    aiWindowMs: DAY_MS,            // the window for aiPerWindow
    shownMax: 100,                 // messages shown when the page opens
    pollMax: 200,                  // messages a poll returns at most
};
const STATUSES = ['open', 'handoff', 'closed'];
const CLIENT_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;

const httpError = (status, message) => Object.assign(new Error(message), { status });
const withTimeout = (promise, ms) => {
    let timer;
    const limit = new Promise((_, reject) => {
        timer = setTimeout(() => reject(Object.assign(new Error('timeout'), { name: 'Timeout' })), ms);
    });
    return Promise.race([promise, limit]).finally(() => clearTimeout(timer));
};

// Shapes shown to the visitor and the admin panel
const chatOut = (c) => c && ({ id: c.id, status: c.status, createdAt: c.created_at, updatedAt: c.updated_at, closedAt: c.closed_at });
const msgOut = (m) => ({ id: m.id, author: m.author, text: m.body, at: m.created_at });
// The owner's view of a chat: waiting = a person must answer (the last word is the visitor's, or the waiting text's)
const adminOut = (c) => ({
    id: c.id, user: c.user_id, status: c.status,
    waiting: c.status === 'handoff' && c.last_author !== 'founder',
    telegram: c.telegram || null, createdAt: c.created_at, updatedAt: c.updated_at, closedAt: c.closed_at,
});

// deps: store; provider ({ name, answer }, default: the none provider); telegram (web/telegram.js);
// record(type, { user, detail }) (an event: ids and results only); now(); limits (LIMITS, for tests);
// answerTimeoutMs; log(message) (no text, no token)
function createSupportChat({ store, provider = chatAi.none, telegram, record = () => {}, now = () => Date.now(), limits = {}, answerTimeoutMs = 20000, log = (m) => console.warn(m) }) {
    const L = { ...LIMITS, ...limits };
    const recent = new Map();   // visitor -> times of the messages sent in the last minute (per process)
    const noticeTimes = [];     // times of the Telegram notices sent in the last hour (per process)

    function takeMinuteSlot(userId) {
        const t = now();
        const times = (recent.get(userId) || []).filter((x) => t - x < 60000);
        if (times.length >= L.perMinute) {
            recent.set(userId, times);
            throw httpError(429, 'too many messages: wait a minute and try again');
        }
        times.push(t);
        recent.set(userId, times);
        if (recent.size > 10000) for (const [k, v] of recent) if (t - v[v.length - 1] >= 60000) recent.delete(k);
    }

    // One notice an hour per slot, for all chats together; a refused notice is recorded as skipped_cap
    function takeNoticeSlot() {
        const t = now();
        while (noticeTimes.length && t - noticeTimes[0] >= 3600000) noticeTimes.shift();
        if (noticeTimes.length >= L.notifyPerHour) return false;
        noticeTimes.push(t);
        return true;
    }

    const checkText = (text) => {
        const body = typeof text === 'string' ? text.trim() : '';
        if (!body || body.length > L.textMax) throw httpError(400, `text: 1 to ${L.textMax} characters`);
        return body;
    };

    // The visitor's latest conversation (open, handed off or closed), with its messages
    function current(userId) {
        const c = store.latestSupportChat(userId);
        if (!c) return { chat: null, messages: [] };
        return { chat: chatOut(c), messages: store.supportMessages(c.id, { limit: L.shownMax }).map(msgOut) };
    }

    // The open conversation, or a new one. A closed one is never reopened.
    function start(userId) {
        const c = store.latestSupportChat(userId);
        if (c && c.status !== 'closed') return c;
        if (store.supportChatsSince(userId, now() - L.chatsWindowMs) >= L.chatsMax) {
            throw httpError(429, 'too many conversations in the last 30 days for this account');
        }
        const created = store.createSupportChat(userId, now());
        record('support.chat_started', { user: userId, detail: { chat: created.id } });
        return created;
    }

    function open(userId) {
        const c = start(userId);
        return { chat: chatOut(c), messages: store.supportMessages(c.id, { limit: L.shownMax }).map(msgOut) };
    }

    // Messages after afterId in the latest conversation (polling)
    function since(userId, afterId) {
        const c = store.latestSupportChat(userId);
        if (!c) return { chat: null, messages: [] };
        return { chat: chatOut(c), messages: store.supportMessages(c.id, { afterId, limit: L.pollMax }).map(msgOut) };
    }

    // The AI's answer to the conversation: { text, reason }. reason is set when a person must answer.
    // Over the visitor's own cap (aiPerWindow) the AI is not asked: a person answers (reason ai_cap).
    // There is no overall cap: support never stops (owner, card #69).
    async function answer(chat) {
        if (store.aiAnswersSince(chat.user_id, now() - L.aiWindowMs, WAIT_TEXT) >= L.aiPerWindow) {
            return { text: null, reason: 'ai_cap' };
        }
        const history = store.supportMessages(chat.id, { limit: L.historyMax })
            .filter((m) => m.author !== 'founder')
            .map((m) => ({ role: m.author === 'user' ? 'user' : 'assistant', content: m.body }));
        let r;
        try {
            r = await withTimeout(Promise.resolve(provider.answer(history)), answerTimeoutMs);
        } catch (e) {
            log(`support chat ${chat.id}: provider failed (${e && e.name})`);
            return { text: null, reason: e && e.name === 'Timeout' ? 'timeout' : 'ai_error' };
        }
        const text = r && typeof r.text === 'string' && r.text.trim() ? r.text.trim().slice(0, L.textMax) : null;
        // The waiting text (the none provider) is not an AI answer: it costs nothing and is not counted
        if (text && text !== WAIT_TEXT) recordUsage(chat, r.usage);
        if (r && r.handoff) return { text, reason: provider.name || 'handoff' };
        if (text) return { text, reason: null };
        return { text: null, reason: 'empty' };
    }

    // The cost of one AI answer: an event with numbers only (no text). Reported, never a stop.
    const num = (x) => (typeof x === 'number' && Number.isFinite(x) && x >= 0 ? x : null);
    function recordUsage(chat, usage) {
        const u = usage && typeof usage === 'object' ? usage : {};
        record('support.ai_answer', { user: chat.user_id, detail: {
            chat: chat.id, provider: provider.name || null,
            inputTokens: num(u.inputTokens), outputTokens: num(u.outputTokens), costUsd: num(u.costUsd),
        } });
    }

    // Totals of the last `days` days (1 to 90: events are kept 90 days): AI answers, visitors,
    // tokens, cost in US dollars, answers whose cost the provider did not give, and hand-offs
    // for the cap or a provider failure
    function aiUsage({ days = 30 } = {}) {
        const n = Number(days);
        const d = Number.isInteger(n) && n >= 1 ? Math.min(90, n) : 30;
        const since = now() - d * DAY_MS;
        const answers = store.eventsSince('support.ai_answer', since);
        const out = { days: d, answers: answers.length, visitors: new Set(answers.map((e) => e.user)).size,
            inputTokens: 0, outputTokens: 0, costUsd: 0, answersWithoutCost: 0, capHandoffs: 0, errorHandoffs: 0 };
        for (const { detail: x = {} } of answers) {
            out.inputTokens += num(x && x.inputTokens) || 0;
            out.outputTokens += num(x && x.outputTokens) || 0;
            if (num(x && x.costUsd) === null) out.answersWithoutCost += 1; else out.costUsd += x.costUsd;
        }
        out.costUsd = Math.round(out.costUsd * 1e6) / 1e6;
        for (const { detail: x } of store.eventsSince('support.handoff', since)) {
            if (x && x.reason === 'ai_cap') out.capHandoffs += 1;
            if (x && (x.reason === 'ai_error' || x.reason === 'timeout')) out.errorHandoffs += 1;
        }
        return out;
    }

    // The owner is told once per hand-off segment: at the first visitor message after a hand-off,
    // and at the first after a owner reply (notified is cleared by reply). The notice carries no
    // visitor text. The flag is claimed before the await, so two sends cannot both notify.
    async function notifyIfDue(chat) {
        const c = store.getSupportChat(chat.id);
        if (!c || c.notified) return null;
        store.setSupportChat(chat.id, { notified: 1 }, now());
        let state;
        if (!takeNoticeSlot()) {
            state = 'skipped_cap';
        } else {
            try {
                state = await telegram.send(`New support message in chat #${chat.id} — open the admin panel`);
            } catch (e) {
                state = 'failed';
            }
        }
        // A notice that did not go out (the hourly cap, or Telegram failing) is tried again at the
        // visitor's next message: the claim above still stops two parallel sends (review 2026-11-14)
        const retry = state === 'skipped_cap' || state === 'failed';
        store.setSupportChat(chat.id, retry ? { telegram: state, notified: 0 } : { telegram: state }, now());
        return state;
    }

    // A visitor's message. Keeps it once per clientId; answers it (AI) or hands it to the owner.
    async function send(userId, { text, clientId } = {}) {
        const body = checkText(text);
        const cid = clientId == null ? null : String(clientId);
        if (cid !== null && !CLIENT_ID_RE.test(cid)) throw httpError(400, 'clientId: 8 to 64 letters, digits, dashes');
        const known = (c) => (cid && c ? store.supportMessageByClient(c.id, cid) : null);
        const dup = known(store.latestSupportChat(userId));
        if (dup) return { again: true, chat: chatOut(store.getSupportChat(dup.chat_id)), messages: [msgOut(dup)] };

        takeMinuteSlot(userId);
        if (store.visitorMessagesSince(userId, now() - DAY_MS) >= L.dayMax) {
            throw httpError(429, 'daily message limit reached: try again tomorrow');
        }
        let chat = start(userId);
        if (store.visitorMessagesIn(chat.id) >= L.chatMessagesMax) {
            throw httpError(429, `this conversation has reached its limit of ${L.chatMessagesMax} messages: wait for support to close it; the next message then starts a new one`);
        }
        let mine;
        try {
            mine = store.addSupportMessage({ chatId: chat.id, author: 'user', body, clientId: cid }, now());
        } catch (e) {
            // A parallel send of the same message: the first one is kept
            if (cid && /UNIQUE/.test(String(e && e.message))) {
                const again = store.supportMessageByClient(chat.id, cid);
                if (again) return { again: true, chat: chatOut(chat), messages: [msgOut(again)] };
            }
            throw e;
        }
        const out = [msgOut(mine)];

        if (chat.status === 'open') {
            const r = await answer(chat);
            // Re-read: a owner reply or a hand-off may have come while the answer was on its way
            const latest = store.getSupportChat(chat.id);
            if (latest.status === 'open') {
                if (r.text) out.push(msgOut(store.addSupportMessage({ chatId: chat.id, author: 'assistant', body: r.text }, now())));
                if (r.reason) {
                    // The waiting text, when the AI gave none; then the owner is told
                    if (!r.text) out.push(msgOut(store.addSupportMessage({ chatId: chat.id, author: 'assistant', body: WAIT_TEXT }, now())));
                    store.setSupportChat(chat.id, { status: 'handoff' }, now());
                    chat = store.getSupportChat(chat.id);
                    const state = await notifyIfDue(chat);
                    record('support.handoff', { user: userId, detail: { chat: chat.id, reason: r.reason, telegram: state } });
                } else {
                    chat = latest;
                }
            } else {
                // A person took the chat (or it closed) while the answer was on its way: no AI text is added
                chat = latest;
                if (chat.status === 'handoff') await notifyIfDue(chat);
            }
        } else if (chat.status === 'handoff') {
            // A person answers this conversation: the first message after a hand-off or a reply notifies
            await notifyIfDue(chat);
        }
        chat = store.getSupportChat(chat.id);
        return { again: false, chat: chatOut(chat), messages: out };
    }

    // ---- The owner (admin panel) ----
    const chatById = (id) => {
        const c = store.getSupportChat(id);
        if (!c) throw httpError(404, 'no such chat');
        return c;
    };

    // status: open, handoff, closed, or waiting (a person must answer; not limited to the newest rows)
    function list({ status = null, limit = 50 } = {}) {
        const n = Math.max(1, Math.min(200, Number(limit) || 50));
        if (status === 'waiting') return store.listSupportChats({ waitingOnly: true, limit: n }).map(adminOut);
        if (status && !STATUSES.includes(status)) throw httpError(400, 'status: open, handoff, closed or waiting');
        return store.listSupportChats({ status, limit: n }).map(adminOut);
    }

    function get(id) {
        const c = chatById(id);
        return { chat: adminOut({ ...c, last_author: store.supportMessages(c.id, { limit: 1 }).at(-1)?.author ?? null }), messages: store.supportMessages(c.id, { limit: 500 }).map(msgOut) };
    }

    // The owner's reply: the visitor sees it on the next poll. The chat is with a person from now on,
    // and the visitor's next message notifies the owner again.
    function reply(id, { text } = {}, adminId) {
        const c = chatById(id);
        if (c.status === 'closed') throw httpError(409, 'this chat is closed');
        const body = checkText(text);
        const m = store.addSupportMessage({ chatId: c.id, author: 'founder', body }, now());
        store.setSupportChat(c.id, { status: 'handoff', notified: 0 }, now());
        record('support.reply', { user: adminId, detail: { chat: c.id } });
        return msgOut(m);
    }

    function close(id, adminId) {
        const c = chatById(id);
        if (c.status === 'closed') return chatOut(c);
        const t = now();
        store.setSupportChat(c.id, { status: 'closed', closedAt: t }, t);
        record('support.closed', { user: adminId, detail: { chat: c.id } });
        return chatOut(store.getSupportChat(c.id));
    }

    // Closed conversations, and their messages, are deleted once they were closed retentionMs ago.
    // Returns how many conversations were deleted. Run by the monitor pass (server.js).
    function purgeClosed() {
        const n = store.deleteClosedSupportChats(now() - L.retentionMs);
        if (n) record('support.purged', { detail: { chats: n } });
        return n;
    }

    return { current, open, since, send, list, get, reply, close, purgeClosed, aiUsage, limits: L };
}

// The visitor's routes (mounted at /api/support, signed in). The service's refusals carry a status.
function createSupportChatApi({ service, requireSignedIn }) {
    const api = express.Router();
    api.use(requireSignedIn, express.json({ limit: '16kb' }));
    const run = (fn) => async (req, res) => {
        try {
            res.set('Cache-Control', 'no-store');
            res.json(await fn(req));
        } catch (e) {
            if (e.status) return res.status(e.status).json({ success: false, error: e.message });
            console.warn(`support chat: unexpected error (${e && e.name})`);
            res.status(500).json({ success: false, error: 'chat unavailable' });
        }
    };
    const sinceOf = (q) => {
        const s = q.since === undefined ? '0' : String(q.since);
        if (!/^\d{1,12}$/.test(s)) throw httpError(400, 'since: a message id');
        return Number(s);
    };

    api.get('/chat', run((req) => service.current(req.user.id)));
    api.post('/chat', run((req) => service.open(req.user.id)));
    api.get('/chat/messages', run((req) => service.since(req.user.id, sinceOf(req.query))));
    api.post('/chat/messages', run((req) => service.send(req.user.id, req.body || {})));
    return api;
}

module.exports = { createSupportChat, createSupportChatApi, LIMITS };
