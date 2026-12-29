// The owner's Telegram (card #62): one message to one chat through the Bot API. The support
// chat sends only a notice that names the chat (no visitor text: customer text does not go to a
// third party). Callers choose the text. The
// token from TELEGRAM_BOT_TOKEN and the chat from TELEGRAM_CHAT_ID. If either is missing, nothing
// is sent and send() says 'not_configured'; the hand-off is still kept and shown in the admin panel.
// The token is never logged: failures print only the status code or the error's name.

const API = 'https://api.telegram.org';
const MAX_TEXT = 3500;   // Telegram's limit is 4096 characters; keep a margin

function createFounderTelegram({ token, chatId, fetchImpl = (...a) => fetch(...a), log = (m) => console.warn(m), timeoutMs = 5000 }) {
    const enabled = !!(token && chatId);

    // Resolves to 'sent', 'failed' or 'not_configured'. Never throws.
    async function send(text) {
        if (!enabled) return 'not_configured';
        try {
            const r = await fetchImpl(`${API}/bot${token}/sendMessage`, {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ chat_id: chatId, text: String(text).slice(0, MAX_TEXT), disable_web_page_preview: true }),
                signal: AbortSignal.timeout(timeoutMs),
            });
            if (r.ok) return 'sent';
            log(`telegram: answered ${r.status}`);
            return 'failed';
        } catch (e) {
            log(`telegram: not sent (${e && e.name})`);
            return 'failed';
        }
    }

    return { enabled, send };
}

module.exports = { createFounderTelegram };
