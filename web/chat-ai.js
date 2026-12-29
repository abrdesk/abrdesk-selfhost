// The AI layer of the support chat (card #62; docs/support-chat-options.md). A provider is
// { name, answer(history) }:
//   history: [{ role: 'user' | 'assistant', content }], oldest first, the last 20 messages.
//   answer(history) resolves to one of:
//     { text }                  the reply the visitor sees; the chat stays with the AI
//     { text, handoff: true }   the reply, then a person answers (the owner is told)
//     { handoff: true }        a person answers; the visitor sees the waiting text
//   An answer may also carry usage: { inputTokens, outputTokens, costUsd } (numbers). It is kept as
//   the event support.ai_answer (numbers only, no text) and totalled at /api/admin/support/ai-usage.
//   The cost is reported only: it never stops the chat. Each visitor has a cap (SUPPORT_AI_PER_DAY,
//   default 30 answers in 24 hours); over it, and on any failure, a person answers.
//   A provider that throws, or takes too long, hands off with the waiting text (web/support-chat.js).
//
// The owner chose (card #69, 2026-11-14): a separate AI service, not Mirza's; no overall monthly
// cap. It is switched on only after its data-retention terms are checked and it passed 20 real
// Persian support questions. Until then the "none" provider runs, and it hands off at once. It
// sends nothing to an outside service.
//
// How a real provider plugs in (an example only: it is not active, and it reads no key here):
//   const provider = {
//     name: 'example',
//     async answer(history) {
//       const r = await fetch('https://<provider-endpoint>', {
//         method: 'POST',
//         headers: { authorization: `Bearer ${process.env.AI_API_KEY}`, 'content-type': 'application/json' },
//         body: JSON.stringify({ messages: history }),
//         signal: AbortSignal.timeout(15000),
//       });
//       if (!r.ok) throw new Error(`provider answered ${r.status}`);
//       const j = await r.json();
//       return j.handoff ? { text: j.text, handoff: true } : { text: j.text };
//     },
//   };
//   Then pass it to createSupportChat({ provider }) in server.js, and add the key's NAME (only) to .env.example.

// The fixed message when no AI answers: the visitor reads it, and a person follows
const WAIT_TEXT = 'a person will answer here soon';

const none = {
    name: 'none',
    async answer() {
        return { text: WAIT_TEXT, handoff: true };
    },
};

module.exports = { none, WAIT_TEXT };
