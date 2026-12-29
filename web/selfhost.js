// Self-host switches (docs/PLAN-open-source.md 6.2, 6.3). Read once at start; anything unset
// means the hosted product, unchanged. A value that is not one of the allowed ones stops the
// gateway at start (fail closed), and a combination that would half-switch billing is refused.
//   AUTH_MODE  usso (default) | local | oidc
//              local = one admin from env (web/local-auth.js)
//              oidc  = the organisation's identity provider, many people (web/oidc-auth.js)
//   PANEL      on | off (default)         the simple panel at /panel (web/panel/)
//   BILLING    on (default) | off         off: no accounting, no wallet, computers are free
function settings(env = process.env) {
    const authMode = env.AUTH_MODE || 'usso';
    if (!['usso', 'local', 'oidc'].includes(authMode)) throw new Error(`AUTH_MODE must be usso, local or oidc (got "${authMode}")`);
    if (authMode === 'oidc') {
        for (const k of ['OIDC_ISSUER', 'OIDC_CLIENT_ID', 'OIDC_CLIENT_SECRET']) {
            if (!String(env[k] || '').trim()) throw new Error(`AUTH_MODE=oidc needs ${k}`);
        }
        if (env.UDESK_SAAS === '1') throw new Error('AUTH_MODE=oidc is for self-host; it cannot be used with UDESK_SAAS=1');
    }
    const panel = env.PANEL || 'off';
    if (!['on', 'off'].includes(panel)) throw new Error(`PANEL must be on or off (got "${panel}")`);
    const billing = env.BILLING || 'on';
    if (!['on', 'off'].includes(billing)) throw new Error(`BILLING must be on or off (got "${billing}")`);
    const saas = env.UDESK_SAAS === '1';
    if (panel === 'on' && saas) throw new Error('PANEL=on is for self-host; it cannot be used with UDESK_SAAS=1');
    if (billing === 'off' && saas) throw new Error('BILLING=off is for self-host; it cannot be used with UDESK_SAAS=1');
    if (billing === 'off' && env.ACCOUNTING_URL) throw new Error('BILLING=off cannot be used with ACCOUNTING_URL set: pick one');
    return { localAuth: authMode === 'local', ...(authMode === 'oidc' ? { oidcAuth: true } : {}), panel: panel === 'on', billingOff: billing === 'off' };
}

// Secrets the self-host gateway needs before it starts (AUTH_MODE=local or oidc). Missing, empty,
// short or a placeholder (REPLACE_ME, from .env.example) stops the start, and names the setting.
// The counting key of .env.example (and any like it): public, so no secret at all
const isExampleKey = (v) => '0123456789abcdef'.repeat(8).startsWith(String(v).toLowerCase()) && String(v).length >= 16;
const SECRETS = ['ORCH_TOKEN', 'DESKTOP_SECRET', 'GUAC_SECRET_KEY', 'SESSION_SECRET'];
function secretProblem(env = process.env) {
    for (const k of SECRETS) {
        const v = String(env[k] || '');
        if (!v.trim()) return `${k} is not set: give it a random value (openssl rand -hex 32)`;
        if (isExampleKey(v)) return `${k} is the example from the documentation: give it a random value (openssl rand -hex 32)`;
        if (/REPLACE_ME/i.test(v) || v.length < 32) return `${k} must be 32 characters or more and not a placeholder`;
    }
    return null;
}

module.exports = { settings, secretProblem, isExampleKey };
