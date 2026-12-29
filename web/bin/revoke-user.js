#!/usr/bin/env bun
// Ends every session and open connection of one person now (AUTH_MODE=oidc). Run it inside the
// gateway's container, after the person was switched off at the identity provider:
//   docker compose exec gateway bun bin/revoke-user.js --email person@example.com
//   docker compose exec gateway bun bin/revoke-user.js --sub <the provider's id of the person>
const { revokeTokenOf } = require('../oidc-auth');

(async () => {
    const [flag, value, ...rest] = process.argv.slice(2);
    if (!['--email', '--sub'].includes(flag) || !value || rest.length) {
        console.error('Use: bun bin/revoke-user.js --email <address>   or   --sub <id>');
        process.exit(2);
    }
    const r = await fetch(`http://127.0.0.1:${Number(process.env.UDESK_PORT) || 3000}/internal/oidc/revoke`, {
        method: 'POST', signal: AbortSignal.timeout(15000),
        headers: { 'content-type': 'application/json', authorization: 'Bearer ' + revokeTokenOf(process.env) },
        body: JSON.stringify({ [flag.slice(2)]: value }),
    });
    const out = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(out.error || 'the gateway answered ' + r.status);
    console.log(`Access ended for ${out.users.length} account(s): ${out.users.join(', ')}`);
})().catch((e) => { console.error('Not done: ' + e.message); process.exit(1); });
