#!/usr/bin/env bun
// From local sign-in to OIDC: gives the computers of the one local administrator (local-admin) to
// a person who has signed in with OIDC at least once. Without --apply it only shows what it would
// do. Stop the gateway and copy its database first (deploy/selfhost/README.md):
//   docker compose run --rm --no-deps gateway bun bin/move-local-computers.js --to person@example.com [--apply]
const { Database } = require('bun:sqlite');
const { OWNER_ID } = require('../local-auth');

function move(db, email, apply) {
    const people = db.query('SELECT id FROM oidc_users WHERE email = ? AND email_verified = 1 AND (revoked_at IS NULL OR signed_in_at > revoked_at)').all(String(email).trim().toLowerCase());
    if (people.length !== 1) throw new Error(`${people.length} active people with this verified e-mail have signed in; exactly one is needed`);
    const to = people[0].id;
    const all = db.query('SELECT id, name, kind FROM desktops WHERE owner_id = ?').all(OWNER_ID);
    // A home computer is tied to its account at the link service too: it is linked again by its new owner
    const home = all.filter((d) => d.kind === 'home');
    const computers = all.filter((d) => d.kind !== 'home');
    if (apply) {
        db.transaction(() => {
            for (const { id } of computers) {
                db.query('UPDATE desktops SET owner_id = ?, workspace_id = ? WHERE id = ?').run(to, to, id);
                db.query('UPDATE sessions SET owner_id = ? WHERE desktop_id = ? AND owner_id = ?').run(to, id, OWNER_ID);
                db.query('UPDATE browser_agent_grants SET owner_id = ?, workspace_id = ? WHERE desktop_id = ?').run(to, to, id);
            }
        })();
    }
    return { to, computers, home };
}

if (require.main === module) {
    const args = process.argv.slice(2);
    const email = args[args.indexOf('--to') + 1];
    const apply = args.includes('--apply');
    if (!args.includes('--to') || !email || email.startsWith('--')) {
        console.error('Use: bun bin/move-local-computers.js --to <e-mail> [--apply]');
        process.exit(2);
    }
    try {
        const db = new Database(process.env.UDESK_DB || require('path').join(__dirname, '..', 'state', 'udesk.db'), { readwrite: true, create: false });
        const r = move(db, email, apply);
        for (const d of r.computers) console.log(`${apply ? 'Moved' : 'Would move'}: ${d.name} (${d.id})`);
        for (const d of r.home) console.log(`Not moved, link it again: ${d.name} (${d.id})`);
        console.log(apply ? `Done: ${r.computers.length} computer(s) now belong to ${email}.` : 'Nothing was changed. Add --apply to do it.');
    } catch (e) { console.error('Not done: ' + e.message); process.exit(1); }
}

module.exports = { move };
