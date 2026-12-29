#!/usr/bin/env bun
// The first start of a self-hosted abrdesk (deploy/selfhost/compose.yml, service `setup`). Makes
// the secrets and the admin's password once and keeps them in the `secrets` volume, so
// `docker compose up -d` needs no settings. The gateway and the orchestrator read them from there
// (BUN_OPTIONS=--env-file). A value in .env always wins, and is kept for the next start.
// A generated password is printed once, here; only its hash is kept.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { hashPassword, verifyPassword, createLocalAuth } = require('../local-auth');
const { secretProblem } = require('../selfhost');

// Bytes of each secret; written as hex. The gateway takes a GUAC_SECRET_KEY of 32 characters only
const SECRETS = { ORCH_TOKEN: 32, DESKTOP_SECRET: 32, GUAC_SECRET_KEY: 16, SESSION_SECRET: 32 };
const DOMAIN_RE = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i;

async function resolve(env, saved) {
    if (env.ABRDESK_DOMAIN && !DOMAIN_RE.test(env.ABRDESK_DOMAIN)) throw new Error('ABRDESK_DOMAIN must be a domain name only, for example cloud.example.com');
    const values = {};
    for (const [k, bytes] of Object.entries(SECRETS)) values[k] = env[k] || saved[k] || crypto.randomBytes(bytes).toString('hex');
    const problem = secretProblem(values);
    if (problem) throw new Error(problem);
    if (Buffer.byteLength(values.GUAC_SECRET_KEY) !== 32) throw new Error('GUAC_SECRET_KEY must be exactly 32 characters (openssl rand -hex 16)');
    if (env.AUTH_MODE === 'oidc') return { values, password: null };

    values.ADMIN_EMAIL = env.ADMIN_EMAIL || saved.ADMIN_EMAIL || 'admin@abrdesk.local';
    let password = null;
    let hash = env.ADMIN_PASSWORD_HASH || saved.ADMIN_PASSWORD_HASH;
    if (env.ADMIN_PASSWORD) {
        if (env.ADMIN_PASSWORD.length < 12) throw new Error('ADMIN_PASSWORD must be at least 12 characters');
        // A new hash signs everyone out, so it is made only when the password is another one. The
        // password wins over an ADMIN_PASSWORD_HASH left in .env
        hash = saved.ADMIN_PASSWORD_HASH;
        if (!hash || !(await verifyPassword(env.ADMIN_PASSWORD, hash))) hash = await hashPassword(env.ADMIN_PASSWORD);
    } else if (!hash) {
        password = crypto.randomBytes(15).toString('base64url');
        hash = await hashPassword(password);
    }
    values.ADMIN_PASSWORD_HASH = hash;
    createLocalAuth(values); // throws on an e-mail or a hash the gateway would refuse
    return { values, password };
}

// Bun expands $ in an env file, also inside quotes: escaped, the value is read back as it is. It
// has no escape for the other characters here, so a value with one of them is refused
const toEnvFile = (values) => Object.entries(values).map(([k, v]) => {
    if (/["\\`\r\n]/.test(v)) throw new Error(`${k} must not contain a double quote, a backslash or a backtick`);
    return `${k}="${v.replace(/\$/g, '\\$')}"\n`;
}).join('');

async function main(dir) {
    const store = path.join(dir, 'values.json');
    const saved = fs.existsSync(store) ? JSON.parse(fs.readFileSync(store, 'utf8')) : {};
    const { values, password } = await resolve(process.env, saved);
    // The gateway runs as 1000; the orchestrator is root. Written beside and renamed: never half a file
    const write = (file, text) => {
        fs.writeFileSync(file + '.new', text, { mode: 0o400 });
        fs.chownSync(file + '.new', 1000, 1000);
        fs.renameSync(file + '.new', file);
    };
    const envFile = toEnvFile(values);
    write(store, JSON.stringify({ ...saved, ...values }));
    write(path.join(dir, 'env'), envFile);
    console.log(`\nabrdesk: https://${process.env.ABRDESK_DOMAIN || 'localhost'}`);
    if (values.ADMIN_EMAIL) console.log(`E-mail:   ${values.ADMIN_EMAIL}`);
    if (password) console.log(`Password: ${password}\n\nKeep this password: it is shown only this once. To set your own, see "Change the password" in README.md.`);
}

if (require.main === module) main(process.argv[2]).catch((e) => { console.error('abrdesk cannot start: ' + e.message); process.exit(1); });

module.exports = { resolve, toEnvFile };
