#!/usr/bin/env bun
// Prints the argon2id hash of a password for ADMIN_PASSWORD_HASH (AUTH_MODE=local).
//   bun web/bin/hash-password.js            asks for the password (typing is not shown)
//   printf '%s' 'the password' | bun web/bin/hash-password.js   (for a script)
// Only the hash goes to stdout. The password is never printed or logged. In .env, put the hash
// in single quotes (docker compose would read the $ signs as variables otherwise).
const readline = require('readline');
const { hashPassword } = require('../local-auth');

const MIN = 12;
const MAX = 1024;

function askHidden(prompt) {
    return new Promise((resolve) => {
        const rl = readline.createInterface({ input: process.stdin, output: process.stderr, terminal: true });
        let muted = false;
        rl._writeToOutput = (s) => { if (!muted) process.stderr.write(s); };
        process.stderr.write(prompt);
        muted = true;
        rl.question('', (answer) => { muted = false; process.stderr.write('\n'); rl.close(); resolve(answer); });
    });
}

function readAll() {
    return new Promise((resolve, reject) => {
        let data = '';
        process.stdin.setEncoding('utf8');
        process.stdin.on('data', (d) => { data += d; });
        process.stdin.on('end', () => resolve(data.split(/\r?\n/)[0]));
        process.stdin.on('error', reject);
    });
}

(async () => {
    const password = process.stdin.isTTY ? await askHidden('Admin password (not shown): ') : await readAll();
    if (typeof password !== 'string' || password.length < MIN) {
        process.stderr.write(`The password must be at least ${MIN} characters.\n`);
        process.exit(1);
    }
    if (password.length > MAX) {
        process.stderr.write(`The password must be at most ${MAX} characters.\n`);
        process.exit(1);
    }
    process.stdout.write((await hashPassword(password)) + '\n');
})().catch(() => {
    process.stderr.write('The hash could not be made.\n');
    process.exit(1);
});
