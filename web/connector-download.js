// Stable links to the newest connector packages: GET /download/<target> redirects to the
// versioned file in /downloads/connector/, the release folder of this place (release.sh puts
// it there; docker-compose.yml mounts it read-only). The public download page (landing,
// /download) links here, so it never names a version.
const fs = require('fs');
const path = require('path');

const V = '[0-9][0-9A-Za-z.-]{0,40}';
const TARGETS = {
    windows: new RegExp(`^abrdesk-connect-${V}-windows-amd64-setup\\.exe$`),
    'linux-amd64': new RegExp(`^abrdesk-connect-${V}-linux-amd64\\.tar\\.gz$`),
    'linux-arm64': new RegExp(`^abrdesk-connect-${V}-linux-arm64\\.tar\\.gz$`),
    'macos-amd64': new RegExp(`^abrdesk-connect-${V}-macos-amd64\\.tar\\.gz$`),
    'macos-arm64': new RegExp(`^abrdesk-connect-${V}-macos-arm64\\.tar\\.gz$`),
    // the package a person opens on a Mac (M2); the two above are for an install with Terminal
    'macos-amd64-pkg': new RegExp(`^abrdesk-connect-${V}-macos-amd64\\.pkg$`),
    'macos-arm64-pkg': new RegExp(`^abrdesk-connect-${V}-macos-arm64\\.pkg$`),
    // the Android app (docs/home/A1-android.md); its version is its own
    android: /^abrdesk-android-[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]{1,20})?\.apk$/,
};

// The file of a target in a SHA256SUMS text, or null
function pick(sums, target) {
    const re = Object.prototype.hasOwnProperty.call(TARGETS, target) ? TARGETS[target] : null;
    if (!re) return null;
    for (const line of String(sums).split('\n')) {
        const m = /^[0-9a-f]{64} [ *](\S+)\s*$/.exec(line.trim());
        if (m && re.test(m[1])) return m[1];
    }
    return null;
}

function handler(dir) {
    return (req, res) => {
        res.set('Cache-Control', 'no-store');
        let sums = '';
        try { sums = fs.readFileSync(path.join(dir, 'SHA256SUMS'), 'utf8'); } catch { /* no release here */ }
        const file = pick(sums, req.params.target);
        if (!file) return res.status(404).type('text').send('There is no such package on this server.');
        res.redirect(302, `/downloads/connector/${file}`);
    };
}

module.exports = { pick, handler, TARGETS };
