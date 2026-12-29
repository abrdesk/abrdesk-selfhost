// Opening a home computer on the screen page (index.html initConnection; task G3; tests in
// web/test/home-connect.test.js). The computer may have to be woken: link waits up to 10 s
// for it and the gateway up to 15 s for link (web/link-client.js), then guacd shakes hands.
// So for a home computer the page waits HOME_WAIT_MS before it gives up by itself, says
// "Waking your computer…" meanwhile, and shows the gateway's word when it cannot be reached
// (the close reason `home:<word>`, web/home.js HOME_CLOSE). Cloud computers keep 15 s.
const HOME_WAIT_MS = 25000;
// After the gateway said why the computer cannot be reached, the next try waits this long:
// a few tabs left open on an Offline computer stay well under the gateway's 20 stream
// requests a minute per person (web/home.js), and each try asks link once
const HOME_RETRY_MS = 15000;

const HOME_TEXT = {
    waking: 'Waking your computer…',
    home_offline: 'Offline',
    home_offline_android: 'The phone is offline: abrdesk is turned off there, or the phone has no connection.',
    reconnecting: 'Reconnecting…',
    home_paused: 'Paused on the computer',
    home_screen_down: "The computer's screen server is not running",
    // Android asks again after a restart or an update of the app (docs/home/A1-android.md)
    home_screen_down_android: 'Screen viewing is off on the phone. Open the abrdesk app there and allow screen viewing.',
    home_busy: 'Busy',
    home_revoked: 'Removed',
    home_timeout: 'Took too long',
    home_unavailable: 'Not available right now',
    home_traffic_cap: 'Monthly traffic limit reached. It starts again on the 1st (UTC).',
    home_replaced: 'Opened on another device. Tap to take it back.',
};

// Why a home computer's connection ended, as a key of HOME_TEXT, or null for a plain drop.
// why: what guacamole-common-js passed on (a Guacamole.Status: the close reason is its
// message), or anything else. connected: the screen had appeared on this connection.
// os: the home computer's system, when the page knows it. last: the word the page shows now.
function homeDropKey(why, { connected, os, last = null }) {
    if (!why || typeof why !== 'object') return null;
    const m = /^home:([a-z_]{1,20})$/.exec(typeof why.message === 'string' ? why.message : '');
    if (m && (m[1] === 'screen_down' || m[1] === 'offline') && os === 'android') return 'home_' + m[1] + '_android';
    if (m && Object.prototype.hasOwnProperty.call(HOME_TEXT, 'home_' + m[1])) return 'home_' + m[1];
    // The page's own wait ran out (Guacamole.Status.Code.UPSTREAM_TIMEOUT) before the screen came.
    // Not a word from the gateway: the last one it said (Offline, Paused…) stays (second Codex
    // review of 1.81)
    if (!connected && why.code === 0x0202) return last || 'home_timeout';
    return null;
}

// Try again by itself? Not once the computer was removed (that needs the panel) nor over the monthly cap (it lasts to the 1st)
const homeRetries = (key) => key !== 'home_revoked' && key !== 'home_traffic_cap';

// What the page shows for a drop (key: homeDropKey's answer; os: the computer's system). A word
// from the gateway is the computer's true state, kept on the page until the screen is back: the
// last picture goes (it showed a screen that is not there any more) and the page tries again by
// itself unless the word says it cannot. Only a plain drop keeps the picture, for the moment the
// next try takes. Production 1.81.0-rc4: a phone switched off kept its last picture, which still
// said "Connected", under a toast that came and went.
function homeView(key, { os } = {}) {
    if (!key) return { state: 'reconnecting', picture: true, retry: true, text: HOME_TEXT.reconnecting, note: '' };
    const retry = homeRetries(key);
    const what = os === 'android' || /_android$/.test(key) ? 'the phone' : 'the computer';
    return { state: retry ? 'offline' : 'ended', picture: false, retry, text: HOME_TEXT[key], note: retry ? `This page opens ${what} by itself when it is back.` : '' };
}

// One id per try to open the computer: the gateway passes it to link and link to the
// computer, so support can follow one try from the browser to the computer's log (plan 6).
// The gateway's form: 1-64 of [A-Za-z0-9_-].
function homeRequestId() {
    const bytes = new Uint8Array(12);
    crypto.getRandomValues(bytes);
    return 'pg' + Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

// What the page may still show once access ended (third Codex review of 1.81): removed from the
// session, refused, or the computer removed. A connection still waiting for its first frame is
// then closed unseen and its close says nothing; a frame clears only a word said while trying,
// never the end. shown: the word on screen ({ key, final }) or null.
function accessState() {
    let ended = false, shown = null;
    return {
        end(key) { ended = true; shown = { key, final: true }; },
        say(key) { if (ended) return false; shown = { key, final: false }; return true; },
        firstFrame() { if (ended) return false; shown = null; return true; },
        dropped() { return !ended; },
        get ended() { return ended; },
        get shown() { return shown; },
    };
}

if (typeof module !== 'undefined') module.exports = { HOME_WAIT_MS, HOME_RETRY_MS, HOME_TEXT, homeDropKey, homeRetries, homeRequestId, homeView, accessState };
