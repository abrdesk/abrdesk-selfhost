// A user's own settings (menu: Settings): look, language, how a computer connects and
// the keyboard. One record per user, the same in every workspace. merge() is the only
// way in: it checks every value and drops keys an older version left behind.

const CHOICES = {
    language: ['fa', 'en'],
    theme: ['system', 'light', 'dark'],
    'connection.quality': ['auto', 'high', 'balanced', 'low'],
    'connection.audio': 'boolean',
    'connection.multiMonitor': 'boolean',
    'keyboard.layout': ['auto', 'fa', 'en'],
    'keyboard.clipboardSync': 'boolean',
};

const DEFAULTS = Object.freeze({
    language: 'fa',
    theme: 'system',
    connection: Object.freeze({ quality: 'auto', audio: true, multiMonitor: false }),
    keyboard: Object.freeze({ layout: 'auto', clipboardSync: true }),
});

const ok = (key, v) => (CHOICES[key] === 'boolean' ? typeof v === 'boolean' : CHOICES[key].includes(v));

// Stored (may be null or old) + a change from the user -> the new full settings.
// A bad value in the change throws "<field>: ..."; a bad stored value falls back to the default.
function merge(stored, change) {
    const out = {};
    const read = (src, strict) => {
        for (const [k, v] of Object.entries(src || {})) {
            const group = DEFAULTS[k];
            if (group && typeof group === 'object') {
                if (!v || typeof v !== 'object' || Array.isArray(v)) { if (strict) throw new Error(`${k}: must be an object`); continue; }
                for (const [sub, sv] of Object.entries(v)) {
                    const key = `${k}.${sub}`;
                    if (!(key in CHOICES) || !ok(key, sv)) { if (strict) throw new Error(`${key}: not allowed`); continue; }
                    out[k] = { ...out[k], [sub]: sv };
                }
            } else if (k in CHOICES && ok(k, v)) out[k] = v;
            else if (strict) throw new Error(`${k}: not allowed`);
        }
    };
    read(stored, false);
    read(change, true);
    return {
        ...DEFAULTS, ...out,
        connection: { ...DEFAULTS.connection, ...out.connection },
        keyboard: { ...DEFAULTS.keyboard, ...out.keyboard },
    };
}

module.exports = { DEFAULTS, CHOICES, merge };
