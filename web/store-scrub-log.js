// The write-ahead log's part of the start's clean-up (store-scrub.js), on the clean-up's own
// connection: no frame of old text may stay in the log's file when the clean-up says it is done
// (thirteenth privacy review, item 2).
const fs = require('fs');

const pragma = (db, q) => Object.values(db.query(`PRAGMA ${q}`).get())[0];

// The log copied over the file without holding the gateway's writes (a full or truncating
// checkpoint would, for two syncs of the disk), then started again here by one small write (cut
// to nothing first: journal_size_limit 0 on this connection), read and written under the write
// lock so a schema version another connection set is never put back. True when copied whole.
exports.copyLog = (db) => {
    const r = db.query('PRAGMA wal_checkpoint(PASSIVE)').get();
    if (r.busy !== 0 || r.log !== r.checkpointed) return false;
    db.transaction(() => db.exec(`PRAGMA user_version = ${pragma(db, 'user_version')}`)).immediate();
    return true;
};

// True only when the log was started again since `before` (its salt then: a read held open keeps
// it from starting again, and its old frames then stay in it as live frames, fourteenth privacy
// review) and its file holds nothing beyond its live frames (a header of 32 bytes, then frames of
// a page and 24 bytes each), all copied over the file: a connection that started it again without
// cutting it (one with no size limit, an older gateway) leaves old frames behind the new ones
// (thirteenth privacy review, item 2).
// The salt is read before the count and again after the file's length: a log started again in
// between (by another connection) changes it, and then the count and the file belong to two logs:
// not done (fourteenth privacy review, retry, item 1).
// An error reading the file (its size, its header) is never an answer that it is clean: only a file
// that is not there is (fifteenth privacy review, item 1).
exports.logRetired = (db, file, before) => {
    const salt = exports.walSalt(file);
    if (salt === null || before === null) return false;
    const r = db.query('PRAGMA wal_checkpoint(PASSIVE)').get();
    if (r.busy !== 0 || r.log !== r.checkpointed) return false;
    let size;
    try { size = fs.statSync(file + '-wal').size; } catch (e) { if (e.code !== 'ENOENT') return false; size = 0; }
    if (exports.walSalt(file) !== salt) return false;
    if (size === 0) return true;
    if (salt === '') return false; // bytes, but no header read: not known
    if (salt === before) return false;
    return size <= 32 + r.log * (pragma(db, 'page_size') + 24);
};

// the log's salt (bytes 16 to 24 of its 32-byte header): new each time the log starts again; '' with no log
// (no file, or one with nothing in it); null when it is not known: the file could not be read, or
// a read gave fewer bytes than the whole header (a short read, a file cut short; sixteenth
// and seventeenth privacy reviews)
exports.walSalt = (file) => {
    try {
        const h = Buffer.alloc(32); // the whole header: anything shorter is not one (seventeenth privacy review, item 5)
        const fd = fs.openSync(file + '-wal', 'r');
        try {
            const n = fs.readSync(fd, h, 0, 32, 0);
            if (n === 32) return h.subarray(16, 24).toString('hex');
            return n === 0 && fs.fstatSync(fd).size === 0 ? '' : null;
        } finally { fs.closeSync(fd); }
    } catch (e) { return e.code === 'ENOENT' ? '' : null; }
};
