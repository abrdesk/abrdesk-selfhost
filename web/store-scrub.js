// The start's clean-up of old report text (SessionStore.scrub), on a thread of its own with its own
// connection (eleventh privacy review, item 3): the gateway's thread runs none of it, so a slow
// disk or many old rows never pause the gateway. Its writes are short transactions (a lock is held
// for a few ms), so the gateway's own writes wait little. The reports go to new pages and every
// page of the old table is freed (and zeroed), so the old text an older gateway left in the unused
// room of those pages goes too. It ends with a message: done (partial:
// the unused room of pages another table took over is not reached; a VACUUM in a quiet hour
// finishes it) or the step it waits on, tried again after retryMs.
const { parentPort, workerData } = require('worker_threads');
const { Database } = require('bun:sqlite');

const { file, retryMs, busyMs, rows, pages, fix, dieAfter } = workerData;
const db = new Database(file);
// journal_size_limit 0: the write-ahead log is cut to nothing each time it starts again
db.exec(`PRAGMA busy_timeout = ${busyMs}; PRAGMA secure_delete = ON; PRAGMA temp_store = MEMORY; PRAGMA synchronous = NORMAL; PRAGMA journal_size_limit = 0`);
const pragma = (q) => Object.values(db.query(`PRAGMA ${q}`).get())[0];
const walBytes = () => { try { return require('fs').statSync(file + '-wal').size; } catch { return 0; } };
const { copyLog: copyLogOf, logRetired, walSalt } = require('./store-scrub-log');
const copyLog = () => copyLogOf(db);
const has = (t) => !!db.query("SELECT 1 FROM main.sqlite_master WHERE type = 'table' AND name = ?").get(t);

let last = 0; // the reports copied so far, by id
let lastPass = ''; // the log's salt as the last pass (settle) began: done needs a log started again since
const OLD = 'device_reports_old', NEW = 'device_reports_scrub';
// a table emptied a chunk at a time (its pages are zeroed as they are freed), then dropped
const empty = (t) => {
    if (!has(t)) return true;
    if (db.query(`DELETE FROM main.${t} WHERE rowid IN (SELECT rowid FROM main.${t} LIMIT ?)`).run(rows).changes > 0) return false;
    db.exec(`DROP TABLE main.${t}`);
    return true;
};
// the next reports, in fixed words, into t (made in memory first: no old text is written)
const copy = (t) => {
    db.exec('CREATE TEMP TABLE IF NOT EXISTS scrub_rows AS SELECT * FROM main.device_reports WHERE 0');
    db.query('INSERT INTO temp.scrub_rows SELECT * FROM main.device_reports WHERE id > ? ORDER BY id LIMIT ?').run(last, rows);
    const hi = db.query('SELECT max(id) AS id FROM temp.scrub_rows').get().id;
    if (hi !== null) {
        db.exec(fix.replaceAll('device_reports', 'scrub_rows'));
        db.exec(`INSERT INTO main.${t} SELECT * FROM temp.scrub_rows`);
        db.exec('DELETE FROM temp.scrub_rows');
        last = hi;
    }
    return hi === null;
};
const steps = {
    // a table retired by a swap that a killed process did not empty (twelfth privacy review,
    // item 2): emptied first, before any new swap
    retired: () => empty(OLD),
    // what a clean-up stopped half way left (fixed words only)
    leftover: () => empty(NEW),
    // the reports copied into a new table, a few hundred at a time; the gateway writes on meanwhile
    copy() {
        if (!has('device_reports')) return true;
        if (!has(NEW)) {
            const sql = db.query("SELECT sql FROM main.sqlite_master WHERE type = 'table' AND name = 'device_reports'").get().sql;
            db.exec(sql.replace(/device_reports/, NEW));
        }
        let done = false;
        db.transaction(() => { done = copy(NEW); })();
        return done;
    },
    // in one short step: what the gateway added and removed meanwhile, then the names swapped
    swap() {
        if (!has(NEW)) return true;
        db.transaction(() => {
            while (!copy(NEW)) { /* the reports added since */ }
            db.exec(`DELETE FROM main.${NEW} WHERE id NOT IN (SELECT id FROM main.device_reports)`);
            db.exec(`ALTER TABLE main.device_reports RENAME TO ${OLD}`);
            db.exec(`ALTER TABLE main.${NEW} RENAME TO device_reports`);
        })();
        return true;
    },
    // the old table emptied a chunk at a time
    old: () => empty(OLD),
    // the free pages filled with zeros, a chunk at a time
    fill() {
        const free = pragma('freelist_count');
        if (free === 0) return true;
        db.exec('CREATE TABLE IF NOT EXISTS scrub_fill (b BLOB)');
        db.query('INSERT INTO scrub_fill (b) VALUES (zeroblob(?))').run(Math.min(free, pages) * (pragma('page_size') - 64));
        return false;
    },
    // and freed again, a chunk at a time (zeroed as they are freed)
    free() {
        if (!has('scrub_fill')) return true;
        const row = db.query('SELECT rowid FROM scrub_fill ORDER BY rowid LIMIT 1').get();
        if (!row) { db.exec('DROP TABLE scrub_fill'); return true; }
        db.query('DELETE FROM scrub_fill WHERE rowid = ?').run(row.rowid);
        return false;
    },
    // the write-ahead log copied over the file and started again from its beginning (cut to
    // nothing: journal_size_limit), so no frame of old text stays in its file; a read held open
    // stops it; a salt that could not be read is waited on (fifteenth privacy review, item 1)
    settle: () => { lastPass = walSalt(file); return lastPass !== null && copyLog(); },
    reset: () => copyLog() && logRetired(db, file, lastPass),
};
// a step that a killed process left half done is done again from what it finds (each is safe to run again)
const names = ['retired', 'leftover', 'copy', 'swap', 'old', 'fill', 'free', 'settle', 'reset'];

let at = 0, longest = 0, stop = false;
parentPort.on('message', (m) => { if (m === 'stop') stop = true; });
const end = (m) => { db.close(); parentPort.postMessage(m); parentPort.close(); };
const run = () => {
    if (stop) return end({ stopped: true, longest }); // between two steps: no transaction is open
    let wait = 1, cause = 'busy';
    try {
        const t0 = performance.now();
        const done = steps[names[at]]();
        longest = Math.max(longest, performance.now() - t0);
        if (names[at] === dieAfter) process.kill(process.pid, 'SIGKILL'); // tests: a gateway killed here
        // the log kept short after every step (no write of the gateway grows it to the size at
        // which that write would copy it on the gateway's thread)
        if (names[at] !== 'settle' && names[at] !== 'reset' && walBytes() > 1 << 20) copyLog();
        if (done) at++;
        else if (names[at] === 'settle' || names[at] === 'reset') wait = retryMs;
        if (at === names.length) return end({ done: true, longest });
    } catch (e) {
        wait = retryMs; cause = e.code || 'error';
    }
    if (wait > 1) parentPort.postMessage({ wait: { step: names[at], cause, retry_ms: retryMs }, longest });
    setTimeout(run, Math.max(wait, 5)); // the gateway's writes get the lock between two steps
};
run();
