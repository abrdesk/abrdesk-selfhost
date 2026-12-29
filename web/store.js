// udesk's own store: sessions and their ACL (docs/SPEC.md 6.1). SQLite through Bun's
// built-in bun:sqlite (no extra dependency), one file under data/, so shares survive
// restarts. Access decisions are not made here: see permissions.js. Desktops the
// dashboard manages (docs/SPEC.md 8.1) live here too; their rules are in desktops.js.
const { Database } = require('bun:sqlite');
const crypto = require('crypto');
const { PUBLIC_PERMISSIONS, GRANTABLE, Level } = require('./permissions');
const D = require('./desktops');
const { systemName, fixedStep } = require('./device-support');

// Schema versions, applied in order (PRAGMA user_version)
// The stored system becomes a fixed name (else unknown) and each step its known id (else unknown)
// and result, as deviceReports shows them, so no older gateway can show a row's old text.
// the clean-up's own thread may wait longer for the lock: its waiting holds nothing of the gateway
const SCRUB_WORKER_BUSY_MS = 2000;
const FIX_DEVICE_REPORTS = `UPDATE device_reports SET
        system = CASE lower(CASE WHEN instr(system, ' ') > 0 THEN substr(system, 1, instr(system, ' ') - 1) ELSE system END)
            WHEN 'linux' THEN 'linux' WHEN 'windows' THEN 'windows' WHEN 'macos' THEN 'macos'
            WHEN 'darwin' THEN 'macos' WHEN 'android' THEN 'android' ELSE 'unknown' END,
        steps = (SELECT json_group_array(json_object(
            'id', CASE WHEN json_extract(value, '$.id') IN ('internet', 'dns', 'reach', 'proxy') THEN json_extract(value, '$.id') ELSE 'unknown' END,
            'ok', json(CASE WHEN json_type(value, '$.ok') = 'true' THEN 'true' ELSE 'false' END)))
            FROM json_each(device_reports.steps));`;

const MIGRATIONS = [
    `CREATE TABLE sessions (
        uid TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL,
        handle TEXT NOT NULL,
        workspace_id TEXT,
        title TEXT,
        public_permission TEXT NOT NULL DEFAULT 'none',
        permissions TEXT NOT NULL DEFAULT '[]',
        created_at INTEGER NOT NULL,
        closed_at INTEGER
    );
    CREATE INDEX ix_sessions_owner ON sessions(owner_id);`,
    // 2: desktops; a session belongs to one (NULL: the deployment's own desktop)
    `CREATE TABLE desktops (
        id TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        tier TEXT NOT NULL,
        proxy TEXT,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL
    );
    CREATE INDEX ix_desktops_owner ON desktops(owner_id);
    ALTER TABLE sessions ADD COLUMN desktop_id TEXT;`,
    // 3: residential IP stock (docs/SPEC.md 9.2 D4): bought proxy lines by country; a
    // desktop holds at most one. desktops.proxy keeps the line's URL for the orchestrator.
    `CREATE TABLE ip_stock (
        id TEXT PRIMARY KEY,
        country TEXT NOT NULL,
        proxy TEXT NOT NULL UNIQUE,
        desktop_id TEXT UNIQUE,
        created_at INTEGER NOT NULL
    );
    CREATE INDEX ix_ip_stock_country ON ip_stock(country);
    ALTER TABLE desktops ADD COLUMN ip_country TEXT;`,
    // 4: "I want this" on coming-soon items: how much each is wanted (docs/SPEC.md 9.1)
    `CREATE TABLE interest (
        user_id TEXT NOT NULL,
        item TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (user_id, item)
    );`,
    // 5: desktops belong to a workspace (USSO workspace id; owner mode: the owner's id)
    `ALTER TABLE desktops ADD COLUMN workspace_id TEXT;
    UPDATE desktops SET workspace_id = owner_id WHERE workspace_id IS NULL;
    CREATE INDEX ix_desktops_workspace ON desktops(workspace_id);`,
    // 6: prepaid periods (docs/SPEC.md 9.2 D5): paid until (NULL: not billed), unpaid since
    `ALTER TABLE desktops ADD COLUMN paid_until INTEGER;
    ALTER TABLE desktops ADD COLUMN unpaid_since INTEGER;`,
    // 7: a user's own settings (web/settings.js), JSON, one row per user
    `CREATE TABLE user_settings (
        user_id TEXT PRIMARY KEY,
        data TEXT NOT NULL,
        updated_at INTEGER NOT NULL
    );`,
    // 8: shared datacenter lines (owner, 2026-10-30): many computers per line; a computer
    // without its own IP keeps one (desktops.shared_line), so nothing goes out from the
    // server's IP. desktops.proxy stays the residential line alone (billing reads it).
    `ALTER TABLE ip_stock ADD COLUMN shared INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE desktops ADD COLUMN shared_line TEXT;
    CREATE INDEX ix_desktops_shared_line ON desktops(shared_line);`,
    // 9: lines read from a provider's API (web/webshare.js): 'webshare:<its proxy id>';
    // NULL for lines added by hand. A sync adds, updates and removes only its own.
    `ALTER TABLE ip_stock ADD COLUMN source TEXT;
    CREATE UNIQUE INDEX ix_ip_stock_source ON ip_stock(source);`,
    // 10: a workspace's chosen address, /w/{slug} (owner, 2026-11-01). Kept here because
    // USSO cannot change a workspace's slug; USSO's own slug stays an older address.
    `CREATE TABLE workspace_slugs (
        workspace_id TEXT PRIMARY KEY,
        slug TEXT NOT NULL UNIQUE,
        updated_at INTEGER NOT NULL
    );`,
    // 11: what a payment key asks for, fixed on first use (review 2026-11-05): accounting
    // refuses a key sent again with another amount or description (409), and a prorated
    // amount moves every second, so a retry must send exactly what the first try sent
    `CREATE TABLE charge_quotes (
        key TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        amount REAL NOT NULL,
        description TEXT NOT NULL,
        created_at INTEGER NOT NULL
    );`,
    // 12: which price list a computer was sold on (docs/PLAN-open-source.md 4.1). Computers
    // that exist now were sold at 19/29/49 (list 1) and keep that; new ones use list 2.
    `ALTER TABLE desktops ADD COLUMN price_list INTEGER NOT NULL DEFAULT 1;`,
    // 13: a computer's own configuration (docs/PLAN-open-source.md 5.1); NULL: its package
    `ALTER TABLE desktops ADD COLUMN vcpus INTEGER;
    ALTER TABLE desktops ADD COLUMN ram_gb INTEGER;
    ALTER TABLE desktops ADD COLUMN disk_gb INTEGER;`,
    // 14: credit codes (vouchers; web/vouchers.js) and their uses: one use per workspace,
    // reserved (pending) before the money moves, done after; events: what the platform
    // owner's panel shows as recent (builds, failures, payments, refunds, codes)
    `CREATE TABLE IF NOT EXISTS vouchers (
        code TEXT PRIMARY KEY,
        amount REAL NOT NULL,
        max_uses INTEGER NOT NULL,
        workspace_id TEXT,
        expires_at INTEGER,
        disabled_at INTEGER,
        note TEXT,
        created_by TEXT NOT NULL,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS voucher_uses (
        code TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        amount REAL NOT NULL,
        status TEXT NOT NULL,
        error TEXT,
        created_at INTEGER NOT NULL,
        done_at INTEGER,
        PRIMARY KEY (code, workspace_id)
    );
    CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        at INTEGER NOT NULL,
        type TEXT NOT NULL,
        result TEXT,
        workspace_id TEXT,
        desktop_id TEXT,
        user_id TEXT,
        detail TEXT
    );
    CREATE INDEX IF NOT EXISTS ix_events_at ON events(at);`,
    // 15: a person's own computer (kind 'home', docs/PLAN-home-computer.md 4.6): its device at
    // link, its system and protocol. Revocations at link wait here until link has taken them
    // (plan 4.4: retried until it succeeds), so a restart or a link outage loses none.
    `ALTER TABLE desktops ADD COLUMN link_device_id TEXT;
    ALTER TABLE desktops ADD COLUMN home_os TEXT;
    ALTER TABLE desktops ADD COLUMN home_protocol TEXT;
    CREATE UNIQUE INDEX ix_desktops_link_device ON desktops(link_device_id) WHERE link_device_id IS NOT NULL;
    CREATE TABLE link_revocations (
        device_id TEXT PRIMARY KEY,
        desktop_id TEXT,
        workspace_id TEXT,
        user_id TEXT,
        reason TEXT NOT NULL,
        request_id TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        next_at INTEGER NOT NULL DEFAULT 0,
        done_at INTEGER
    );`,
    // 16: "Add my computer" (task G2): which user of which workspace started each enrolment at
    // link, so only that user can see, approve, refuse or close it (link's read is not bound
    // to a user), and the computer it became. Kept a day. A removed computer's name stays with
    // its revocation, so the panel can say which one is still being disconnected.
    `CREATE TABLE home_enrolments (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        request_id TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        state TEXT,
        desktop_id TEXT,
        closed_at INTEGER
    );
    CREATE INDEX ix_home_enrolments_created ON home_enrolments(created_at);
    ALTER TABLE link_revocations ADD COLUMN name TEXT;`,
    // 17: hourly rental (docs/SPEC.md 9.2 D15). billing_mode: monthly (prepaid, paid_until) or
    // hourly. hourly_from: the instant up to which the hourly time is settled; hourly_accrued:
    // its exact cost in USD (charges are rounded from it, so the total is exact); hourly_pending:
    // the period whose transfer is about to be (or was) sent, JSON, kept before the money moves
    // so a retry sends the same transfer; hourly_warned: about one hour of wallet left;
    // switch_to: 'hourly' when a monthly computer becomes hourly at the end of its paid month;
    // billing_changes: counts the switches (a switch to monthly pays under its own key).
    `ALTER TABLE desktops ADD COLUMN billing_mode TEXT NOT NULL DEFAULT 'monthly';
    ALTER TABLE desktops ADD COLUMN hourly_from INTEGER;
    ALTER TABLE desktops ADD COLUMN hourly_accrued REAL NOT NULL DEFAULT 0;
    ALTER TABLE desktops ADD COLUMN hourly_pending TEXT;
    ALTER TABLE desktops ADD COLUMN hourly_warned INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE desktops ADD COLUMN switch_to TEXT;
    ALTER TABLE desktops ADD COLUMN billing_changes INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE desktops ADD COLUMN hourly_run_until INTEGER;
    CREATE INDEX ix_desktops_billing ON desktops(billing_mode);`,
    // 18: invitations to a share session by e-mail (card #11, owner 2026-11-13). Only the
    // hash of the invitation's token is kept. status: pending, accepted (accepted_by is the
    // USSO user who joined; their access is an ACL entry of the session) or revoked.
    `CREATE TABLE share_invites (
        id TEXT PRIMARY KEY,
        session_uid TEXT NOT NULL,
        workspace_id TEXT,
        email TEXT NOT NULL,
        level INTEGER NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        status TEXT NOT NULL,
        invited_by TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        accepted_by TEXT,
        accepted_at INTEGER,
        revoked_at INTEGER
    );
    CREATE INDEX ix_share_invites_session ON share_invites(session_uid);`,
    // 19: an accepted invitation remembers whether it gave the person a grant (granted) and the
    // grant the person had of their own before it (prior_level; a grant of another accepted
    // invitation is not counted there). Accepted invitations before this are granted.
    `ALTER TABLE share_invites ADD COLUMN granted INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE share_invites ADD COLUMN prior_level INTEGER;
    UPDATE share_invites SET granted = 1 WHERE status = 'accepted';`,
    // 20: the start intent of an hourly computer (web/hourly.js start): the instant the gateway
    // asked the orchestrator to start it, saved before the call. Set until the status is known
    // (running, or not started), so a crash between the start and the status write is found again.
    `ALTER TABLE desktops ADD COLUMN hourly_start_at INTEGER;`,
    // 21: add-ons as switches (docs/PLAN-open-source.md 5.2). state on|off; included = 1 for a
    // computer that had VS Code before add-ons existed (its price already had it: no line, no
    // charge; cleared when it is switched off); seq counts the changes, so each change has its
    // own payment key. Every Linux computer made before has VS Code on, included.
    `CREATE TABLE desktop_addons (
        desktop_id TEXT NOT NULL,
        addon TEXT NOT NULL,
        state TEXT NOT NULL,
        included INTEGER NOT NULL DEFAULT 0,
        seq INTEGER NOT NULL DEFAULT 0,
        since INTEGER NOT NULL,
        PRIMARY KEY (desktop_id, addon)
    );
    INSERT INTO desktop_addons (desktop_id, addon, state, included, seq, since)
        SELECT id, 'vscode', 'on', 1, 0, created_at FROM desktops WHERE kind = 'plasma';`,
    // 22 (positional: after feature/addons' 21): how many times a computer's size was set
    // (setDesktopConfig, bumpSizeChanges). Part of the charge key of a customer's size change, so
    // the same change bought again later is charged again. Self-contained: move this one entry.
    `ALTER TABLE desktops ADD COLUMN size_changes INTEGER NOT NULL DEFAULT 0;`,
    // Messages to a computer's owner outside the panel (web/notices.js, card #68). 23 (after the add-ons' 21 and the size counter's 22).
    // One row per owner, kind and subject (a computer and its period): the unique key is what keeps a
    // repeat from being sent twice; a row stays after it is sent. status: pending, sent, failed (given
    // up), expired (too old, or the computer is no longer unpaid).
    // delete_grace_until: the last day of grace after a payment failed on the deletion day
    // (web/unpaid.js, web/hourly.js); cleared when the computer is paid.
    `CREATE TABLE owner_notices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        owner_id TEXT NOT NULL,
        workspace_id TEXT,
        desktop_id TEXT,
        kind TEXT NOT NULL,
        subject TEXT NOT NULL,
        data TEXT NOT NULL DEFAULT '{}',
        status TEXT NOT NULL DEFAULT 'pending',
        attempts INTEGER NOT NULL DEFAULT 0,
        next_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        sent_at INTEGER,
        UNIQUE (owner_id, kind, subject)
    );
    CREATE INDEX ix_owner_notices_due ON owner_notices(status, next_at);
    ALTER TABLE desktops ADD COLUMN delete_grace_until INTEGER;`,
    // The support chat (web/support-chat.js; card #62). A conversation per visit to support: status open
    // (the AI may answer), handoff (a person answers), closed. telegram: the last result of telling the
    // owner (sent, failed, not_configured). Messages: author user, assistant (the AI or the waiting text)
    // or owner. client_id: the browser's id for a message, so a repeat is kept once.
    `CREATE TABLE support_chats (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'open',
        telegram TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        closed_at INTEGER
    );
    CREATE INDEX ix_support_chats_user ON support_chats(user_id, id);
    CREATE INDEX ix_support_chats_status ON support_chats(status, updated_at);
    CREATE TABLE support_messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        chat_id INTEGER NOT NULL REFERENCES support_chats(id),
        author TEXT NOT NULL,
        body TEXT NOT NULL,
        client_id TEXT,
        created_at INTEGER NOT NULL
    );
    CREATE INDEX ix_support_messages_chat ON support_messages(chat_id, id);
    CREATE UNIQUE INDEX ux_support_messages_client ON support_messages(chat_id, client_id);`,
    // 25: notified = the owner was told about the current hand-off segment (cleared by a owner reply)
    `ALTER TABLE support_chats ADD COLUMN notified INTEGER NOT NULL DEFAULT 0;`,
    // 26: a person's Windows license declaration in a workspace (card 73): its type, that it is
    // theirs, when and with which request. No activation key is kept.
    `CREATE TABLE windows_licenses (
        workspace_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        type TEXT NOT NULL,
        owned INTEGER NOT NULL,
        request_id TEXT NOT NULL,
        declared_at INTEGER NOT NULL,
        PRIMARY KEY (workspace_id, user_id)
    );`,
    // 27: where a credit code's money came from (owner 2026-11-15; web/vouchers.js SOURCES):
    // gift, iban, paypal, stripe or other, and the payment's reference (receipt). Codes made
    // before were all gifts (they all came from promo). legacy_meta: the use was reserved by a
    // gateway that sends accounting the old details, so a retry sends exactly those again. It is
    // 1 by default (every row before this, and any row the previous release writes after a
    // rollback); reserveVoucher writes 0 for its own rows
    `ALTER TABLE vouchers ADD COLUMN source TEXT NOT NULL DEFAULT 'gift';
    ALTER TABLE vouchers ADD COLUMN receipt TEXT;
    ALTER TABLE voucher_uses ADD COLUMN legacy_meta INTEGER NOT NULL DEFAULT 1;`,
    // 28: an AI coding box's name is its web address (box-<name>.<domain>; docs/PLAN-ai-box.md
    // A2): one box per name on the whole platform. Computers' names are not addresses.
    `CREATE UNIQUE INDEX IF NOT EXISTS ux_desktops_box_name ON desktops(name) WHERE kind = 'box';`,
    // 29: a Windows computer's version, 10 or 11 (docs/SPEC.md 2.2). Null is the default, 11, so the
    // Windows computers made before keep it; only a new order writes 10 or 11.
    `ALTER TABLE desktops ADD COLUMN version TEXT;`,
    // 30: the user of a Linux computer (its RDP sign-in and home folder), as the orchestrator
    // last said (web/desktops.js osUserOf): `abrdesk` on images built from 2026-11-16, `udesk`
    // before. NULL: never said, so a computer of before the rename: `udesk`. Only the gateway
    // of this version on reads it: a gateway rolled back signs in as `udesk` again.
    `ALTER TABLE desktops ADD COLUMN os_user TEXT;`,
    // 31: temporary access (owner, 2026-11-26): an invitation may carry a number of hours
    // (access_hours); the time starts when the person joins and ends at access_until
    `ALTER TABLE share_invites ADD COLUMN access_hours INTEGER;
    ALTER TABLE share_invites ADD COLUMN access_until INTEGER;
    ALTER TABLE share_invites ADD COLUMN accepted_label TEXT;`,
    // 32: lending choices (owner, 2026-11-27): ask = the owner lets each person in (status
    // 'asking' until then); uses = how many people one watch link admits. Each of them gets a row
    // of their own under the link (parent_id), so each has their own time and Stop.
    `ALTER TABLE share_invites ADD COLUMN ask INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE share_invites ADD COLUMN uses INTEGER NOT NULL DEFAULT 1;
    ALTER TABLE share_invites ADD COLUMN parent_id TEXT;`,
    // 33: a computer's network check sent to support (web/device-support.js; abrdesk-connect
    // support send). No account is needed: device_id is what the computer said, not checked.
    // IF NOT EXISTS: tests that rewind a database to an older version leave this table in place.
    // Kept 30 days (device-support.js LIMITS.keepMs). Never a password or a proxy's user.
    `CREATE TABLE IF NOT EXISTS device_reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ref TEXT NOT NULL UNIQUE,          -- AD-XXXX, shown to the person
        version TEXT NOT NULL,             -- the connector's version
        system TEXT NOT NULL,              -- the system's name (linux Ubuntu 24.04)
        device_id TEXT,                    -- as the computer said it (not verified)
        steps TEXT NOT NULL,               -- JSON: [{id, ok, text}]
        created_at INTEGER NOT NULL
    );`,
    // 34: a cloud computer's screen path (docs/cloud-own-screen.md): 'guacd' (the default, and the
    // fallback) or 'link' (the connector's screen through link, screen/1). The device itself is
    // desktops.link_device_id (the column a home computer uses); enrolment_id is the enrolment the
    // gateway made for the connector, until link approves it. A table, not columns: the tests that
    // rewind a database to an older version then still open it (as device_reports).
    `CREATE TABLE IF NOT EXISTS cloud_screens (
        desktop_id TEXT PRIMARY KEY,
        screen_path TEXT NOT NULL DEFAULT 'guacd',
        enrolment_id TEXT,
        updated_at INTEGER NOT NULL DEFAULT 0
    );`,
    // 35: owner-approved external-agent browser grants and audit log (scoped to one computer,
    // allowed domains/tabs, expiry, instant revocation, independent token per agent).
    `CREATE TABLE IF NOT EXISTS browser_agent_grants (
        id TEXT PRIMARY KEY,
        desktop_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        agent_name TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        allowed_domains TEXT NOT NULL,
        allowed_tabs TEXT,
        scopes TEXT NOT NULL DEFAULT '["open","read"]',
        expires_at INTEGER NOT NULL,
        revoked_at INTEGER,
        last_used_at INTEGER,
        created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_browser_grants_desktop ON browser_agent_grants(desktop_id, created_at);
    CREATE TABLE IF NOT EXISTS browser_agent_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        grant_id TEXT,
        desktop_id TEXT NOT NULL,
        agent_name TEXT,
        action TEXT NOT NULL,
        target_url TEXT,
        allowed INTEGER NOT NULL,
        reason TEXT,
        created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_browser_audit_desktop ON browser_agent_audit(desktop_id, created_at);`,
    // 36: can an Android computer take files from the browser (2026-12-12)? on = 1 when the
    // orchestrator last said its Deployment has the agent (kube-templates.js FILES_NOTE), 0 when it
    // said not; no row: never said (made before), so the Files panel is off and the page says to turn
    // it off and on. A table, not a column (as cloud_screens): the tests that rewind a database to an
    // older version still open it. A gateway rolled back does not read it.
    `CREATE TABLE IF NOT EXISTS android_files (
        desktop_id TEXT PRIMARY KEY,
        "on" INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
    );`,
    // 37: when a person asking on a home computer's link is refused if nobody answers (share by
    // link, web/device-asks.js; review of bb5bb000): kept, so a restart does not give them a new
    // 2 minutes, and checked at the accept itself. A table, as 36. No row: no deadline.
    `CREATE TABLE IF NOT EXISTS share_ask_deadlines (
        invite_id TEXT PRIMARY KEY,
        until INTEGER NOT NULL
    );`,
    // 38: the computers' network checks kept before the fixed words (sixth privacy review): the
    // start's clean-up rewrites them, on its own thread (eleventh privacy review, item 3: here it
    // held the start for seconds on many rows); deviceReports shows fixed words meanwhile
    'SELECT 1',
    // 39: who opened a computer's VS Code at its own address (web/code-edge.js): a one-use ticket or
    // a visitor's session, kept as the SHA-256 of its token. A table, as 36.
    `CREATE TABLE IF NOT EXISTS code_sessions (
        hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        desktop_id TEXT NOT NULL,
        user TEXT NOT NULL,
        ticket INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_code_sessions_user ON code_sessions(user_id);`,
    // 40: the money fixes of the security review (2026-12-27); what the release before left is mended
    // at every start (FIX_OLD_MONEY).
    // open_changes: a paid change saved and not yet seen working (store.deliver), finished after a
    // restart. create_keys: the computer each order form made (one, however often it is sent).
    `CREATE TABLE IF NOT EXISTS open_changes (
        desktop_id TEXT PRIMARY KEY,
        data TEXT NOT NULL,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS create_keys (
        key TEXT PRIMARY KEY,
        desktop_id TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_create_keys_desktop ON create_keys(desktop_id);`,
    // 41: the last answer about each member (web/membership.js): a restart while USSO is down does not
    // forget who was removed, or whose role was lowered (security review 2026-12-27)
    `CREATE TABLE IF NOT EXISTS member_answers (
        workspace_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        gone INTEGER NOT NULL,
        roles TEXT NOT NULL,
        at INTEGER NOT NULL,
        PRIMARY KEY (workspace_id, user_id)
    ) WITHOUT ROWID;`,
];

// What a release before migration 40 leaves in the money rows, mended at every start: after a rollback it
// has written again (money review, third round, N2). Packages that are no package ("constructor", M2)
// become standard. A computer that has an IP, or had one in this period, has paid for it in this period
// (M11, store.noteIpPaid). A package upgrade refunded in this period is kept under its own key, so the
// same one bought again is a new charge (M4, store.payKey), and a payment for another package, whose
// answer was lost, keeps its key. The events are read once (CROSS JOIN: they come first), not once per
// computer. Only a refund this writes (0: that release sent it itself) is settled here.
const FIX_OLD_MONEY = `
    UPDATE desktops SET tier = 'standard' WHERE kind != 'home' AND tier NOT IN ('standard', 'pro', 'max');
    INSERT OR IGNORE INTO charge_quotes (key, workspace_id, amount, description, created_at)
        SELECT 'ip:' || id || ':' || paid_until, COALESCE(workspace_id, owner_id), 0, 'residential IP: paid with the month', created_at
        FROM desktops WHERE kind != 'home' AND billing_mode = 'monthly' AND paid_until IS NOT NULL AND (ip_country IS NOT NULL OR proxy IS NOT NULL
            OR id IN (SELECT e.desktop_id FROM events e CROSS JOIN desktops x ON x.id = e.desktop_id WHERE e.type = 'desktop.ip' AND e.result = 'done'
                AND e.at >= x.paid_until - ${30 * 24 * 3600 * 1000} AND json_valid(e.detail) AND json_extract(e.detail, '$.country') IS NULL));
    INSERT OR IGNORE INTO charge_quotes (key, workspace_id, amount, description, created_at)
        SELECT 'refund:package:' || d.id || ':' || json_extract(e.detail, '$.to') || ':' || d.paid_until, COALESCE(d.workspace_id, d.owner_id), 0, 'refunded', e.at
        FROM events e CROSS JOIN desktops d ON d.id = e.desktop_id
        WHERE e.type = 'desktop.package_upgrade' AND e.result = 'refunded' AND d.paid_until IS NOT NULL AND e.at >= d.paid_until - ${30 * 24 * 3600 * 1000}
            AND json_valid(e.detail) AND json_extract(e.detail, '$.to') IS NOT NULL;
    INSERT OR IGNORE INTO charge_quotes (key, workspace_id, amount, description, created_at)
        SELECT 'settled:' || key, workspace_id, 0, 'refunded', created_at FROM charge_quotes WHERE key GLOB 'refund:package:*' AND amount = 0;`;

// Coming-soon items a user can ask for (dashboard add-ons and OS options)
const INTEREST_ITEMS = ['windows', 'android', 'vscode', 'domain', 'claude', 'webui', 'wallet', 'members'];

const HANDLE_RE = /^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/;
// The level of a user's entry in a session's ACL, or null
const levelOf = (permissions, userId) => {
    const e = (permissions || []).find(x => x && x.user_id === userId);
    return e ? e.level : null;
};
const SESSION_ID_RE = /^[A-Za-z0-9_-]{16,32}$/;
// A workspace address: 3-32 small letters, digits or "-", not at either end. Words the
// app's own paths use, or that would mislead, are kept out.
const WS_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{1,30}[a-z0-9])$/;
const WS_SLUG_RESERVED = new Set(['personal', 'api', 'app', 'w', 'new', 'admin', 'support', 'login', 'logout', 'settings', 'abrdesk', 'usso', 'www']);

// "Ada Lovelace" -> "ada-lovelace"; nothing usable -> null
function handleFrom(text) {
    const h = String(text || '').toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32);
    return HANDLE_RE.test(h) ? h : null;
}

const fromRow = (r) => r && ({ ...r, permissions: JSON.parse(r.permissions || '[]') });

// An event's detail as stored: small, and always valid JSON. A longer one keeps its start under
// `truncated` (cutting the JSON text itself made an unreadable row; task #65, 2026-11-13).
const EVENT_DETAIL_MAX = 2000;
function detailJson(detail) {
    if (!detail) return null;
    const json = JSON.stringify(detail);
    return json.length <= EVENT_DETAIL_MAX ? json : JSON.stringify({ truncated: json.slice(0, 1000) });
}
// A row read back: a row that is not JSON (written before this rule) shows as unreadable, not as an error
function parseDetail(text) {
    try { return JSON.parse(text); } catch (e) { return { unreadable: true }; }
}

// The country of a desktop's shared line (null: none yet, or it was removed)
const SHARED_COUNTRY = '(SELECT country FROM ip_stock WHERE id = desktops.shared_line AND shared = 1) AS shared_country';
// The add-ons of a computer (docs/PLAN-open-source.md 5.2): every one switched on (addons: the orchestrator's
// list), and the ones the price counts (paid_addons: on and not included in the price it was sold at)
const ADDONS_SQL = "(SELECT group_concat(addon) FROM desktop_addons WHERE desktop_id = desktops.id AND state = 'on') AS addons, "
    + "(SELECT group_concat(addon) FROM desktop_addons WHERE desktop_id = desktops.id AND state = 'on' AND included = 0) AS paid_addons";
// A cloud computer's screen path and the enrolment of its connector (table cloud_screens, migration 34;
// docs/cloud-own-screen.md). Read as columns of every desktop: 'guacd' when no row says otherwise
const SCREEN_SQL = "COALESCE((SELECT screen_path FROM cloud_screens WHERE desktop_id = desktops.id), 'guacd') AS screen_path, "
    + "(SELECT enrolment_id FROM cloud_screens WHERE desktop_id = desktops.id) AS link_enrolment_id, "
    // An Android computer's files (table android_files, migration 36): 1, 0 or NULL (never said)
    + '(SELECT "on" FROM android_files WHERE desktop_id = desktops.id) AS android_files';

class SessionStore {
    constructor(path = ':memory:', { scrubRetryMs = 30_000, scrubRows = 500, scrubPages = 256, scrubDieAfter = null } = {}) {
        this.db = new Database(path, { create: true });
        this.db.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 2000;');
        // every transaction takes the write lock as it begins (BEGIN IMMEDIATE): a write another
        // connection (the start's clean-up) commits between its read and its write then waits for
        // it (busy_timeout) instead of failing it at once (SQLITE_BUSY_SNAPSHOT)
        const transaction = this.db.transaction.bind(this.db);
        this.db.transaction = (fn) => transaction(fn).immediate;
        // before the migrations: what they rewrite or delete is zeroed in place (eighth privacy review, item 1)
        this.db.exec('PRAGMA secure_delete = ON');
        const version = this.db.query('PRAGMA user_version').get().user_version;
        for (let v = version; v < MIGRATIONS.length; v++) {
            this.db.transaction(() => {
                this.db.exec(MIGRATIONS[v]);
                this.db.exec(`PRAGMA user_version = ${v + 1}`);
            })();
        }
        this.fixOldMoney();
        // Every start (seventh privacy review, item 4): a gateway rolled back to an older version
        // keeps the computers' checks with their text; they are rewritten again, and no old byte
        // stays in the files (eighth privacy review, item 1): an older gateway wrote and deleted
        // without zeroing, so its text can sit in free pages too.
        this.scrubbed = false;
        this.scrub(path, { retryMs: scrubRetryMs, rows: scrubRows, pages: scrubPages, dieAfter: scrubDieAfter });
    }

    // At the start, without waiting: a write lock held by another (the gateway being replaced) is no
    // reason to start late or not at all, so it is tried again every second until it is made
    fixOldMoney() {
        this.db.exec('PRAGMA busy_timeout = 0');
        try { this.db.transaction(() => this.db.exec(FIX_OLD_MONEY))(); }
        catch (e) {
            if (!String(e.code).startsWith('SQLITE_BUSY')) throw e;
            setTimeout(() => { try { this.fixOldMoney(); } catch (err) { console.error('store: the old money rows were not mended:', err.message); } }, 1000).unref();
        } finally { this.db.exec('PRAGMA busy_timeout = 2000'); }
    }

    // The clean-up, on a thread of its own with its own connection (web/store-scrub.js; eleventh
    // privacy review, item 3): never a reason for the start to fail or wait, and the gateway's
    // thread runs none of it. The reports are taken out and written again a few hundred at a time
    // (their old pages are zeroed as they are freed), the free pages are filled with zeros a chunk
    // at a time and freed again, and the write-ahead log is emptied; a lock or a read held open is
    // waited for in the background (store.scrub.wait). Old bytes left in the unused room of a page
    // another table took over are not reached: store.scrub.partial says a VACUUM in a quiet hour
    // finishes it (docs/monitoring/device-reports.md). In memory (tests) only the rewrite, here.
    scrub(path, { retryMs, rows, pages, dieAfter }) {
        this.scrubLongestMs = 0;
        if (path === ':memory:') {
            this.db.exec(FIX_DEVICE_REPORTS);
            this.scrubbed = true;
            return;
        }
        const { Worker } = require('worker_threads');
        this.scrubWorker = new Worker(require('path').join(__dirname, 'store-scrub.js'), {
            workerData: { file: path, retryMs, busyMs: SCRUB_WORKER_BUSY_MS, rows, pages, fix: FIX_DEVICE_REPORTS, dieAfter },
        });
        this.scrubWorker.unref();
        // while it runs, the gateway's own commits never copy the log over the file on its thread
        // (two syncs of the disk): the clean-up copies it after every step (twelfth privacy
        // review, item 3)
        // and a log the gateway starts again is cut to its new frames (journal_size_limit 0): no
        // old frame stays behind them in the log's file (thirteenth privacy review, item 2)
        this.db.exec('PRAGMA wal_autocheckpoint = 0; PRAGMA journal_size_limit = 0');
        this.scrubWorker.on('message', (m) => {
            this.scrubLongestMs = m.longest;
            if (m.wait) console.log(JSON.stringify({ event: 'store.scrub.wait', ...m.wait }));
            if (m.done) {
                this.scrubbed = true;
                console.log(JSON.stringify({ event: 'store.scrub.partial', advice: 'VACUUM in a quiet hour' }));
            }
        });
        this.scrubWorker.on('exit', () => {
            this.scrubWorker = null;
            try { this.db.exec('PRAGMA wal_autocheckpoint = 1000; PRAGMA journal_size_limit = -1'); } catch { /* closed */ }
        });
        this.scrubWorker.on('error', (e) => {
            console.log(JSON.stringify({ event: 'store.scrub.failed', cause: e.code || 'error' }));
        });
    }

    // the clean-up stops between two steps and closes its connection (tests that close the database)
    async stopScrub() {
        const w = this.scrubWorker;
        if (!w) return;
        const ended = new Promise((resolve) => w.once('exit', resolve));
        w.postMessage('stop');
        await ended;
    }

    // 16 url-safe characters from 12 random bytes: unguessable
    static newId() { return crypto.randomBytes(12).toString('base64url'); }
    static isSessionId(v) { return SESSION_ID_RE.test(String(v || '')); }
    static isHandle(v) { return HANDLE_RE.test(String(v || '')); }
    static isDesktopId(v) { return SESSION_ID_RE.test(String(v || '')); }
    static isWorkspaceSlug(v) { const s = String(v || ''); return WS_SLUG_RE.test(s) && !WS_SLUG_RESERVED.has(s); }

    // The amount and description of payment `key`: the first asked, kept (see migration 11)
    chargeQuote(key, workspaceId, amount, description, now = Date.now()) {
        const info = this.db.query('INSERT OR IGNORE INTO charge_quotes (key, workspace_id, amount, description, created_at) VALUES (?, ?, ?, ?, ?)').run(key, workspaceId, amount, description, now);
        const row = this.db.query('SELECT * FROM charge_quotes WHERE key = ?').get(key);
        return { ...row, reused: info.changes === 0 };
    }
    getChargeQuote(key) {
        return this.db.query('SELECT * FROM charge_quotes WHERE key = ?').get(key) || null;
    }
    // Idempotency key for adding a residential IP in this paid period: starts at
    // ip:<id>:<paidUntil> and increments after each initiated refund so a refunded key is
    // never reused to deliver a free IP.
    ipPayKey(desktopId, paidUntil) { return this.payKey(`ip:${desktopId}:${paidUntil}`); }
    // The same for any payment: `base`, or base:<n> after n refunds of it, so a payment that was given
    // back is never taken for paid again
    payKey(base) {
        const exact = 'refund:' + base;
        const prefix = exact + ':';
        const r = this.db.query('SELECT COUNT(*) AS n FROM charge_quotes WHERE key = ? OR substr(key, 1, ?) = ?').get(exact, prefix.length, prefix);
        const n = r ? r.n : 0;
        return n > 0 ? `${base}:${n}` : base;
    }
    // Mark a fresh IP charge key as pending delivery so (a) retries across a renewal reuse it
    // instead of double-charging, and (b) only undelivered post-upgrade charges can be refunded
    // if stock vanishes mid-request (pre-upgrade delivered rows never carry a pending marker).
    setPending(payKey, workspaceId, amount, now = Date.now()) {
        this.db.query('INSERT OR IGNORE INTO charge_quotes (key, workspace_id, amount, description, created_at) VALUES (?, ?, ?, ?, ?)').run('pending:' + payKey, workspaceId, amount, 'pending', now);
    }
    // Paid (or being paid) and not delivered yet: [{ key, type, desktopId, since }]. A key is
    // <type>:<computer>:...: ip, package or size (a computer's id has no ":")
    pendingPayments(desktopId = null) {
        return this.db.query(`SELECT key, created_at FROM charge_quotes WHERE substr(key, 1, 8) = 'pending:' ORDER BY rowid ASC`).all()
            .map((r) => { const [, type, id] = r.key.split(':'); return { key: r.key.slice('pending:'.length), type, desktopId: id, since: r.created_at }; })
            .filter((p) => desktopId === null || p.desktopId === desktopId);
    }
    pendingIpKeys(desktopId) { return this.pendingPayments(desktopId).filter((p) => p.type === 'ip').map((p) => p.key); }
    // The change a payment was for, saved together with the end of its pending mark: after a crash
    // it is either made, or still known as paid and not made. change() returns the computer.
    // open: what finishing (or undoing) the change needs, kept until it is seen working
    deliver(payKey, change, open = null) {
        return this.db.transaction(() => {
            const d = change();
            if (!d) throw new Error('no such computer');
            if (payKey) this.dropChargeQuote('pending:' + payKey);
            if (open) this.setOpenChange(d.id, open);
            return d;
        })();
    }
    // A computer's rebuild under way, for the gateway started after a crash: { kind: 'change', ... }
    // (web/upgrade.js) or { kind: 'rebuild' }
    setOpenChange(id, data, now = Date.now()) {
        this.db.query('INSERT INTO open_changes (desktop_id, data, created_at) VALUES (?, ?, ?) ON CONFLICT(desktop_id) DO UPDATE SET data = excluded.data').run(id, JSON.stringify(data), now);
    }
    closeOpenChange(id) { this.db.query('DELETE FROM open_changes WHERE desktop_id = ?').run(id); }
    openChanges() { return this.db.query('SELECT desktop_id, data FROM open_changes ORDER BY created_at').all().map((r) => ({ id: r.desktop_id, ...JSON.parse(r.data) })); }
    // Atomically clear the pending delivery marker and record the refund quote BEFORE calling
    // accounting.refund, so even a lost refund response bumps ipPayKey and stays replayable.
    // An own size counts it (size_changes), so the same change bought again is a new charge.
    markRefund(payKey, refundKey, workspaceId, amount, description, now = Date.now()) {
        return this.db.transaction(() => {
            const change = /^size:([^:]+):/.exec(payKey);
            if (change) this.bumpSizeChanges(change[1]);
            this.db.query('DELETE FROM charge_quotes WHERE key = ?').run('pending:' + payKey);
            this.db.query('INSERT OR IGNORE INTO charge_quotes (key, workspace_id, amount, description, created_at) VALUES (?, ?, ?, ?, ?)').run(refundKey, workspaceId, amount, description, now);
            return this.db.query('SELECT * FROM charge_quotes WHERE key = ?').get(refundKey);
        })();
    }
    markRefundSettled(refundKey, workspaceId = '', now = Date.now()) {
        this.db.query('INSERT OR IGNORE INTO charge_quotes (key, workspace_id, amount, description, created_at) VALUES (?, ?, 0, ?, ?)').run('settled:' + refundKey, workspaceId, 'settled', now);
    }
    // Unsettled refund quotes for this desktop across periods (replayed idempotently on
    // retry, before desktop deletion, and by the periodic renewal sweep). Keys: refund:<type>:<computer>:...
    refundQuotes(desktopId) { return this.allPendingRefunds().filter((r) => r.key.split(':')[2] === desktopId); }
    allPendingRefunds() {
        return this.db.query(
            `SELECT * FROM charge_quotes
             WHERE substr(key, 1, 7) = 'refund:'
               AND NOT EXISTS (SELECT 1 FROM charge_quotes s WHERE s.key = 'settled:' || charge_quotes.key)
             ORDER BY rowid ASC`
        ).all();
    }
    // Nothing reached accounting for this key (the customer could not pay): a later try
    // may ask the amount of that moment
    dropChargeQuote(key) { this.db.query('DELETE FROM charge_quotes WHERE key = ?').run(key); }

    // Workspace addresses: { workspaceId: slug } for those that have one (one query)
    workspaceSlugs(ids) {
        const list = [...new Set((ids || []).filter(Boolean).map(String))];
        if (!list.length) return {};
        const rows = this.db.query(`SELECT workspace_id, slug FROM workspace_slugs WHERE workspace_id IN (${list.map(() => '?').join(',')})`).all(...list);
        return Object.fromEntries(rows.map(r => [r.workspace_id, r.slug]));
    }

    isWorkspaceSlugFree(slug, workspaceId = null) {
        const r = this.db.query('SELECT workspace_id FROM workspace_slugs WHERE slug = ?').get(String(slug));
        return !r || r.workspace_id === workspaceId;
    }

    // Set or change a workspace's address; 'taken' when another workspace has it
    setWorkspaceSlug(workspaceId, slug, now = Date.now()) {
        if (!workspaceId) throw new Error('workspace is required');
        if (!SessionStore.isWorkspaceSlug(slug)) throw new Error('slug: 3-32 small letters, digits or "-"');
        try {
            this.db.query(`INSERT INTO workspace_slugs (workspace_id, slug, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(workspace_id) DO UPDATE SET slug = excluded.slug, updated_at = excluded.updated_at`).run(String(workspaceId), slug, now);
        } catch (e) {
            if (/UNIQUE/i.test(e.message)) throw new Error('taken');
            throw e;
        }
        return slug;
    }

    create({ ownerId, handle, workspaceId = null, title = null, desktopId = null, now = Date.now() }) {
        if (!ownerId || !SessionStore.isHandle(handle)) throw new Error('owner and a valid handle are required');
        const uid = SessionStore.newId();
        this.db.query(`INSERT INTO sessions (uid, owner_id, handle, workspace_id, title, desktop_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)`).run(uid, ownerId, handle, workspaceId, title ? String(title).slice(0, 80) : null, desktopId, now);
        return this.get(uid);
    }

    get(uid) {
        if (!SessionStore.isSessionId(uid)) return null;
        return fromRow(this.db.query('SELECT * FROM sessions WHERE uid = ?').get(uid));
    }

    listOwned(ownerId) {
        return this.db.query('SELECT * FROM sessions WHERE owner_id = ? ORDER BY created_at DESC').all(ownerId).map(fromRow);
    }

    // Open sessions where the user has an ACL entry
    listSharedWith(userId) {
        return this.db.query(`SELECT s.* FROM sessions s, json_each(s.permissions) p
            WHERE s.closed_at IS NULL AND json_extract(p.value, '$.user_id') = ?
            ORDER BY s.created_at DESC`).all(userId).map(fromRow);
    }

    setPublic(uid, value) {
        if (!PUBLIC_PERMISSIONS.includes(value)) throw new Error('bad public permission');
        // A home computer is lent to named people by invitation only, never by an open link
        const cur = this.get(uid);
        if (value !== 'none' && cur && cur.desktop_id && D.isHome(this.getDesktop(cur.desktop_id))) throw new Error('a home computer has no public link');
        this.db.query('UPDATE sessions SET public_permission = ? WHERE uid = ?').run(value, uid);
        return this.get(uid);
    }

    // level NONE removes the entry; otherwise adds or replaces it
    setPermission(uid, userId, level) {
        if (level !== Level.NONE && !GRANTABLE.includes(level)) throw new Error('bad level');
        return this.db.transaction(() => {
            const s = this.get(uid);
            if (!s) return null;
            const rest = s.permissions.filter(e => e.user_id !== userId);
            const next = level === Level.NONE ? rest : [...rest, { user_id: userId, level }];
            this.db.query('UPDATE sessions SET permissions = ? WHERE uid = ?').run(JSON.stringify(next), uid);
            return this.get(uid);
        })();
    }

    // ---- Invitations by e-mail (web/invites.js) ----
    createInvite({ sessionUid, workspaceId = null, email, level, tokenHash, invitedBy, hours = null, ask = false, uses = 1, now = Date.now() }) {
        const id = SessionStore.newId();
        this.db.query(`INSERT INTO share_invites (id, session_uid, workspace_id, email, level, token_hash, status, invited_by, created_at, access_hours, ask, uses)
            VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?)`).run(id, sessionUid, workspaceId, email, level, tokenHash, invitedBy, now, hours, ask ? 1 : 0, uses);
        return this.inviteById(id);
    }

    // Invitations by e-mail since then: from this person, and to this address
    invitesMailed({ by, to, since }) {
        const n = (column, v) => this.db.query(`SELECT COUNT(*) AS n FROM share_invites WHERE ${column} = ? AND email != '' AND parent_id IS NULL AND created_at > ?`).get(v, since).n;
        return { by: n('invited_by', by), to: n('email', to) };
    }

    // The rows of the people who came by a link for several
    // Open invitations for these addresses (lower case), newer than since, on open sessions
    pendingInvitesFor(emails, since) {
        return this.db.query(`SELECT i.*, s.title FROM share_invites i JOIN sessions s ON s.uid = i.session_uid
            WHERE i.email IN (${emails.map(() => '?').join(',')}) AND i.status = 'pending' AND i.parent_id IS NULL
            AND i.created_at > ? AND s.closed_at IS NULL ORDER BY i.created_at DESC`).all(...emails, since);
    }

    // The owner removes entries that ended from the list (invites.forget). -> how many went
    deleteInvites(ids) {
        if (!ids.length) return 0;
        return this.db.query(`DELETE FROM share_invites WHERE id IN (${ids.map(() => '?').join(',')})`).run(...ids.map(String)).changes;
    }

    invitesOf(parentId) { return this.db.query('SELECT * FROM share_invites WHERE parent_id = ? ORDER BY created_at, rowid').all(String(parentId)); }

    // A person comes by a link for several: their own row under it, or null when the link is full
    // (every row counts but one the owner refused). One transaction: two people at once cannot
    // both take the last place.
    claimUse(parentId, now = Date.now()) {
        return this.db.transaction(() => {
            const p = this.inviteById(parentId);
            if (!p || p.status !== 'pending') return null;
            const taken = this.db.query(`SELECT COUNT(*) AS n FROM share_invites WHERE parent_id = ? AND NOT (status = 'revoked' AND accepted_at IS NULL)`).get(p.id).n;
            if (p.uses > 0 && taken >= p.uses) return null;   // 0: no limit
            const id = SessionStore.newId();
            this.db.query(`INSERT INTO share_invites (id, session_uid, workspace_id, email, level, token_hash, status, invited_by, created_at, access_hours, ask, uses, parent_id)
                VALUES (?, ?, ?, '', ?, ?, 'pending', ?, ?, ?, ?, 1, ?)`).run(id, p.session_uid, p.workspace_id, p.level, 'use:' + id, p.invited_by, now, p.access_hours, p.ask, p.id);
            return this.inviteById(id);
        })();
    }

    // A person pressed Connect on a link that asks the owner: they wait (status 'asking'), known
    // by their id and name. False when it was not pending any more.
    // until: when nobody answering is a no (null: no deadline)
    askInvite(id, userId, now = Date.now(), label = null, until = null) {
        return this.db.transaction(() => {
            const ok = this.db.query(`UPDATE share_invites SET status = 'asking', accepted_by = ?, accepted_label = ? WHERE id = ? AND status = 'pending'`)
                .run(userId, label, String(id)).changes === 1;
            if (ok && until != null) this.db.query('INSERT OR REPLACE INTO share_ask_deadlines (invite_id, until) VALUES (?, ?)').run(String(id), until);
            return ok;
        })();
    }
    askUntil(id) {
        const r = this.db.query('SELECT until FROM share_ask_deadlines WHERE invite_id = ?').get(String(id));
        return r ? r.until : null;
    }

    // People waiting on a link of a home computer (share by link, A1 1.81: the phone answers),
    // with the computer and its device
    homeAskingInvites() {
        return this.db.query(`SELECT i.*, s.desktop_id, d.link_device_id, k.until AS ask_until FROM share_invites i JOIN sessions s ON s.uid = i.session_uid
            JOIN desktops d ON d.id = s.desktop_id LEFT JOIN share_ask_deadlines k ON k.invite_id = i.id WHERE i.status = 'asking' AND s.closed_at IS NULL AND d.kind = 'home'`).all();
    }

    inviteById(id) { return this.db.query('SELECT * FROM share_invites WHERE id = ?').get(String(id)) || null; }
    inviteByTokenHash(hash) { return this.db.query('SELECT * FROM share_invites WHERE token_hash = ?').get(hash) || null; }

    listInvites(sessionUid) {
        return this.db.query('SELECT * FROM share_invites WHERE session_uid = ? ORDER BY created_at DESC, rowid DESC').all(sessionUid);
    }

    // A new invitation for an e-mail replaces the pending ones for it
    revokePendingInvites(sessionUid, email, now = Date.now()) {
        this.db.query(`UPDATE share_invites SET status = 'revoked', revoked_at = ? WHERE session_uid = ? AND email = ? AND status IN ('pending', 'asking')`)
            .run(now, sessionUid, email);
    }

    // The invitee joins: their ACL entry and the invitation's status change together. False when
    // the invitation was not pending any more (a race with a revoke or a second click). A grant
    // the person already has is kept when it is higher (it is never lowered by an invitation).
    acceptInvite(id, userId, now = Date.now(), label = null) {
        return this.db.transaction(() => {
            const inv = this.inviteById(id);
            // pending: they join now; asking: the owner lets in the person who asked, no one else
            if (!inv || !(inv.status === 'pending' || (inv.status === 'asking' && inv.accepted_by === userId))) return false;
            const s = this.get(inv.session_uid);
            if (!s || s.closed_at) return false;
            const entry = levelOf(s.permissions, userId);
            let granted = 0, prior = null;
            if (entry === null || entry < inv.level) {
                // what the person had of their own: the entry, unless another accepted invitation gave it
                const others = this.acceptedLevel(inv.session_uid, userId, id);
                prior = entry !== null && entry > others ? entry : null;
                granted = 1;
                const rest = s.permissions.filter(e => e.user_id !== userId);
                this.db.query('UPDATE sessions SET permissions = ? WHERE uid = ?').run(JSON.stringify([...rest, { user_id: userId, level: inv.level }]), s.uid);
            }
            const until = inv.access_hours ? now + inv.access_hours * 3600_000 : null;
            this.db.query(`UPDATE share_invites SET status = 'accepted', accepted_by = ?, accepted_at = ?, granted = ?, prior_level = ?, access_until = ?, accepted_label = ? WHERE id = ? AND status IN ('pending', 'asking')`)
                .run(userId, now, granted, prior, until, label ?? inv.accepted_label, id);
            return true;
        })();
    }

    // When the next accepted invitation with an end runs out (ms), or null
    nextInviteEnd() {
        const r = this.db.query(`SELECT MIN(access_until) AS t FROM share_invites WHERE status = 'accepted' AND access_until IS NOT NULL`).get();
        return r && r.t != null ? r.t : null;
    }

    // Accepted invitations whose time has run out
    dueInvites(now = Date.now()) {
        return this.db.query(`SELECT * FROM share_invites WHERE status = 'accepted' AND access_until IS NOT NULL AND access_until <= ?`).all(now);
    }

    // Does this person hold an accepted invitation of the session that has not run out? (the
    // gateway asks it for a home computer, where a raw ACL entry is never enough)
    hasInviteAccess(sessionUid, userId, now = Date.now()) {
        const s = this.get(sessionUid);
        if (!s || s.closed_at) return false;
        return !!this.db.query(`SELECT 1 FROM share_invites WHERE session_uid = ? AND accepted_by = ? AND status = 'accepted' AND (access_until IS NULL OR access_until > ?) LIMIT 1`)
            .get(sessionUid, userId, now);
    }

    // When the person's running loan through this session ends (ms): the latest access_until of their accepted
    // invitations; null with none running, or when one has no end (RC-share: a media connection is re-checked then)
    inviteAccessUntil(sessionUid, userId, now = Date.now()) {
        const rows = this.db.query(`SELECT access_until AS until FROM share_invites WHERE session_uid = ? AND accepted_by = ? AND status = 'accepted' AND (access_until IS NULL OR access_until > ?)`)
            .all(sessionUid, userId, now);
        if (!rows.length || rows.some((r) => r.until == null)) return null;
        return Math.max(...rows.map((r) => Number(r.until)));
    }

    // The highest level of the person's other accepted invitations to this session (0: none)
    acceptedLevel(sessionUid, userId, exceptId) {
        const row = this.db.query(`SELECT MAX(level) AS top FROM share_invites WHERE session_uid = ? AND accepted_by = ? AND status = 'accepted' AND id != ?`)
            .get(sessionUid, userId, String(exceptId));
        return row && row.top ? row.top : 0;
    }

    // Revoked: an accepted invitation takes away only the access it gave. The person's level goes
    // back to what they had of their own, or to the level of their other accepted invitations; an
    // entry the owner has changed since is left as the owner set it.
    revokeInvite(id, now = Date.now()) {
        return this.db.transaction(() => {
            const inv = this.inviteById(id);
            if (!inv || inv.status === 'revoked') return inv;
            if (inv.status === 'accepted' && inv.accepted_by && inv.granted) {
                const s = this.get(inv.session_uid);
                if (s && levelOf(s.permissions, inv.accepted_by) === inv.level) {
                    const back = Math.max(inv.prior_level || 0, this.acceptedLevel(inv.session_uid, inv.accepted_by, inv.id));
                    const rest = s.permissions.filter(e => e.user_id !== inv.accepted_by);
                    const next = back === 0 ? rest : [...rest, { user_id: inv.accepted_by, level: back }];
                    this.db.query('UPDATE sessions SET permissions = ? WHERE uid = ?').run(JSON.stringify(next), s.uid);
                }
            }
            this.db.query(`UPDATE share_invites SET status = 'revoked', revoked_at = ? WHERE id = ?`).run(now, id);
            return this.inviteById(id);
        })();
    }

    close(uid, now = Date.now()) {
        this.db.query('UPDATE sessions SET closed_at = ? WHERE uid = ? AND closed_at IS NULL').run(now, uid);
        return this.get(uid);
    }

    // ---- Desktops (docs/SPEC.md 8.1) ------------------------------------------------
    // ipCountry: take a free stock line of that country (all or nothing)
    // formKey: the order form that makes it (create_keys)
    createDesktop({ ownerId, workspaceId = null, ipCountry = null, formKey = null, now = Date.now(), ...fields }) {
        if (!ownerId) throw new Error('owner is required');
        const d = D.validateNew(fields);
        // New orders only (validateNew is also the orchestrator's check for every start and
        // rebuild): Windows is built with a fixed disk (orchestrator WINDOWS_DISK_GB), so an own
        // size would charge for disk it never gets. Linux only for now (review 2026-11-10).
        if (d.vcpus != null && d.kind !== 'plasma') throw new Error('an own size is for Linux for now; Windows comes in packages');
        // Windows only with the owner's own declared license, where it may run (card 73; shared servers only for now)
        if (d.kind === 'windows') {
            const why = D.windowsLicenseError(this.windowsLicense(workspaceId || ownerId, ownerId), 'shared');
            if (why) throw new Error(why);
        }
        const id = SessionStore.newId();
        const hourly = d.billing === 'hourly';
        // Said plainly before the index refuses it (the index stays the guard for two at once)
        const taken = () => new Error('box name is taken: choose another');
        if (D.isBox(d) && this.db.query("SELECT 1 FROM desktops WHERE kind = 'box' AND name = ?").get(d.name)) throw taken();
        try { return this.insertDesktop(id, ownerId, workspaceId, ipCountry, now, d, hourly, formKey); }
        catch (e) { if (D.isBox(d) && /UNIQUE constraint failed: desktops\.name/.test(e.message)) throw taken(); throw e; }
    }

    insertDesktop(id, ownerId, workspaceId, ipCountry, now, d, hourly, formKey) {
        return this.db.transaction(() => {
            this.db.query(`INSERT INTO desktops (id, owner_id, workspace_id, name, kind, tier, proxy, status, created_at, price_list, vcpus, ram_gb, disk_gb, billing_mode, hourly_from, version)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'creating', ?, 2, ?, ?, ?, ?, ?, ?)`).run(id, ownerId, workspaceId || ownerId, d.name, d.kind, d.tier, d.proxy, now, d.vcpus ?? null, d.ramGb ?? null, d.diskGb ?? null, d.billing, hourly ? now : null, d.version ?? null);
            if (ipCountry) this.assignIp(id, ipCountry);
            if (formKey) this.db.query('INSERT INTO create_keys (key, desktop_id) VALUES (?, ?)').run(formKey, id);
            return this.getDesktop(id);
        })();
    }
    // The computer an order form made already, or null
    desktopOfForm(formKey) {
        const r = this.db.query('SELECT desktop_id FROM create_keys WHERE key = ?').get(formKey);
        return r ? this.getDesktop(r.desktop_id) : null;
    }

    // ---- Windows license declarations (card 73) -----------------------------------------
    // A new declaration replaces the old one (fields checked by D.validateWindowsLicense)
    declareWindowsLicense({ workspaceId, userId, type, owned, requestId, now = Date.now() }) {
        if (!workspaceId || !userId || !requestId) throw new Error('workspace, user and request id are required');
        const lic = D.validateWindowsLicense({ type, owned });
        this.db.query(`INSERT INTO windows_licenses (workspace_id, user_id, type, owned, request_id, declared_at) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT (workspace_id, user_id) DO UPDATE SET type = excluded.type, owned = excluded.owned, request_id = excluded.request_id, declared_at = excluded.declared_at`)
            .run(workspaceId, userId, lic.type, lic.owned ? 1 : 0, requestId, now);
        return this.windowsLicense(workspaceId, userId);
    }

    windowsLicense(workspaceId, userId) {
        const r = this.db.query('SELECT type, owned, request_id, declared_at FROM windows_licenses WHERE workspace_id = ? AND user_id = ?').get(workspaceId, userId);
        return r ? { type: r.type, owned: !!r.owned, requestId: r.request_id, declaredAt: r.declared_at } : null;
    }

    // Refuses what only a cloud computer has (price, package, size, IP, status moves)
    notHome(id) {
        const d = this.getDesktop(id);
        if (D.isHome(d)) throw new Error('not for a home computer');
        return d;
    }

    setPaidUntil(id, t) {
        return this.db.transaction(() => {
            this.notHome(id);
            this.db.query('UPDATE desktops SET paid_until = ?, unpaid_since = NULL, delete_grace_until = NULL WHERE id = ?').run(t, id);
            return this.noteIpPaid(id);
        })();
    }

    // The month just paid includes the computer's residential IP: its IP payment of this period is
    // known as made, for 0 more, so taking the IP off and putting one back is not charged again.
    // The key names the period, so the mark ends with it.
    noteIpPaid(id, now = Date.now()) {
        const d = this.getDesktop(id);
        if (d && d.paid_until && (d.ip_country || d.proxy)) this.chargeQuote(`ip:${id}:${d.paid_until}`, d.workspace_id || d.owner_id, 0, 'residential IP: paid with the month', now);
        return d;
    }

    // Computers being made (at the start of a gateway: nothing is making them any more)
    // listStuckFirstMonth: whose first month was being paid when the gateway stopped: never built, and nothing
    // is making them (the caller knows which ones are). Made before `before`.
    listStuckBuilds() {
        return this.db.query(`SELECT *, ${ADDONS_SQL} FROM desktops WHERE status = 'creating' AND kind != 'home' ORDER BY created_at`).all();
    }
    listStuckFirstMonth(before) {
        return this.db.query(`SELECT * FROM desktops WHERE status = 'creating' AND billing_mode = 'monthly' AND paid_until IS NULL AND kind != 'home' AND created_at < ?`).all(before);
    }

    markUnpaid(id, now = Date.now()) {
        this.notHome(id);
        this.db.query('UPDATE desktops SET unpaid_since = COALESCE(unpaid_since, ?) WHERE id = ?').run(now, id);
    }

    clearUnpaid(id) {
        this.db.query('UPDATE desktops SET unpaid_since = NULL, delete_grace_until = NULL WHERE id = ?').run(id);
    }

    // Hourly rental (web/hourly.js): the settled instant, its exact cost, the pending period,
    // the warning. Only the fields given change.
    saveHourly(id, { from, accrued, pending, warned, runUntil, startAt } = {}) {
        const sets = [], args = [];
        if (runUntil !== undefined) { sets.push('hourly_run_until = ?'); args.push(runUntil); }
        if (startAt !== undefined) { sets.push('hourly_start_at = ?'); args.push(startAt); }
        if (from !== undefined) { sets.push('hourly_from = ?'); args.push(from); }
        if (accrued !== undefined) { sets.push('hourly_accrued = ?'); args.push(accrued); }
        if (pending !== undefined) { sets.push('hourly_pending = ?'); args.push(pending ? JSON.stringify(pending) : null); }
        if (warned !== undefined) { sets.push('hourly_warned = ?'); args.push(warned ? 1 : 0); }
        if (sets.length) this.db.query(`UPDATE desktops SET ${sets.join(', ')} WHERE id = ?`).run(...args, id);
    }

    // A computer becomes hourly from `from` (now, or the end of its paid month): nothing owed,
    // no paid period, no warning
    startHourly(id, from) {
        this.notHome(id);
        this.db.query(`UPDATE desktops SET billing_mode = 'hourly', hourly_from = ?, hourly_accrued = 0, hourly_pending = NULL,
            hourly_warned = 0, hourly_run_until = NULL, switch_to = NULL, paid_until = NULL, unpaid_since = NULL, delete_grace_until = NULL, billing_changes = billing_changes + 1 WHERE id = ?`).run(from, id);
        return this.getDesktop(id);
    }

    // A computer becomes monthly, paid until `paidUntil` (the switch settled its hourly time)
    startMonthly(id, paidUntil) {
        return this.db.transaction(() => {
            this.notHome(id);
            this.db.query(`UPDATE desktops SET billing_mode = 'monthly', paid_until = ?, hourly_from = NULL, hourly_accrued = 0,
                hourly_pending = NULL, hourly_warned = 0, hourly_run_until = NULL, switch_to = NULL, unpaid_since = NULL, delete_grace_until = NULL, billing_changes = billing_changes + 1 WHERE id = ?`).run(paidUntil, id);
            return this.noteIpPaid(id);
        })();
    }

    // A monthly computer's pending switch: 'hourly' or null (cancelled)
    setSwitchTo(id, value) {
        this.notHome(id);
        this.db.query('UPDATE desktops SET switch_to = ? WHERE id = ?').run(value, id);
        return this.getDesktop(id);
    }

    // The last day of grace after a payment failed on the deletion day (NULL: none)
    setDeleteGrace(id, until) {
        this.notHome(id);
        this.db.query('UPDATE desktops SET delete_grace_until = ? WHERE id = ?').run(until, id);
        return this.getDesktop(id);
    }

    // ---- Messages to owners outside the panel (web/notices.js) ----
    // Queues a message once: false when this owner, kind and subject already have a row
    addNotice({ ownerId, workspaceId, desktopId, kind, subject, data, now }) {
        const r = this.db.query(`INSERT OR IGNORE INTO owner_notices (owner_id, workspace_id, desktop_id, kind, subject, data, status, attempts, next_at, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?)`).run(ownerId, workspaceId || null, desktopId || null, kind, subject, JSON.stringify(data || {}), now, now);
        return r.changes > 0;
    }

    // Messages still to send whose time has come, oldest first
    dueNotices(now, limit = 20) {
        return this.db.query(`SELECT * FROM owner_notices WHERE status = 'pending' AND next_at <= ? ORDER BY id LIMIT ?`).all(now, limit);
    }

    // Pending messages queued before `before` become expired (never sent). -> how many
    expireNoticesBefore(before) {
        return this.db.query(`UPDATE owner_notices SET status = 'expired' WHERE status = 'pending' AND created_at < ?`).run(before).changes;
    }

    expireNotice(id) {
        this.db.query(`UPDATE owner_notices SET status = 'expired' WHERE id = ?`).run(id);
    }

    // Finished rows (sent, failed, expired) queued before `before` are deleted. -> how many
    purgeNoticesBefore(before) {
        return this.db.query(`DELETE FROM owner_notices WHERE status IN ('sent', 'failed', 'expired') AND created_at < ?`).run(before).changes;
    }

    markNoticeSent(id, now) {
        this.db.query(`UPDATE owner_notices SET status = 'sent', sent_at = ? WHERE id = ?`).run(now, id);
    }

    retryNotice(id, attempts, nextAt) {
        this.db.query('UPDATE owner_notices SET attempts = ?, next_at = ? WHERE id = ?').run(attempts, nextAt, id);
    }

    failNotice(id, attempts) {
        this.db.query(`UPDATE owner_notices SET status = 'failed', attempts = ? WHERE id = ?`).run(attempts, id);
    }

    noticeRows() {
        return this.db.query('SELECT * FROM owner_notices ORDER BY id').all();
    }

    // Monthly computers that are unpaid (web/unpaid.js); never a home computer
    listUnpaidMonthly() {
        return this.db.query(`SELECT *, ${ADDONS_SQL} FROM desktops WHERE billing_mode = 'monthly' AND unpaid_since IS NOT NULL AND kind != 'home' ORDER BY unpaid_since`).all();
    }

    // Was the owner warned about the unpaid period that began at `unpaidSince`? The warning is an
    // event (billing.unpaid_warning, web/unpaid.js), so no column is needed
    warnedSince(id, unpaidSince) {
        return this.warnedAt(id, unpaidSince) != null;
    }

    // The instant of the first unpaid warning of this unpaid period (null: not warned yet)
    warnedAt(id, unpaidSince) {
        const r = this.db.query("SELECT MIN(at) AS at FROM events WHERE type = 'billing.unpaid_warning' AND desktop_id = ? AND at >= ?").get(id, unpaidSince);
        return r && r.at != null ? r.at : null;
    }

    // Hourly computers (never a home computer)
    listHourly() {
        return this.db.query(`SELECT *, ${ADDONS_SQL} FROM desktops WHERE billing_mode = 'hourly' AND kind != 'home' ORDER BY created_at`).all();
    }

    // Monthly computers whose paid month has ended and that switch to hourly
    listSwitchDue(now = Date.now()) {
        return this.db.query(`SELECT *, ${ADDONS_SQL} FROM desktops WHERE billing_mode = 'monthly' AND switch_to = 'hourly' AND paid_until IS NOT NULL AND paid_until <= ? AND kind != 'home' ORDER BY paid_until`).all(now);
    }

    // Monitoring (web/metrics.js): computers by status, and the running ones
    countDesktopsByStatus() {
        return this.db.query(`SELECT status, COUNT(*) AS n FROM desktops WHERE kind != 'home' GROUP BY status ORDER BY status`).all();
    }

    listRunningDesktops() {
        return this.db.query(`SELECT *, ${ADDONS_SQL} FROM desktops WHERE status = 'running' AND kind != 'home'`).all();
    }

    // Billed desktops whose paid period has ended (never a home computer: I11)
    listDue(now = Date.now()) {
        return this.db.query(`SELECT *, ${ADDONS_SQL} FROM desktops WHERE paid_until IS NOT NULL AND paid_until <= ? AND kind != 'home' ORDER BY paid_until`).all(now);
    }

    // A new package (upgrade); the caller checks the direction (desktops.upgradeError)
    setDesktopTier(id, tier) {
        if (!D.tierOf(tier)) throw new Error('tier must be one of ' + Object.keys(D.TIERS).join(', '));
        if (!this.notHome(id)) return null;
        this.db.query('UPDATE desktops SET tier = ? WHERE id = ?').run(tier, id);
        return this.getDesktop(id);
    }

    // A computer's own configuration (null: back to its package). The disk only grows: a
    // smaller one could cut off files. Returns the record, null for an unknown computer.
    // Counts a size change that was paid but not saved (a retry must not reuse its charge key)
    bumpSizeChanges(id) { this.db.query('UPDATE desktops SET size_changes = size_changes + 1 WHERE id = ?').run(id); }

    setDesktopConfig(id, cfg, { force = false } = {}) {
        const d = this.notHome(id);
        if (!d) return null;
        if (cfg == null) {
            this.db.query('UPDATE desktops SET vcpus = NULL, ram_gb = NULL, disk_gb = NULL, size_changes = size_changes + 1 WHERE id = ?').run(id);
            return this.getDesktop(id);
        }
        const c = D.validateConfig(cfg, d.kind);
        if (!force && c.diskGb < D.resourcesOf(d).diskGb) throw new Error('disk can only grow');
        this.db.query('UPDATE desktops SET vcpus = ?, ram_gb = ?, disk_gb = ?, size_changes = size_changes + 1 WHERE id = ?').run(c.vcpus, c.ramGb, c.diskGb, id);
        return this.getDesktop(id);
    }

    renameDesktop(id, name) {
        const n = D.validName(name);
        const cur = this.getDesktop(id);
        if (!cur) return null;
        // Its name is its web address: paired devices know the box by it
        if (D.isBox(cur)) throw new Error('a box keeps its name: it is its web address');
        this.db.query('UPDATE desktops SET name = ? WHERE id = ?').run(n, id);
        return this.getDesktop(id);
    }

    getSettings(userId) {
        const r = this.db.query('SELECT data FROM user_settings WHERE user_id = ?').get(String(userId || ''));
        return r ? JSON.parse(r.data) : null;
    }

    setSettings(userId, data, now = Date.now()) {
        if (!userId) throw new Error('user is required');
        this.db.query(`INSERT INTO user_settings (user_id, data, updated_at) VALUES (?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`).run(userId, JSON.stringify(data), now);
        return data;
    }

    // Each desktop row also carries its shared line's country (shared_country), in the same
    // query, so a list costs one query, not one per computer
    getDesktop(id) {
        if (!SessionStore.isDesktopId(id)) return null;
        return this.db.query(`SELECT *, ${SHARED_COUNTRY}, ${ADDONS_SQL}, ${SCREEN_SQL} FROM desktops WHERE id = ?`).get(id) || null;
    }

    // An AI coding box by its name, which is its web address (unique: migration 28). Boxes only:
    // a computer of that name is never reached by a box address (web/box-edge.js).
    getBoxByName(name) {
        if (typeof name !== 'string' || !name) return null;
        return this.db.query("SELECT * FROM desktops WHERE kind = 'box' AND name = ?").get(name) || null;
    }

    listWorkspaceDesktops(workspaceId) {
        return this.db.query(`SELECT *, ${SHARED_COUNTRY}, ${ADDONS_SQL} FROM desktops WHERE workspace_id = ? ORDER BY created_at DESC`).all(String(workspaceId || ''));
    }

    listDesktops(ownerId) {
        return this.db.query(`SELECT *, ${SHARED_COUNTRY}, ${ADDONS_SQL} FROM desktops WHERE owner_id = ? ORDER BY created_at DESC`).all(ownerId);
    }

    // The computer's own user, as the orchestrator answered it (migration 30). Kept only for a
    // computer the orchestrator builds, and only a plain Linux user name. -> true when it changed
    setDesktopOsUser(id, user) {
        if (!D.validOsUser(user)) return false;
        const d = this.getDesktop(id);
        if (!d || D.isHome(d) || d.os_user === user) return false;
        this.db.query('UPDATE desktops SET os_user = ? WHERE id = ?').run(user, id);
        return true;
    }

    // Can an Android computer take files (migration 36), as the orchestrator answered. Only an
    // Android computer; on: a boolean. -> true when it changed
    setDesktopAndroidFiles(id, on) {
        if (typeof on !== 'boolean') return false;
        const d = this.getDesktop(id);
        if (!d || d.kind !== 'android' || d.android_files === (on ? 1 : 0)) return false;
        this.db.query(`INSERT INTO android_files (desktop_id, "on", updated_at) VALUES (?, ?, ?)
            ON CONFLICT(desktop_id) DO UPDATE SET "on" = excluded."on", updated_at = excluded.updated_at`).run(id, on ? 1 : 0, Date.now());
        return true;
    }

    // A cloud computer's screen path (migration 34; docs/cloud-own-screen.md). Only a Linux cloud
    // computer has one. -> true when it changed
    setDesktopScreenPath(id, path) {
        if (!D.SCREEN_PATHS.includes(path)) throw new Error('screen path must be guacd or link');
        const d = this.getDesktop(id);
        if (!d || d.kind !== 'plasma') throw new Error('only a Linux cloud computer has a screen path');
        if (d.screen_path === path) return false;
        this.db.query(`INSERT INTO cloud_screens (desktop_id, screen_path, updated_at) VALUES (?, ?, ?)
            ON CONFLICT(desktop_id) DO UPDATE SET screen_path = excluded.screen_path, updated_at = excluded.updated_at`).run(id, path, Date.now());
        return true;
    }

    // The enrolment the gateway made for a cloud computer's connector (null: none). Only a Linux
    // cloud computer without a device has one
    setDesktopEnrolment(id, enrolmentId) {
        const d = this.getDesktop(id);
        if (!d || d.kind !== 'plasma') throw new Error('only a Linux cloud computer has a connector');
        this.db.query(`INSERT INTO cloud_screens (desktop_id, screen_path, enrolment_id, updated_at) VALUES (?, 'guacd', ?, ?)
            ON CONFLICT(desktop_id) DO UPDATE SET enrolment_id = excluded.enrolment_id, updated_at = excluded.updated_at`).run(id, enrolmentId, Date.now());
        return true;
    }

    // link approved the connector of a cloud computer: its device, and the enrolment is over.
    // A device is given to one computer only (the unique index on link_device_id)
    setDesktopLinkDevice(id, deviceId) {
        if (!D.DEVICE_ID_RE.test(String(deviceId || ''))) throw new Error('bad device id');
        const d = this.getDesktop(id);
        if (!d || d.kind !== 'plasma') throw new Error('only a Linux cloud computer has a connector');
        return this.db.transaction(() => {
            this.db.query('UPDATE desktops SET link_device_id = ? WHERE id = ?').run(deviceId, id);
            this.db.query('UPDATE cloud_screens SET enrolment_id = NULL WHERE desktop_id = ?').run(id);
            return true;
        })();
    }

    setDesktopStatus(id, status) {
        return this.db.transaction(() => {
            const d = this.notHome(id);
            if (!d) return null;
            if (!D.canMove(d.status, status)) throw new Error(`status ${d.status} -> ${status} is not allowed`);
            this.db.query('UPDATE desktops SET status = ? WHERE id = ?').run(status, id);
            return this.getDesktop(id);
        })();
    }

    // The record goes, and every session into it is closed (its links stop working)
    deleteDesktop(id, now = Date.now()) {
        this.notHome(id);       // a home computer goes by removeHomeDesktop (its revocation is queued)
        this.db.transaction(() => {
            this.db.query('UPDATE sessions SET closed_at = ? WHERE desktop_id = ? AND closed_at IS NULL').run(now, id);
            this.db.query('UPDATE ip_stock SET desktop_id = NULL WHERE desktop_id = ?').run(id);
            this.db.query('DELETE FROM desktop_addons WHERE desktop_id = ?').run(id);
            this.db.query('DELETE FROM android_files WHERE desktop_id = ?').run(id);
            this.db.query('DELETE FROM open_changes WHERE desktop_id = ?').run(id);
            this.db.query('DELETE FROM create_keys WHERE desktop_id = ?').run(id);
            this.db.query('DELETE FROM desktops WHERE id = ?').run(id);
        })();
    }

    // ---- Home computers (docs/PLAN-home-computer.md 4.6) ------------------------------
    // Made when the user approves an enrolment (G2). At most HOME_PER_WORKSPACE per
    // workspace, counted in the same transaction as the insert.
    createHomeDesktop({ ownerId, workspaceId, now = Date.now(), ...fields }) {
        if (!ownerId) throw new Error('owner is required');
        if (!workspaceId) throw new Error('workspace is required');
        const h = D.validateHome(fields);
        const id = SessionStore.newId();
        return this.db.transaction(() => {
            // a device revoked here (removed, refused, or unlinked from the computer before its
            // record was made) never becomes a computer: checked in the insert's transaction
            if (this.db.query('SELECT 1 FROM link_revocations WHERE device_id = ?').get(h.linkDeviceId)) {
                const e = new Error('this device was removed');
                e.code = 'device_revoked';
                throw e;
            }
            const n = this.db.query(`SELECT COUNT(*) AS n FROM desktops WHERE workspace_id = ? AND kind = 'home'`).get(workspaceId).n;
            if (n >= D.HOME_PER_WORKSPACE) {
                const e = new Error(`at most ${D.HOME_PER_WORKSPACE} home computers per workspace`);
                e.code = 'home_limit';
                throw e;
            }
            this.db.query(`INSERT INTO desktops (id, owner_id, workspace_id, name, kind, tier, proxy, status, created_at, price_list, link_device_id, home_os, home_protocol)
                VALUES (?, ?, ?, ?, ?, 'none', NULL, ?, ?, 0, ?, ?, ?)`).run(id, ownerId, workspaceId, h.name, D.HOME_KIND, D.HOME_STATUS, now, h.linkDeviceId, h.homeOs, h.homeProtocol);
            return this.getDesktop(id);
        })();
    }

    listHomeDesktops() {
        return this.db.query(`SELECT *, ${ADDONS_SQL} FROM desktops WHERE kind = 'home' ORDER BY created_at`).all();
    }

    // The record goes at once (Open fails even while link is down), and its device's
    // revocation is queued in the same transaction. null: no such home computer.
    removeHomeDesktop(id, { reason, userId = null, requestId = null, now = Date.now() } = {}) {
        if (!reason) throw new Error('reason is required');
        return this.db.transaction(() => {
            const d = this.getDesktop(id);
            if (!D.isHome(d)) return null;
            this.db.query('UPDATE sessions SET closed_at = ? WHERE desktop_id = ? AND closed_at IS NULL').run(now, id);
            this.db.query('DELETE FROM desktops WHERE id = ?').run(id);
            // PROTOCOL 2.1 request id; anything else is replaced, so every try can be sent
            const rid = /^[A-Za-z0-9_-]{1,64}$/.test(String(requestId || '')) ? requestId : ('revoke-' + SessionStore.newId());
            if (d.link_device_id) {
                // A device revoked before (an old row) is queued again, never taken as done
                // The caller makes the first try at once; the retry loop waits 30 s, so the two never race
                this.queueRevocation({ deviceId: d.link_device_id, desktopId: d.id, workspaceId: d.workspace_id, userId: userId || d.owner_id, name: d.name, reason, requestId: rid, now });
            }
            return { desktop: d, deviceId: d.link_device_id || null, requestId: rid };
        })();
    }

    // A device link must forget: queued until link answers 204 (also a device approved at link
    // whose computer could not be made here, task G2). A device queued before is queued again,
    // never taken as done. The caller makes the first try at once; the retry loop waits 30 s.
    queueRevocation({ deviceId, desktopId = null, workspaceId = null, userId = null, name = null, reason, requestId, now = Date.now() }) {
        if (!D.DEVICE_ID_RE.test(String(deviceId || ''))) throw new Error('bad device id');
        if (!reason) throw new Error('reason is required');
        const rid = /^[A-Za-z0-9_-]{1,64}$/.test(String(requestId || '')) ? requestId : ('revoke-' + SessionStore.newId());
        this.db.query(`INSERT INTO link_revocations (device_id, desktop_id, workspace_id, user_id, reason, request_id, created_at, next_at, name)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(device_id) DO UPDATE SET desktop_id = excluded.desktop_id, workspace_id = excluded.workspace_id, user_id = excluded.user_id,
                reason = excluded.reason, request_id = excluded.request_id, created_at = excluded.created_at, attempts = 0, last_error = NULL, next_at = excluded.next_at, done_at = NULL, name = excluded.name`)
            .run(deviceId, desktopId, workspaceId, userId, String(reason).slice(0, 40), rid, now, now + 30000, name == null ? null : String(name).slice(0, 60));
        return rid;
    }

    getHomeDesktopByDevice(deviceId) {
        if (!D.DEVICE_ID_RE.test(String(deviceId || ''))) return null;
        return this.db.query(`SELECT *, ${ADDONS_SQL} FROM desktops WHERE link_device_id = ? AND kind = 'home'`).get(deviceId) || null;
    }

    // ---- "Add my computer" (task G2): link's enrolment, bound to the user who started it ----
    createHomeEnrolment({ id, userId, workspaceId, requestId, now = Date.now() }) {
        if (!userId || !workspaceId || !id) throw new Error('enrolment, user and workspace are required');
        // kept a day: link answers a finished one for 15 minutes only (PROTOCOL 4.1)
        this.db.query('DELETE FROM home_enrolments WHERE created_at < ?').run(now - 24 * 3600 * 1000);
        // idempotent (two approvals at once of one browser link): the same person and workspace
        // get the record already there; anyone else is refused (code 'not_yours')
        this.db.query('INSERT INTO home_enrolments (id, user_id, workspace_id, request_id, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING').run(id, userId, workspaceId, requestId, now);
        const row = this.getHomeEnrolment(id);
        if (row.user_id !== userId || row.workspace_id !== workspaceId) throw Object.assign(new Error('the request belongs to another person or workspace'), { code: 'not_yours' });
        return row;
    }

    // The user refused or closed it; kept until link has the answer (home.js finish)
    markHomeEnrolmentRefusing(id) {
        this.db.query("UPDATE home_enrolments SET state = 'refusing' WHERE id = ? AND closed_at IS NULL").run(String(id));
    }

    // A revocation of this device, waiting or done: such a device never becomes a computer
    revocationOf(deviceId) {
        return this.db.query('SELECT * FROM link_revocations WHERE device_id = ?').get(String(deviceId || '')) || null;
    }

    // Still open here and started before `before` (home.js reconcile)
    openHomeEnrolments(before) {
        return this.db.query('SELECT * FROM home_enrolments WHERE closed_at IS NULL AND created_at < ? ORDER BY created_at').all(before);
    }

    // A person's requests still open here and made after `since` (task G3: at most 2 per person)
    countOpenHomeEnrolments(userId, since) {
        return this.db.query('SELECT COUNT(*) AS n FROM home_enrolments WHERE user_id = ? AND closed_at IS NULL AND created_at > ?').get(String(userId || ''), since).n;
    }

    getHomeEnrolment(id) {
        return this.db.query('SELECT * FROM home_enrolments WHERE id = ?').get(String(id || '')) || null;
    }

    // Finished: approved (with its computer), refused, expired, cancelled. Only the first close
    // counts (-> true), so its event is recorded once.
    closeHomeEnrolment(id, { state, desktopId = null, now = Date.now() }) {
        return this.db.query('UPDATE home_enrolments SET state = ?, desktop_id = ?, closed_at = ? WHERE id = ? AND closed_at IS NULL')
            .run(String(state), desktopId, now, String(id)).changes > 0;
    }

    // Not yet taken by link; dueAt: only those whose next try is due
    pendingRevocations(dueAt = null) {
        if (dueAt == null) return this.db.query('SELECT * FROM link_revocations WHERE done_at IS NULL ORDER BY created_at').all();
        return this.db.query('SELECT * FROM link_revocations WHERE done_at IS NULL AND next_at <= ? ORDER BY created_at').all(dueAt);
    }

    // Only the try with this request id (a late answer never closes a row queued again)
    revocationDone(deviceId, requestId, now = Date.now()) {
        this.db.query('UPDATE link_revocations SET attempts = attempts + 1, last_error = NULL, done_at = ? WHERE device_id = ? AND request_id = ?').run(now, deviceId, requestId);
    }

    // Next try after 30 s, doubling to at most an hour
    revocationFailed(deviceId, error, now = Date.now()) {
        const r = this.db.query('SELECT attempts FROM link_revocations WHERE device_id = ?').get(deviceId);
        const wait = Math.min(30000 * 2 ** Math.min(r ? r.attempts : 0, 7), 3600000);
        this.db.query('UPDATE link_revocations SET attempts = attempts + 1, last_error = ?, next_at = ? WHERE device_id = ?').run(String(error || '').slice(0, 300), now + wait, deviceId);
    }

    // ---- Interest in coming-soon items ------------------------------------------------
    setInterest(userId, item, want, now = Date.now()) {
        if (!INTEREST_ITEMS.includes(item)) throw new Error('unknown item');
        if (want) this.db.query('INSERT OR IGNORE INTO interest (user_id, item, created_at) VALUES (?, ?, ?)').run(userId, item, now);
        else this.db.query('DELETE FROM interest WHERE user_id = ? AND item = ?').run(userId, item);
    }

    interestsOf(userId) {
        return this.db.query('SELECT item FROM interest WHERE user_id = ? ORDER BY item').all(userId).map(r => r.item);
    }

    interestCounts() {
        return Object.fromEntries(this.db.query('SELECT item, COUNT(*) AS n FROM interest GROUP BY item ORDER BY item').all().map(r => [r.item, Number(r.n)]));
    }

    // ---- IP stock (docs/SPEC.md 9.2 D4): residential lines, one computer each; shared
    // datacenter lines, for every computer without its own ---------------------------
    addIp({ country, proxy, shared = false, now = Date.now() }) {
        const c = D.validCountry(country), p = D.validProxy(proxy);
        if (this.db.query('SELECT 1 FROM ip_stock WHERE proxy = ?').get(p.url)) throw new Error('this proxy is already in the stock');
        const id = SessionStore.newId();
        this.db.query('INSERT INTO ip_stock (id, country, proxy, desktop_id, shared, created_at) VALUES (?, ?, ?, NULL, ?, ?)').run(id, c, p.url, shared ? 1 : 0, now);
        return id;
    }

    // For the owner's stock page: where each line goes, never its sign-in
    listIpStock() {
        return this.db.query(`SELECT s.*, (SELECT COUNT(*) FROM desktops d WHERE d.shared_line = s.id) AS users
            FROM ip_stock s ORDER BY s.shared, s.country, s.rowid`).all()
            .map(r => ({ id: r.id, country: r.country, host: D.validProxy(r.proxy).host, shared: !!r.shared, source: r.source ? r.source.split(':')[0] : null, desktopId: r.desktop_id, users: Number(r.users), createdAt: r.created_at }));
    }

    // Countries a new desktop can pick, with free residential lines
    ipCountries() {
        return this.db.query(`SELECT country, SUM(desktop_id IS NULL) AS free FROM ip_stock WHERE shared = 0 GROUP BY country ORDER BY country`).all()
            .map(r => ({ country: r.country, free: Number(r.free) }));
    }

    // A residential line in use stays. A shared one may go: its computers keep it until they
    // are built again, then take another (egressOf).
    removeIp(id) {
        const r = this.db.query('SELECT desktop_id FROM ip_stock WHERE id = ?').get(String(id || ''));
        if (!r) return false;
        if (r.desktop_id) throw new Error('this line is in use by a desktop');
        this.db.query('DELETE FROM ip_stock WHERE id = ?').run(id);
        return true;
    }

    // The proxy a desktop is built with: its own line, else its shared line, else the least
    // used shared line (kept from then on: sites see one IP, not a new one each start).
    // null: no shared line at all, so it goes out directly, as before there were any.
    egressOf(desktopId) {
        return this.db.transaction(() => {
            const d = this.getDesktop(desktopId);
            if (!d || D.isHome(d)) return null;
            if (d.proxy) return d.proxy;
            const line = (d.shared_line && this.db.query('SELECT id, proxy FROM ip_stock WHERE id = ? AND shared = 1').get(d.shared_line))
                || this.db.query(`SELECT s.id, s.proxy FROM ip_stock s LEFT JOIN desktops d ON d.shared_line = s.id
                    WHERE s.shared = 1 GROUP BY s.id ORDER BY COUNT(d.id), s.rowid LIMIT 1`).get();
            const want = line ? line.id : null;
            if (want !== d.shared_line) this.db.query('UPDATE desktops SET shared_line = ? WHERE id = ?').run(want, d.id);
            return line ? line.proxy : null;
        })();
    }

    // Make the shared lines of `source` match a provider's list ([{source, country, proxy}]):
    // new ones added, changed ones updated, the rest removed. Computers on a removed line
    // keep it until they are built again (as with removeIp). Lines added by hand stay.
    syncSharedLines(source, lines, now = Date.now()) {
        return this.db.transaction(() => {
            const prefix = source + ':';
            const have = new Map(this.db.query('SELECT id, source, country, proxy FROM ip_stock WHERE substr(source, 1, ?) = ?')
                .all(prefix.length, prefix).map(r => [r.source, r]));
            const keep = new Set();
            const n = { added: 0, updated: 0, removed: 0, skipped: 0 };
            for (const l of lines) {
                let c, p;
                try { c = D.validCountry(l.country); p = D.validProxy(l.proxy).url; } catch (e) { n.skipped++; continue; }
                if (!String(l.source).startsWith(prefix)) { n.skipped++; continue; }
                keep.add(l.source);
                const row = have.get(l.source);
                try {
                    if (row) {
                        if (row.proxy !== p || row.country !== c) { this.db.query('UPDATE ip_stock SET proxy = ?, country = ? WHERE id = ?').run(p, c, row.id); n.updated++; }
                    } else {
                        this.db.query('INSERT INTO ip_stock (id, country, proxy, desktop_id, shared, source, created_at) VALUES (?, ?, ?, NULL, 1, ?, ?)')
                            .run(SessionStore.newId(), c, p, l.source, now);
                        n.added++;
                    }
                } catch (e) { n.skipped++; }    // the same proxy is already in the stock
            }
            for (const [src, row] of have) {
                if (!keep.has(src)) { this.db.query('DELETE FROM ip_stock WHERE id = ?').run(row.id); n.removed++; }
            }
            return n;
        })();
    }

    // How many computers ride on shared lines: all without their own IP
    sharedDemand() {
        return Number(this.db.query(`SELECT COUNT(*) AS n FROM desktops WHERE proxy IS NULL AND kind != 'home'`).get().n);
    }

    // The add-on's row of a computer: { addon, state, included, seq, since }, or null (never switched)
    addonRow(desktopId, addon) {
        const r = this.db.query('SELECT addon, state, included, seq, since FROM desktop_addons WHERE desktop_id = ? AND addon = ?').get(desktopId, addon);
        return r ? { addon: r.addon, state: r.state, included: !!r.included, seq: r.seq, since: r.since } : null;
    }

    // Switch an add-on on or off: one change, counted (seq). A paid add-on switched on is not
    // included. Returns the computer.
    setAddon(desktopId, addon, on, now = Date.now()) {
        return this.db.transaction(() => {
            this.notHome(desktopId);
            const cur = this.addonRow(desktopId, addon);
            const state = on ? 'on' : 'off';
            if (cur) this.db.query('UPDATE desktop_addons SET state = ?, included = 0, seq = seq + 1, since = ? WHERE desktop_id = ? AND addon = ?').run(state, now, desktopId, addon);
            else this.db.query('INSERT INTO desktop_addons (desktop_id, addon, state, included, seq, since) VALUES (?, ?, ?, 0, 1, ?)').run(desktopId, addon, state, now);
            return this.getDesktop(desktopId);
        })();
    }

    // Give a desktop a free line of `country` (null: none); its old line goes back.
    // Refused without change when no line is free. When `deliveredPayKey` is given, clears its
    // pending marker atomically so the paid key is never refunded on a later empty-stock race.
    assignIp(desktopId, country, deliveredPayKey = null) {
        return this.db.transaction(() => {
            const d = this.notHome(desktopId);
            if (!d) return null;
            const c = country ? D.validCountry(country) : null;
            if (c && d.ip_country === c) throw new Error(`the desktop already has an IP in ${c}`);
            let line = null;
            if (c) {
                line = this.db.query('SELECT id, proxy FROM ip_stock WHERE country = ? AND shared = 0 AND desktop_id IS NULL ORDER BY rowid LIMIT 1').get(c);
                if (!line) throw new Error(`no free IP in ${c}`);
            }
            this.db.query('UPDATE ip_stock SET desktop_id = NULL WHERE desktop_id = ?').run(d.id);
            if (line) this.db.query('UPDATE ip_stock SET desktop_id = ? WHERE id = ?').run(d.id, line.id);
            // Its own line replaces the shared one; without one it takes a shared line again
            this.db.query('UPDATE desktops SET proxy = ?, ip_country = ?, shared_line = NULL WHERE id = ?').run(line ? line.proxy : null, c, d.id);
            if (deliveredPayKey) {
                this.db.query('DELETE FROM charge_quotes WHERE key = ?').run('pending:' + deliveredPayKey);
            }
            return this.getDesktop(d.id);
        })();
    }

    // Number of unassigned residential stock lines for a country (used before taking payment)
    freeIpCount(country) {
        const c = D.validCountry(country);
        const r = this.db.query('SELECT COUNT(*) AS n FROM ip_stock WHERE country = ? AND shared = 0 AND desktop_id IS NULL').get(c);
        return r ? r.n : 0;
    }

    // ---- Platform owner's panel (web/admin.js) ----
    // Cloud computers only: a home computer is its adder's alone (plan 3.1 H3)
    listAllDesktops() {
        return this.db.query(`SELECT *, ${SHARED_COUNTRY}, ${ADDONS_SQL}, ${SCREEN_SQL} FROM desktops WHERE kind != 'home' ORDER BY created_at DESC`).all();
    }

    // Every workspace with computers or code uses (not ids from events: a mistyped top-up
    // target would show up as a workspace; review 2026-11-10)
    workspaceIds() {
        return this.db.query(`SELECT workspace_id AS id FROM desktops WHERE workspace_id IS NOT NULL
            UNION SELECT workspace_id FROM voucher_uses`).all().map(r => r.id);
    }

    // Events: kept 90 days. detail: a small object (never secrets or customer content)
    addEvent({ type, result = null, workspace = null, desktop = null, user = null, detail = null }, now = Date.now()) {
        this.db.query('INSERT INTO events (at, type, result, workspace_id, desktop_id, user_id, detail) VALUES (?, ?, ?, ?, ?, ?, ?)')
            .run(now, String(type), result, workspace, desktop, user, detailJson(detail));
        if (Math.random() < 0.01) this.db.query('DELETE FROM events WHERE at < ?').run(now - 90 * 24 * 3600 * 1000);
    }

    recentEvents({ limit = 100, type = null } = {}) {
        const n = Math.max(1, Math.min(500, Number(limit) || 100));
        const rows = type
            ? this.db.query('SELECT * FROM events WHERE type LIKE ? ORDER BY id DESC LIMIT ?').all(String(type) + '%', n)
            : this.db.query('SELECT * FROM events ORDER BY id DESC LIMIT ?').all(n);
        return rows.map(r => ({ ...r, detail: r.detail ? parseDetail(r.detail) : null }));
    }

    // Events of one exact type since `since`, oldest first (for totals such as the AI cost report)
    // ---- a computer's check sent to support (migration 33) ----
    addDeviceReport({ ref, version, system, deviceId = null, steps, now = Date.now() }) {
        this.db.query('INSERT INTO device_reports (ref, version, system, device_id, steps, created_at) VALUES (?, ?, ?, ?, ?, ?)')
            .run(ref, version, system, deviceId, JSON.stringify(steps), now);
        return this.db.query('SELECT * FROM device_reports WHERE ref = ?').get(ref);
    }
    deviceReports({ limit = 50 } = {}) {
        const n = Math.max(1, Math.min(200, Number(limit) || 50));
        return this.db.query('SELECT * FROM device_reports ORDER BY id DESC LIMIT ?').all(n)
            // fixed words only, also for rows an older gateway kept with the steps' and system's text
            .map((r) => ({ ref: r.ref, version: r.version, system: systemName(r.system), deviceId: r.device_id, steps: JSON.parse(r.steps).map(fixedStep), at: r.created_at }));
    }
    deleteDeviceReports(before) {
        return this.db.query('DELETE FROM device_reports WHERE created_at < ?').run(before).changes;
    }

    eventsSince(type, since) {
        return this.db.query('SELECT at, user_id, detail FROM events WHERE type = ? AND at >= ? ORDER BY id').all(String(type), since)
            .map(r => ({ at: r.at, user: r.user_id, detail: r.detail ? parseDetail(r.detail) : null }));
    }

    // ---- Credit codes (web/vouchers.js has the rules) ----
    // source is required: the column's default ('gift') is for codes made before it existed
    createVoucher({ code, amount, maxUses, workspaceId = null, expiresAt = null, note = null, source, receipt = null, by }, now = Date.now()) {
        if (typeof source !== 'string' || !source) throw new Error('voucher: a source is required');
        this.db.query('INSERT INTO vouchers (code, amount, max_uses, workspace_id, expires_at, note, source, receipt, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
            .run(code, amount, maxUses, workspaceId, expiresAt, note, source, receipt, by, now);
        return this.getVoucher(code);
    }

    getVoucher(code) {
        return this.db.query(`SELECT v.*, (SELECT COUNT(*) FROM voucher_uses u WHERE u.code = v.code) AS uses,
            (SELECT COUNT(*) FROM voucher_uses u WHERE u.code = v.code AND u.status = 'pending') AS pending
            FROM vouchers v WHERE v.code = ?`).get(String(code)) || null;
    }

    listVouchers() {
        return this.db.query(`SELECT v.*, (SELECT COUNT(*) FROM voucher_uses u WHERE u.code = v.code) AS uses,
            (SELECT COUNT(*) FROM voucher_uses u WHERE u.code = v.code AND u.status = 'pending') AS pending
            FROM vouchers v ORDER BY v.created_at DESC`).all();
    }

    disableVoucher(code, now = Date.now()) {
        this.db.query('UPDATE vouchers SET disabled_at = COALESCE(disabled_at, ?) WHERE code = ?').run(now, String(code));
        return this.getVoucher(code);
    }

    voucherUses(code) {
        return this.db.query('SELECT * FROM voucher_uses WHERE code = ? ORDER BY created_at DESC').all(String(code));
    }

    // Take one use of `code` for `workspaceId`, in one transaction (two workspaces racing for
    // the last use: one wins). A use already reserved and not finished (pending) is handed
    // back to be settled again with the same key. Throws an Error with .reason:
    // unknown | disabled | expired | used_up | other_workspace | already_used
    // text: the code as the wallet's payments show it (masked)
    reserveVoucher(code, workspaceId, userId, text, now = Date.now()) {
        return this.db.transaction(() => {
            const refuse = (reason) => { const e = new Error('voucher ' + reason); e.reason = reason; throw e; };
            const v = this.getVoucher(code);
            if (!v) refuse('unknown');
            const had = this.db.query('SELECT * FROM voucher_uses WHERE code = ? AND workspace_id = ?').get(v.code, workspaceId);
            if (had) return had.status === 'pending' ? { use: had, voucher: v, again: true } : refuse('already_used');
            if (v.workspace_id && v.workspace_id !== workspaceId) refuse('other_workspace');
            if (v.disabled_at) refuse('disabled');
            if (v.expires_at && v.expires_at <= now) refuse('expired');
            if (v.uses >= v.max_uses) refuse('used_up');
            this.db.query("INSERT INTO voucher_uses (code, workspace_id, user_id, amount, status, created_at, legacy_meta) VALUES (?, ?, ?, ?, 'pending', ?, 0)")
                .run(v.code, workspaceId, userId, v.amount, now);
            // The text its transfer is sent with, the same on every try (vouchers.js textOf)
            this.chargeQuote(`voucher:${v.code}:${workspaceId}`, workspaceId, v.amount, `Code ${text}`, now);
            return { use: this.db.query('SELECT * FROM voucher_uses WHERE code = ? AND workspace_id = ?').get(v.code, workspaceId), voucher: v, again: false };
        })();
    }

    // The money moved (error null), or this try failed and stays pending (error kept)
    finishVoucherUse(code, workspaceId, { error = null } = {}, now = Date.now()) {
        if (error) this.db.query('UPDATE voucher_uses SET error = ? WHERE code = ? AND workspace_id = ?').run(String(error).slice(0, 300), code, workspaceId);
        else this.db.query("UPDATE voucher_uses SET status = 'done', error = NULL, done_at = ? WHERE code = ? AND workspace_id = ?").run(now, code, workspaceId);
    }

    pendingVoucherUses(olderThan = Date.now()) {
        return this.db.query("SELECT * FROM voucher_uses WHERE status = 'pending' AND created_at <= ? ORDER BY created_at").all(olderThan);
    }

    // ---- Support chat (web/support-chat.js) ----
    latestSupportChat(userId) {
        return this.db.query('SELECT * FROM support_chats WHERE user_id = ? ORDER BY id DESC LIMIT 1').get(userId) || null;
    }
    supportChatCount(userId) {
        return this.db.query('SELECT COUNT(*) AS n FROM support_chats WHERE user_id = ?').get(userId).n;
    }
    getSupportChat(id) {
        return this.db.query('SELECT * FROM support_chats WHERE id = ?').get(id) || null;
    }
    createSupportChat(userId, now = Date.now()) {
        const r = this.db.query("INSERT INTO support_chats (user_id, status, created_at, updated_at) VALUES (?, 'open', ?, ?)").run(userId, now, now);
        return this.getSupportChat(Number(r.lastInsertRowid));
    }
    // Only the fields given change
    setSupportChat(id, { status, telegram, closedAt, notified } = {}, now = Date.now()) {
        this.db.query('UPDATE support_chats SET status = COALESCE(?, status), telegram = COALESCE(?, telegram), closed_at = COALESCE(?, closed_at), notified = COALESCE(?, notified), updated_at = ? WHERE id = ?')
            .run(status ?? null, telegram ?? null, closedAt ?? null, notified ?? null, now, id);
    }
    // Conversations started since a time (the 30-day window), and the visitor's messages (the caps)
    supportChatsSince(userId, since) {
        return this.db.query('SELECT COUNT(*) AS n FROM support_chats WHERE user_id = ? AND created_at >= ?').get(userId, since).n;
    }
    visitorMessagesIn(chatId) {
        return this.db.query("SELECT COUNT(*) AS n FROM support_messages WHERE chat_id = ? AND author = 'user'").get(chatId).n;
    }
    // AI answers a visitor got since `since` (all chats); the waiting text is not an answer
    aiAnswersSince(userId, since, waitText) {
        return this.db.query("SELECT COUNT(*) AS n FROM support_messages m JOIN support_chats c ON c.id = m.chat_id WHERE c.user_id = ? AND m.author = 'assistant' AND m.body != ? AND m.created_at >= ?").get(userId, waitText, since).n;
    }
    visitorMessagesSince(userId, since) {
        return this.db.query("SELECT COUNT(*) AS n FROM support_messages m JOIN support_chats c ON c.id = m.chat_id WHERE c.user_id = ? AND m.author = 'user' AND m.created_at >= ?").get(userId, since).n;
    }
    // Closed before `before`: their messages, then the conversations. Returns the number of conversations.
    deleteClosedSupportChats(before) {
        return this.db.transaction(() => {
            const ids = this.db.query("SELECT id FROM support_chats WHERE status = 'closed' AND closed_at < ?").all(before).map((r) => r.id);
            for (const id of ids) {
                this.db.query('DELETE FROM support_messages WHERE chat_id = ?').run(id);
                this.db.query('DELETE FROM support_chats WHERE id = ?').run(id);
            }
            return ids.length;
        })();
    }
    // Newest first; last_author: who wrote the latest message (the admin list shows what waits)
    // waitingOnly: a hand-off whose last word is the visitor's (or the waiting text's), in SQL
    listSupportChats({ status = null, limit = 50, waitingOnly = false } = {}) {
        const n = Math.max(1, Math.min(200, Number(limit) || 50));
        const conds = [];
        const args = [];
        if (status) { conds.push('c.status = ?'); args.push(status); }
        if (waitingOnly) conds.push("c.status = 'handoff' AND COALESCE((SELECT author FROM support_messages m WHERE m.chat_id = c.id ORDER BY m.id DESC LIMIT 1), '') != 'founder'");
        const where = conds.length ? `WHERE ${conds.join(' AND ')}` : '';
        return this.db.query(`SELECT c.*, (SELECT author FROM support_messages m WHERE m.chat_id = c.id ORDER BY m.id DESC LIMIT 1) AS last_author
            FROM support_chats c ${where} ORDER BY c.updated_at DESC, c.id DESC LIMIT ?`).all(...args, n);
    }
    addSupportMessage({ chatId, author, body, clientId = null }, now = Date.now()) {
        const r = this.db.query('INSERT INTO support_messages (chat_id, author, body, client_id, created_at) VALUES (?, ?, ?, ?, ?)')
            .run(chatId, author, body, clientId, now);
        return this.db.query('SELECT * FROM support_messages WHERE id = ?').get(Number(r.lastInsertRowid));
    }
    supportMessageByClient(chatId, clientId) {
        return this.db.query('SELECT * FROM support_messages WHERE chat_id = ? AND client_id = ?').get(chatId, clientId) || null;
    }
    // The newest `limit` messages (oldest first), or with afterId the ones after it (oldest first)
    supportMessages(chatId, { afterId = null, limit = 100 } = {}) {
        const n = Math.max(1, Math.min(500, Number(limit) || 100));
        if (afterId !== null) {
            return this.db.query('SELECT * FROM support_messages WHERE chat_id = ? AND id > ? ORDER BY id LIMIT ?').all(chatId, afterId, n);
        }
        return this.db.query('SELECT * FROM (SELECT * FROM support_messages WHERE chat_id = ? ORDER BY id DESC LIMIT ?) ORDER BY id').all(chatId, n);
    }

    // ---- External-agent browser grants & audit (migration 35) ----------------------------
    _grantOut(row) {
        if (!row) return null;
        return {
            id: row.id,
            desktop_id: row.desktop_id,
            workspace_id: row.workspace_id,
            owner_id: row.owner_id,
            agent_name: row.agent_name,
            allowed_domains: JSON.parse(row.allowed_domains || '[]'),
            allowed_tabs: row.allowed_tabs ? JSON.parse(row.allowed_tabs) : null,
            scopes: JSON.parse(row.scopes || '["open","read"]'),
            expires_at: row.expires_at,
            revoked_at: row.revoked_at,
            last_used_at: row.last_used_at,
            created_at: row.created_at,
        };
    }
    createBrowserGrant({ desktopId, workspaceId, ownerId, agentName, tokenHash, allowedDomains, allowedTabs = null, scopes = ['open', 'read'], expiresAt }, now = Date.now()) {
        return this.db.transaction(() => {
            const id = SessionStore.newId();
            this.db.query(`INSERT INTO browser_agent_grants
                (id, desktop_id, workspace_id, owner_id, agent_name, token_hash, allowed_domains, allowed_tabs, scopes, expires_at, revoked_at, last_used_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)`)
                .run(id, desktopId, workspaceId, ownerId, agentName, tokenHash, JSON.stringify(allowedDomains), allowedTabs ? JSON.stringify(allowedTabs) : null, JSON.stringify(scopes), expiresAt, now);
            this.db.query(`INSERT INTO browser_agent_audit
                (grant_id, desktop_id, agent_name, action, target_url, allowed, reason, created_at)
                VALUES (?, ?, ?, 'grant_create', NULL, 1, ?, ?)`)
                .run(id, desktopId, agentName, `domains:${allowedDomains.join(',')}`, now);
            return this._grantOut(this.db.query('SELECT * FROM browser_agent_grants WHERE id = ?').get(id));
        })();
    }
    listBrowserGrants(desktopId) {
        return this.db.query('SELECT * FROM browser_agent_grants WHERE desktop_id = ? ORDER BY created_at DESC').all(desktopId).map((r) => this._grantOut(r));
    }
    getBrowserGrantByHash(tokenHash) {
        const row = this.db.query('SELECT * FROM browser_agent_grants WHERE token_hash = ?').get(tokenHash);
        return this._grantOut(row);
    }
    revokeBrowserGrant(desktopId, grantId, now = Date.now()) {
        return this.db.transaction(() => {
            const row = this.db.query('SELECT * FROM browser_agent_grants WHERE id = ? AND desktop_id = ?').get(grantId, desktopId);
            if (!row) return null;
            if (!row.revoked_at) {
                this.db.query('UPDATE browser_agent_grants SET revoked_at = ? WHERE id = ? AND desktop_id = ?').run(now, grantId, desktopId);
                this.db.query(`INSERT INTO browser_agent_audit
                    (grant_id, desktop_id, agent_name, action, target_url, allowed, reason, created_at)
                    VALUES (?, ?, ?, 'grant_revoke', NULL, 1, NULL, ?)`)
                    .run(grantId, desktopId, row.agent_name, now);
            }
            return this._grantOut(this.db.query('SELECT * FROM browser_agent_grants WHERE id = ?').get(grantId));
        })();
    }
    touchBrowserGrant(grantId, now = Date.now()) {
        this.db.query('UPDATE browser_agent_grants SET last_used_at = ? WHERE id = ?').run(now, grantId);
    }
    addBrowserAudit({ grantId = null, desktopId, agentName = null, action, targetUrl = null, allowed, reason = null }, now = Date.now()) {
        this.db.query(`INSERT INTO browser_agent_audit
            (grant_id, desktop_id, agent_name, action, target_url, allowed, reason, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
            .run(grantId, desktopId, agentName, action, targetUrl, allowed ? 1 : 0, reason, now);
    }
    // ---- Members of workspaces, as USSO last said (web/membership.js) ----
    listMemberAnswers() {
        // a row that cannot be read says nothing: it never keeps the gateway from starting
        return this.db.query('SELECT * FROM member_answers').all().flatMap((r) => {
            let roles; try { roles = JSON.parse(r.roles); } catch (e) { roles = null; }
            return Array.isArray(roles) || r.gone ? [{ ws: r.workspace_id, uid: r.user_id, gone: !!r.gone, roles: Array.isArray(roles) ? roles : [] }] : [];
        });
    }
    setMemberAnswer({ ws, uid, gone, roles }, now = Date.now()) {
        this.db.query('INSERT OR REPLACE INTO member_answers (workspace_id, user_id, gone, roles, at) VALUES (?, ?, ?, ?, ?)').run(ws, uid, gone ? 1 : 0, JSON.stringify(roles), now);
    }
    // ---- VS Code at its own address (web/code-edge.js) ----
    addCodeSession({ hash, userId, desktopId, user, ticket, expiresAt }, now = Date.now()) {
        this.db.transaction(() => {
            this.db.query('DELETE FROM code_sessions WHERE expires_at <= ?').run(now);
            // at most 50 of one person: the oldest go
            this.db.query('DELETE FROM code_sessions WHERE hash IN (SELECT hash FROM code_sessions WHERE user_id = ? ORDER BY expires_at DESC LIMIT -1 OFFSET 49)').run(userId);
            this.db.query('INSERT INTO code_sessions (hash, user_id, desktop_id, user, ticket, expires_at) VALUES (?, ?, ?, ?, ?, ?)')
                .run(hash, userId, desktopId, JSON.stringify(user), ticket ? 1 : 0, expiresAt);
        })();
    }
    codeSession(hash, now = Date.now()) {
        const row = this.db.query('SELECT * FROM code_sessions WHERE hash = ? AND expires_at > ?').get(hash, now);
        return row ? { ...row, ticket: !!row.ticket, user: JSON.parse(row.user) } : null;
    }
    // A ticket works once: only the caller whose delete removed it gets it
    takeCodeTicket(hash, now = Date.now()) {
        const s = this.codeSession(hash, now);
        if (!s || !s.ticket) return null;
        return this.db.query('DELETE FROM code_sessions WHERE hash = ? AND ticket = 1').run(hash).changes === 1 ? s : null;
    }
    // The person signed out, or their access ended
    endCodeSessions(userId) { this.db.query('DELETE FROM code_sessions WHERE user_id = ?').run(String(userId)); }

    listBrowserAudit(desktopId, limit = 50) {
        const n = Math.max(1, Math.min(200, Number(limit) || 50));
        return this.db.query('SELECT id, grant_id, desktop_id, agent_name, action, target_url, allowed, reason, created_at FROM browser_agent_audit WHERE desktop_id = ? ORDER BY id DESC LIMIT ?')
            .all(desktopId, n)
            .map((r) => ({ ...r, allowed: Boolean(r.allowed) }));
    }
}

module.exports = { SessionStore, handleFrom };
