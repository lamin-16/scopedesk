-- Bug-bounty operations platform — schema.
-- Re-run on every startup (CREATE TABLE IF NOT EXISTS only), so it is safe
-- to apply against an existing database.

CREATE TABLE IF NOT EXISTS programs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    notes      TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

-- One row per scope pattern. kind distinguishes a domain pattern ("example.com",
-- "*.example.com") from an IP/CIDR pattern ("203.0.113.0/24"); list_type is
-- which list it belongs to. Matching logic lives in scope_gate.py, not here —
-- this table only stores the patterns a human entered.
CREATE TABLE IF NOT EXISTS scope_entries (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('domain', 'ip_range')),
    list_type  TEXT NOT NULL CHECK (list_type IN ('in_scope', 'out_of_scope')),
    pattern    TEXT NOT NULL
);

-- Audit trail: every scope check run from the UI, allowed or not.
CREATE TABLE IF NOT EXISTS scope_checks (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    target     TEXT NOT NULL,
    host       TEXT NOT NULL,
    allowed    INTEGER NOT NULL,
    reason     TEXT NOT NULL,
    checked_at TEXT NOT NULL
);

-- Populated only by importing a recon.py report (Program page -> Import
-- recon report). Nothing in this app generates these rows on its own —
-- recon.py runs separately, offline from this web process, and every host
-- in its report already passed scope_gate before recon.py touched it.
CREATE TABLE IF NOT EXISTS recon_targets (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id    INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    host          TEXT NOT NULL,
    scope_allowed INTEGER NOT NULL,
    scope_reason  TEXT NOT NULL,
    resolved_ips  TEXT NOT NULL DEFAULT '',
    http_status   INTEGER,
    http_server   TEXT,
    http_title    TEXT,
    imported_at   TEXT NOT NULL
);

-- Findings are entered by a human (you). Nothing in this platform writes a
-- finding on its own.
CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id  INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    target      TEXT NOT NULL,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL DEFAULT 'info'
                CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    status      TEXT NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'confirmed', 'reported', 'fixed', 'duplicate', 'not_applicable')),
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL
);
