-- Append-only, hash-chained recipient erasure log.
-- Stores ONLY keyed HMAC-SHA256 subject digests and per-table scrubbed counts — NEVER raw emails.

CREATE TABLE IF NOT EXISTS erasure_log (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    seq                     INTEGER NOT NULL UNIQUE CHECK (seq >= 1),
    prev_hash               TEXT    NOT NULL CHECK (length(prev_hash) = 64),
    row_hash                TEXT    NOT NULL UNIQUE CHECK (length(row_hash) = 64),
    subject_hmac            TEXT    NOT NULL CHECK (length(subject_hmac) = 64),
    events_scrubbed         INTEGER NOT NULL CHECK (events_scrubbed >= 0),
    staged_actions_scrubbed INTEGER NOT NULL CHECK (staged_actions_scrubbed >= 0),
    held_actions_scrubbed   INTEGER NOT NULL DEFAULT 0 CHECK (held_actions_scrubbed >= 0),
    spend_ledger_scrubbed   INTEGER NOT NULL CHECK (spend_ledger_scrubbed >= 0),
    approvals_cancelled     INTEGER NOT NULL CHECK (approvals_cancelled >= 0),
    grants_revoked          INTEGER NOT NULL DEFAULT 0 CHECK (grants_revoked >= 0),
    taint_scrubbed          INTEGER NOT NULL DEFAULT 0 CHECK (taint_scrubbed >= 0),
    receipts_scrubbed       INTEGER NOT NULL DEFAULT 0 CHECK (receipts_scrubbed >= 0),
    actor                   TEXT    NOT NULL CHECK (length(trim(actor)) > 0),
    created_at              TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_erasure_log_subject_hmac
    ON erasure_log (subject_hmac, seq DESC);

CREATE TRIGGER IF NOT EXISTS trg_erasure_log_no_update
BEFORE UPDATE ON erasure_log
BEGIN
    SELECT RAISE(ABORT, 'erasure_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_erasure_log_no_delete
BEFORE DELETE ON erasure_log
BEGIN
    SELECT RAISE(ABORT, 'erasure_log is append-only');
END;
