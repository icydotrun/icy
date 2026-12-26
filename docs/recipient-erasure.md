# Per-Recipient Data Erasure, Email Masking, Keyed Audit HMACs, and Backups

This document explains how `icy-local` and `icy-store-sqlite` protect recipient email addresses in new records, handle owner-initiated per-recipient data erasure requests, manage the local HMAC key, and interact with historical pre-upgrade rows, append-only tables, and VM/disk backups.

> **No automatic rewriting of existing rows:** NO database migration, startup, upgrade, timer, or restore step ever automatically erases or rewrites existing rows in any table (`events`, `spend_ledger`, `staged_actions`, `held_actions`, `audit_log`, `call_outcomes`, etc.). Only an explicit owner erase request mutates mutable rows, and only for the named recipient.

---

## 1. Summary of Data Handling (SQLite Tables)

| Table | New Writes (Post-Upgrade) | Owner-Initiated Per-Recipient Erasure Behavior |
|---|---|---|
| **`events`** (`target`, `metadata_json`) | Raw email stays in memory for policy/lease checks; persisted `events.target` masks emails (`a***@domain`, or `***@domain` for 1-char local parts, including `o'brien@x.com` -> `o***@x.com` and `%40`-encoded forms) and records domain-separated keyed HMACs (`target_hmacs` + `primary_target_hmac`) in `metadata_json`. `reasons` and `approved_by` in `metadata_json` also mask emails before JSON serialization. | Replaces matching raw, JSON-escaped (`\n`/`\r`/`\t`/`\b`/`\f`/`\uXXXX`), Case A cut-off (`<local>@<domain-prefix>…`), corroborated Case B cut-off, and HMAC-matched masked addresses with `"[erased]"` and removes the matching HMAC from `metadata_json`. Unrelated recipients—including another person sharing the same mask (`alex@example.test` vs `alice@example.test`) or sharing a local-part prefix (`o'margaret...`, `r&margaret...`, `nmargaret...`)—remain untouched. |
| **`staged_actions`** (`canonical_call_json`, `state_precondition_json`) | Holds canonical call payload while staged pending owner release / held-action retry. | Atomically transitions matching rows (including JSON-escaped and nested JSON values/keys) to `status = 'expired'`, replaces `canonical_call_json` with `{"erased":true}`, and clears `state_precondition_json`. Erased staged actions fail closed and can never be released or executed. |
| **`held_actions`** (`request_json`, `decided_by`) | Keeps recipient visible while `approved IS NULL` so the owner sees who a message goes to. `answer_held_action` masks emails in `decided_by`, and on denial (`approved = 0`) masks emails in `request_json` atomically. `use_held_action_pass` masks emails in `request_json` atomically in the same UPDATE that sets `used_at` (while `OLD.used_at IS NULL`, before migration `0007`'s `trg_held_actions_use_once` freezes the row forever). | For rows with `used_at IS NULL`: scrubs `request_json` (preserving valid `HeldAction` JSON so status endpoints keep working), and if still pending (`approved IS NULL`), atomically cancels it (`approved = 0`, `decided_by = 'system:erasure'`, `pass_expires_at = NULL`) alongside `staged_actions` and notifies `held_reports`. For **historical already-used** rows (`used_at IS NOT NULL`) or already-answered `decided_by` fields protected by migration `0007` triggers (`trg_held_actions_use_once` / `trg_held_actions_answer_once`), triggers are never dropped or altered; those rows stay untouched and are counted honestly in `held_actions_immutable`. |
| **`spend_ledger`** (`payee`) | Records monetary spend with exact `Decimal` amount and ISO-4217 currency. | Replaces matching `payee` with `"[erased]"` while keeping `amount_decimal` and `currency` intact for exact cumulative spend accounting. |
| **`approval_grants`** & in-memory leases | Scoped approval leases. | Revokes matching active leases (`revoked_at`) and replaces matching email in `target_pattern` with `"[erased]"`. |
| **`taint_ledger` & `artifact_taint`** | `resource_read:{uri}` URIs are sanitized before entering taint state (query/fragment stripped, `%40` decoded, credentials and emails masked). | Replaces any pre-upgrade email in `tainted_sources_json` with `"[erased]"` while preserving monotonic `trust` and `sens` levels. |
| **`audit_log`** | **Strictly append-only (NEVER edited or deleted).** `canonical_args_sha256` is persisted as a keyed HMAC-SHA256 (`icy:audit_args:v1:<sha256>`) using `audit-hmac.key` (outbound cloud relay and telemetry sinks continue hiding it with `ArgsHashKey`), `approved_by` masks emails, and `tainted_sources_json` sanitizes `resource_read:{uri}`. Live `CanonicalCall.canonical_args_sha256` and Ed25519 signature checks are unchanged. | **Never modified or deleted.** SQLite append-only triggers (`trg_audit_log_no_update`, `trg_audit_log_no_delete`, `trg_audit_log_monotone_insert`) remain unconditionally enforced. |
| **`call_outcomes`** (`detail`) | **Strictly append-only (NEVER edited or deleted).** New writes (`record_call_result`) mask all email addresses **before** truncating `detail` to 300 characters so no raw or cut-off email prefix can ever be recorded. | **Never modified or deleted.** SQLite append-only triggers (`trg_call_outcomes_no_update`, `trg_call_outcomes_no_delete`) remain unconditionally enforced. Historical pre-upgrade `call_outcomes.detail` rows remain untouched. |
| **`call_requests` & `open_calls`** | Stores SHA-256 request/argument digests (`request_sha256`, `args_sha256`) for `X-Icy-Request-Id` idempotency and 24-hour unanswered-call tracking; never stores raw email text. | Untouched (required for replay protection / short-lived in-flight tracking). |
| **In-flight waiting approvals** (Cloud Relay, Telegram, Slack, Discord) | Live approval cards show complete recipients to the owner while waiting, while masking any email that straddles a card truncation boundary **before** slicing. | Immediately cancelled fail-closed (`Verdict::Deny`, `ResolutionReason::RecipientErased`, monotone `Deny` floor). Late signed `Allow` decisions or button taps from Cloud Relay, Telegram, Slack, or Discord are rejected; upstream is never invoked, and the resulting `events` row stores `"[erased]"`. |
| **`receipt_details`** (what the signed receipts keep) | Holds the random salt behind each receipt's hash and, for the owner's answers, the signed answer as it was sent. That answer names whoever answered, unmasked, because masking it would break its signature. | Deletes the details of receipts about the person's calls and held actions, and of answers with their address in them, in the same transaction. If a call went to several people, that call's details go for all of them. The receipts themselves stay, hold no addresses, and a new signed receipt lists which details were erased, so `icy audit verify` still passes. Refused, with nothing erased, if icy can't sign that receipt. Counted in `receipts_scrubbed`. |
| **`erasure_log`** (migration `0012`) | Separate append-only, SHA-256 hash-chained table (`BEFORE UPDATE` / `BEFORE DELETE` triggers abort unconditionally). | Every non-dry-run erasure appends one row inside the same atomic SQLite transaction recording `seq`, `prev_hash`, `row_hash`, keyed `subject_hmac` (**never** the raw email), per-table scrubbed counts, masked `actor`, and `created_at`. |

---

## 2. Known Limitations (Plain Disclosure)

### Accented / Non-ASCII Names and IDN Domains
**Names with accents (non-ASCII local parts, e.g. `josé@example.com`) and addresses on accented/IDN domains (e.g. `alice@münchen.de`) are neither masked nor erasable.** `normalize_recipient_email` enforces strict ASCII RFC local-part and hostname rules fail-closed.

### Historical Append-Only and Immutable Trigger-Protected Rows
1. **Historical `audit_log` rows** written before upgrading remain untouched because `audit_log` is strictly append-only (`trg_audit_log_no_update`, `trg_audit_log_no_delete`): pre-upgrade `resource_read:{uri}` entries in `tainted_sources_json`, raw `approved_by` emails, and unsalted `canonical_args_sha256` hashes stay in those old rows.
2. **Historical `call_outcomes` rows** written before upgrading remain untouched because `call_outcomes` is strictly append-only (`trg_call_outcomes_no_update`, `trg_call_outcomes_no_delete`): any pre-upgrade error message in `call_outcomes.detail` containing an email stays in those old rows.
3. **Historical already-used `held_actions` rows (`used_at IS NOT NULL`)** written before upgrading cannot be updated without weakening migration `0007`'s `trg_held_actions_use_once` trigger; they remain untouched and are counted in `held_actions_immutable`. All **new** post-upgrade `held_actions` rows mask `decided_by` on answer and mask `request_json` on denial or pass consumption before `used_at` freezes the row.

### Ambiguous Symbol-Prefixed and Cut-Off Addresses
- **Shortened / truncated emails (`…`):**
  - **New rows:** emails are masked **before** every cut/truncation (`call_outcomes.detail`, audit helpers, and straddling-email masking before truncation in Telegram/Slack/Discord cards).
  - **Old rows (Case A — `<local>@<domain-prefix>…`):** cut-off tails directly before `"…"` that still retain the full local part and `@`/`%40` (e.g., `margaret.thornbury@exam…`) are erased to `[erased]…` subject to strict RFC left-boundary checks.
  - **Old rows (Case B — cut inside local part before `"…"`, e.g., `margaret.tho…`):** if a sibling full record for the same `call_id` or `stage_id` (or keyed `target_hmacs`) proves the full target address, the tail is erased to `[erased]…`. Otherwise, the row is left **unchanged** and counted in `may_still_hold_truncated_address` on the erasure report.
- **Symbol-prefixed and un-erased backslash-escape rows (`may_still_hold_address`):**
  - If a row contains the target address preceded directly by a local-part symbol run (`- _ . + ' \` ! # $ % & * ^ { | } ~`) with no preceding letter or digit (e.g., `-margaret...`, `|margaret...|`, `_margaret..._`, `*margaret...` bullet, or unclosed `'margaret...`), OR preceded directly by an un-erased literal backslash + `n`/`r`/`t`/`b`/`f` or `\uXXXX` (e.g., decoded plain text `Copy to:\nmargaret...`, doubled escapes `\\nmargaret...`, or a cut-off preview of triple-nested JSON `\\\\nmargaret...`), the row is left **unchanged** and counted in `may_still_hold_address` ("rows left unchanged that may still hold this address") in both `--dry-run` previews and real erasures.
  - Compound other-person addresses with a letter or digit before the symbol (`o'margaret...`, `r&margaret...`) and plain letter-prefixed addresses with no backslash (`nmargaret...`, `rmargaret...`, `tmargaret...`, `bmargaret...`, `fmargaret...`) stay untouched and are **not** flagged in `may_still_hold_address`.

---

## 3. Dedicated Local HMAC Key (`0600`) — Path, Atomic Creation, and Key-Loss Behavior

### Where the key lives
- **Path:** `<key_dir>/audit-hmac.key` (default: `~/.icy/audit-hmac.key`, inside a `0700` directory).
- **Format:** 64 lowercase hexadecimal characters (32 random bytes from the OS CSPRNG).
- **Atomic non-overwriting creation:** created via a private `0600` (`O_CREAT | O_EXCL` on Unix, owner-only ACL on Windows) temp file + `sync_all` + `fs::hard_link` (falling back to `O_CREAT | O_EXCL` direct creation if a filesystem refuses hard links). Concurrent startups reload the winner's key rather than overwriting it. Loading fails closed on symlinks, `(dev, ino)` TOCTOU swaps, permissive modes (`mode & 0o077 != 0` on Unix or non-owner access on Windows), or malformed content.

### Domain separation & coexistence with `ArgsHashKey`
- Local SQLite `audit_log.canonical_args_sha256`: `HMAC-SHA256(audit_hmac_key, "icy:audit_args:v1:" || canonical_args_sha256)`.
- Outbound cloud relay (`send_audit_row`) and OTLP/webhook telemetry continue applying `DeviceKeyPair::args_hash_key().hide(...)` before audit rows leave the device, keeping exported digests distinct from local SQLite digests.
- Recipient erasure / `events.metadata_json.target_hmacs` / out-of-band ledger: `HMAC-SHA256(audit_hmac_key, "icy:recipient:v1:" || normalized_lowercase_email)`.

### What happens if `audit-hmac.key` is lost
- **Existing rows and `erasure_log` remain readable and verifiable:** `verify_erasure_log` checks plain SHA-256 chain hashes over stored `subject_hmac` and counts, so chain verification works without the HMAC key.
- **On next start:** a fresh random 256-bit key is generated automatically if the file is absent (corrupt or permissive files fail closed instead of regenerating).
- **Cross-key correlation is lost:** post-upgrade `events` rows tagged under the lost key can no longer be matched by HMAC under the new key (their `events.target` already stores only the masked address `a***@domain`), while any rows containing raw plaintext emails remain erasable by address.

---

## 4. Owner-Only Access, Atomicity, `secure_delete`, and WAL Checkpointing

- **Owner-only access:**
  - CLI: `icy erase-recipient --recipient <email> --dry-run` (preview), `icy erase-recipient --recipient <email> --yes` (execute), and `icy erasure-log verify` (verify hash chain; `icy erase` is kept as a convenience alias).
  - HTTP API: `POST /admin/erase-recipient` (alias `POST /admin/erase`) and `GET /admin/erasure-log/verify` — restricted to loopback TCP / verified Unix domain socket peers, strict `Origin` header guard, `#[serde(deny_unknown_fields)]`, and mandatory admin bearer token (`ICY_ADMIN_TOKEN` or saved `admin.token`).
- **`--dry-run`:** reports exact per-table counts (including waiting approvals, `held_actions_immutable`, `may_still_hold_address`, and `may_still_hold_truncated_address`) with zero DB mutations, zero approval cancellations, zero `erasure_log` inserts, and zero ledger writes.
- **Atomic crash-safety:** every non-dry-run erasure executes all table scrubs and the `erasure_log` insert inside **one** `BEGIN IMMEDIATE ... COMMIT` transaction on a dedicated connection with `PRAGMA secure_delete = ON`, rolling back cleanly on any failure and restoring the prior `secure_delete` setting afterward.
- **Physical byte wiping:** after commit, `PRAGMA wal_checkpoint(TRUNCATE)` flushes and truncates the WAL so erased plaintext bytes do not linger in free pages or the WAL file.
- **Idempotency:** running erasure twice for the same recipient scrubs `0` rows on the second run, appends a valid `0`-count `erasure_log` row, and preserves a valid hash chain.

---

## 5. Backups & Pre-Validated Out-of-Band Erasure Ledger

### What pre-existing backups retain
`PRAGMA secure_delete = ON` + `PRAGMA wal_checkpoint(TRUNCATE)` wipes live SQLite pages and the WAL on the active disk, **but pre-existing disk or VM backups (e.g., 7-day or 30-day scheduled snapshots) retain pre-erasure copies of the database until those backups expire.**

### Pre-validated out-of-band erasure ledger (`erased-recipients.log`)
- **Path:** `<dirname(db_path)>/erased-recipients.log` (added to `GatewayOptions.protected_paths` so agents cannot read it).
- **Split-brain prevention:** validated and opened (`0600`, non-symlink, regular file, `(dev, ino)` verified, atomic `O_CREAT | O_EXCL` on creation) **before** cancelling approvals or beginning the SQLite transaction, so a symlink or permission error fails closed before any database mutation.
- **Contents:** `<64-hex-subject_hmac> <RFC3339-UTC-timestamp>` — **zero raw email addresses**.

### Backup restore replay expectations
If you restore a database snapshot taken **before** an erasure:
1. **HMAC-only replay (`SqliteStore::replay_erasure_ledger_hmacs`):** reading `erased-recipients.log` (kept outside the DB snapshot, alongside the same `audit-hmac.key`) re-scrubs post-upgrade `events` rows tagged with matching `target_hmacs` without storing raw emails in the ledger.
2. **Limits of HMAC-only replay:** tables holding free-form/JSON text without a per-recipient HMAC index (pre-upgrade `events.target`, `staged_actions.canonical_call_json`, `held_actions.request_json`, `spend_ledger.payee`, `approval_grants.target_pattern`, `taint_ledger`, `artifact_taint`) cannot be located from a one-way `subject_hmac` alone. After restoring a pre-erasure backup, re-run `icy erase-recipient --recipient <addr> --yes` for any recipient erased after that snapshot timestamp, or wait for pre-erasure snapshots to expire under your retention window.
