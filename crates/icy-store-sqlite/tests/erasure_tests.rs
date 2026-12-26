#![forbid(unsafe_code)]

//! Comprehensive tests for per-recipient erasure, boot/migration byte-for-byte no-auto-rewrite
//! invariance, `held_actions` / `call_outcomes` handling, cut-off addresses (`…` Case A/B + RFC left
//! boundaries + $O(n)$), JSON text (escapes + nested/cut JSON + `may_still_hold_address`),
//! append-only hash-chained `erasure_log`, `PRAGMA secure_delete = ON` + `wal_checkpoint(TRUNCATE)`,
//! crash-halfway rollback, idempotency, and out-of-band keyed-HMAC erasure ledger replay.

use std::fs;
use std::str::FromStr;

use chrono::{Duration, Utc};
use icy_store_sqlite::{
    ApprovalGrant, AuditHmacKey, AuditRow, AuthStrength, CallOutcome, CanonicalCall,
    DecisionStatus, ERASED_MARKER, ERASED_STAGED_CALL_JSON, ErasureOptions, EventRecord,
    MoneyAmount, SensitivityLevel, SpendRecord, SqliteStore, StagedAction, StagedActionStatus,
    StoreError, TaintState, TrustLevel, Verdict, contains_email_case_insensitive,
    erasure_ledger_path, mask_email_address, open_erasure_ledger_for_append,
    read_erased_recipient_ledger, record_erased_recipient_ledger,
};
use icy_types::{CanonicalDiff, GrantScope, HeldAction, HeldActionDecision};
use iso_currency::Currency;
use rust_decimal::Decimal;
use serde_json::json;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use tempfile::tempdir;
use uuid::Uuid;

fn test_key() -> AuditHmacKey {
    AuditHmacKey::from_bytes([0x5a; 32])
}

fn make_canonical_call(tool: &str, args: serde_json::Value) -> CanonicalCall {
    CanonicalCall {
        call_id: Uuid::now_v7(),
        session_id: "sess-erasure".to_owned(),
        agent_id: "mail-agent".to_owned(),
        task_id: None,
        upstream: "gmail".to_owned(),
        tool: tool.to_owned(),
        namespaced_tool: format!("gmail__{tool}"),
        canonical_args: args,
        canonical_args_sha256: [0x11; 32],
        resolved_paths: Vec::new(),
        resolved_urls: Vec::new(),
        money: None,
        scope_verified: false,
        received_at: Utc::now(),
    }
}

fn make_held_action(stage_id: Uuid, call: &CanonicalCall) -> HeldAction {
    HeldAction {
        stage_id,
        agent_id: call.agent_id.clone(),
        canonical_diff: CanonicalDiff {
            namespaced_tool: call.namespaced_tool.clone(),
            upstream: call.upstream.clone(),
            tool: call.tool.clone(),
            canonical_args: call.canonical_args.clone(),
            resolved_paths: call.resolved_paths.clone(),
            resolved_urls: call.resolved_urls.clone(),
            money: call.money.clone(),
        },
        masked_fields: Vec::new(),
        provenance: Vec::new(),
        taint_state: TaintState::clean(),
        body_sha256: [0x44; 32],
        expires_at: Utc::now() + Duration::hours(24),
    }
}

fn make_audit_row(approved_by: Option<&str>) -> AuditRow {
    AuditRow {
        call_id: Uuid::now_v7(),
        session_id: "sess-erasure".to_owned(),
        agent_id: "mail-agent".to_owned(),
        task_id: None,
        namespaced_tool: "gmail__send".to_owned(),
        canonical_args_sha256: [0xaa; 32],
        ring0_verdict: Verdict::Allow,
        pdp_verdict: Verdict::Allow,
        jev_probs: None,
        second_judge_verdict: None,
        final_verdict: Verdict::Allow,
        decision_status: DecisionStatus::AllowedPolicy,
        taint_state: TaintState::clean(),
        latency_ms: 5,
        approved_by: approved_by.map(str::to_owned),
        sealed_handles_count: 0,
        canary_tripped: None,
        created_at: Utc::now(),
    }
}

async fn seed_alice_and_bob(store: &SqliteStore, key: &AuditHmacKey) -> (Uuid, Uuid, Uuid) {
    let now = Utc::now();
    let alice = "alice@example.test";
    let bob = "bob@example.test";
    let alex = "alex@example.test"; // Shares masked form `a***@example.test` with alice!
    let alice_hmac = key.hmac_recipient(alice);
    let alex_hmac = key.hmac_recipient(alex);
    let bob_hmac = key.hmac_recipient(bob);

    // 1. Pre-upgrade raw event for alice
    store
        .record_event(&EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "sess-1".to_owned(),
            agent_id: "mail-agent".to_owned(),
            upstream: "gmail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "gmail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some("Alice@Example.Test".to_owned()),
            metadata_json: json!({ "note": "sent to alice@example.test" }),
            created_at: now,
        })
        .await
        .expect("raw alice event");

    // 2. Post-upgrade masked+HMAC event for alice
    store
        .record_event(&EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "sess-1".to_owned(),
            agent_id: "mail-agent".to_owned(),
            upstream: "gmail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "gmail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some(mask_email_address(alice)),
            metadata_json: json!({ "target_hmacs": [&alice_hmac] }),
            created_at: now,
        })
        .await
        .expect("masked alice event");

    // 3. Post-upgrade masked+HMAC event for alex (same `a***@example.test` mask, different HMAC!)
    store
        .record_event(&EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "sess-1".to_owned(),
            agent_id: "mail-agent".to_owned(),
            upstream: "gmail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "gmail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some(mask_email_address(alex)),
            metadata_json: json!({ "target_hmacs": [&alex_hmac] }),
            created_at: now,
        })
        .await
        .expect("masked alex event");

    // 4. Bob event + superstring malice event
    store
        .record_event(&EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "sess-1".to_owned(),
            agent_id: "mail-agent".to_owned(),
            upstream: "gmail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "gmail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some(bob.to_owned()),
            metadata_json: json!({ "target_hmacs": [&bob_hmac] }),
            created_at: now,
        })
        .await
        .expect("bob event");
    store
        .record_event(&EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "sess-1".to_owned(),
            agent_id: "mail-agent".to_owned(),
            upstream: "gmail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "gmail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some("malice@example.test".to_owned()),
            metadata_json: json!({}),
            created_at: now,
        })
        .await
        .expect("malice event");

    // 5. Staged actions + held actions for alice & bob
    let alice_stage_id = Uuid::now_v7();
    let alice_call = make_canonical_call(
        "send",
        json!({ "to": "Alice@Example.Test", "subject": "Hello" }),
    );
    let alice_held = make_held_action(alice_stage_id, &alice_call);
    store
        .insert_staged_and_held_action(
            &StagedAction {
                stage_id: alice_stage_id,
                call_id: alice_call.call_id,
                canonical_call: alice_call,
                body_sha256: [0x22; 32],
                status: StagedActionStatus::Pending,
                staged_at: now,
                state_precondition: None,
            },
            Some((&alice_held, "seal")),
        )
        .await
        .expect("alice staged+held");

    let bob_stage_id = Uuid::now_v7();
    let bob_call = make_canonical_call("send", json!({ "to": bob, "subject": "Keep" }));
    let bob_held = make_held_action(bob_stage_id, &bob_call);
    store
        .insert_staged_and_held_action(
            &StagedAction {
                stage_id: bob_stage_id,
                call_id: bob_call.call_id,
                canonical_call: bob_call,
                body_sha256: [0x33; 32],
                status: StagedActionStatus::Pending,
                staged_at: now,
                state_precondition: None,
            },
            Some((&bob_held, "seal")),
        )
        .await
        .expect("bob staged+held");

    // 6. Spend ledger for alice & bob
    store
        .record_spend(&SpendRecord {
            idempotency_key: "spend-alice-1".to_owned(),
            call_id: Uuid::now_v7(),
            session_id: "sess-spend".to_owned(),
            agent_id: "pay-agent".to_owned(),
            user_id: "owner".to_owned(),
            payee: "alice@example.test".to_owned(),
            amount: MoneyAmount {
                amount: Decimal::from_str("42.50").unwrap(),
                currency: Currency::USD,
            },
            created_at: now,
        })
        .await
        .expect("alice spend");

    store
        .record_spend(&SpendRecord {
            idempotency_key: "spend-bob-1".to_owned(),
            call_id: Uuid::now_v7(),
            session_id: "sess-spend".to_owned(),
            agent_id: "pay-agent".to_owned(),
            user_id: "owner".to_owned(),
            payee: bob.to_owned(),
            amount: MoneyAmount {
                amount: Decimal::from_str("10.00").unwrap(),
                currency: Currency::USD,
            },
            created_at: now,
        })
        .await
        .expect("bob spend");

    // 7. Approval grant targeting alice
    store
        .insert_approval_grant(
            &ApprovalGrant {
                grant_id: Uuid::now_v7(),
                scope: GrantScope::ToolAndTarget,
                namespaced_tool: "gmail__send".to_owned(),
                task_id: None,
                target_pattern: Some("alice@example.test".to_owned()),
                max_uses: Some(5),
                expires_at: now + Duration::hours(1),
                auth_strength: AuthStrength::Passkey,
            },
            now,
        )
        .await
        .expect("alice grant");

    // 8. Pre-upgrade taint ledger containing alice URI
    store
        .merge_session_taint(
            "sess-taint-alice",
            &TaintState {
                trust: TrustLevel::Untrusted,
                sens: SensitivityLevel::Sensitive,
                tainted_sources: vec!["resource_read:mailto:alice@example.test".to_owned()],
            },
        )
        .await
        .expect("taint");

    // 9. Append-only audit_log row (must NEVER be modified!)
    let audit = make_audit_row(Some("o***@example.test"));
    let audit_call_id = audit.call_id;
    store.append_audit(&audit).await.expect("append audit");

    (alice_stage_id, bob_stage_id, audit_call_id)
}

#[tokio::test]
async fn boot_open_and_migration_0012_leave_all_existing_rows_byte_for_byte_unchanged() {
    // Build a real pre-0012 database containing ONLY migrations 0001..=0011, populate EVERY table
    // with historical raw emails, snapshot every column byte-for-byte, then open with
    // `SqliteStore::open` (running migration 0012 + boot) and verify ZERO bytes changed!
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("legacy-pre-0012.db");
    let options = SqliteConnectOptions::new()
        .filename(&db_path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true);
    let legacy_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("connect legacy");

    // Create `_sqlx_migrations` and apply migrations 0001..=0011 verbatim.
    let mig_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let mut pre_0012 = Vec::new();
    for entry in fs::read_dir(&mig_dir).expect("read migrations dir") {
        let path = entry.expect("entry").path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if name.ends_with(".sql") && name.as_str() < "0012_" {
            pre_0012.push((name, path));
        }
    }
    pre_0012.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(pre_0012.len(), 11, "expected migrations 0001..=0011");

    // Use sqlx's Migrator over a temporary dir containing ONLY 0001..=0011 so `_sqlx_migrations`
    // checksums match sqlx's own expectations when `SqliteStore::open` later applies 0012!
    let legacy_mig_dir = dir.path().join("mig-0001-0011");
    fs::create_dir_all(&legacy_mig_dir).expect("mkdir");
    for (name, src) in &pre_0012 {
        fs::copy(src, legacy_mig_dir.join(name)).expect("copy migration");
    }
    let legacy_migrator = sqlx::migrate::Migrator::new(legacy_mig_dir.as_path())
        .await
        .expect("legacy migrator");
    legacy_migrator
        .run(&legacy_pool)
        .await
        .expect("apply 0001..=0011");

    let old_email = "legacy.recipient@example.test";
    let call_id = Uuid::now_v7().to_string();
    let stage_id = Uuid::now_v7().to_string();
    let now_iso = "2025-01-01T00:00:00.000000000Z";
    let exp_iso = "2025-01-02T00:00:00.000000000Z";
    let zeros64 = "0".repeat(64);
    let raw_call_json = format!(r#"{{"to":"{old_email}","body":"historical"}}"#);
    let raw_held_json = format!(r#"{{"stage_id":"{stage_id}","to":"{old_email}"}}"#);
    let raw_detail = format!("550 user {old_email} unknown");
    let raw_taint_json = format!(r#"["resource_read:mailto:{old_email}"]"#);

    sqlx::query(
        "INSERT INTO events (call_id, session_id, agent_id, upstream, tool, namespaced_tool, verdict, target, metadata_json, created_at) \
         VALUES (?1, 's-old', 'a-old', 'mail', 'send', 'mail__send', 'allow', ?2, ?3, 1735689600000)",
    )
    .bind(&call_id)
    .bind(old_email)
    .bind(format!(r#"{{"approved_by":"{old_email}"}}"#))
    .execute(&legacy_pool)
    .await
    .expect("seed legacy event");

    sqlx::query(
        "INSERT INTO spend_ledger (idempotency_key, call_id, session_id, agent_id, user_id, payee, amount_decimal, currency, created_at) \
         VALUES ('k-old', ?1, 's-old', 'a-old', 'u-old', ?2, '99.95', 'USD', 1735689600000)",
    )
    .bind(&call_id)
    .bind(old_email)
    .execute(&legacy_pool)
    .await
    .expect("seed legacy spend");

    sqlx::query(
        "INSERT INTO staged_actions (stage_id, call_id, session_id, agent_id, namespaced_tool, canonical_call_json, body_sha256, status, staged_at, updated_at, state_precondition_json) \
         VALUES (?1, ?2, 's-old', 'a-old', 'mail__send', ?3, ?4, 'pending', ?5, ?5, NULL)",
    )
    .bind(&stage_id)
    .bind(&call_id)
    .bind(&raw_call_json)
    .bind(&zeros64)
    .bind(now_iso)
    .execute(&legacy_pool)
    .await
    .expect("seed legacy staged");

    sqlx::query(
        "INSERT INTO held_actions (stage_id, request_json, created_at, expires_at, approved, decided_by, auth_strength, decided_at, pass_expires_at) \
         VALUES (?1, ?2, ?3, ?4, 1, ?5, 'passkey', ?3, ?4)",
    )
    .bind(&stage_id)
    .bind(&raw_held_json)
    .bind(now_iso)
    .bind(exp_iso)
    .bind(old_email)
    .execute(&legacy_pool)
    .await
    .expect("seed legacy held");

    sqlx::query(
        "INSERT INTO audit_log (call_id, session_id, agent_id, namespaced_tool, canonical_args_sha256, ring0_verdict, pdp_verdict, final_verdict, decision_status, taint_trust, taint_sens, tainted_sources_json, latency_ms, approved_by, created_at, sealed_handles_count) \
         VALUES (?1, 's-old', 'a-old', 'mail__send', ?2, 'allow', 'allow', 'allow', 'allowed_policy', 'untrusted', 'sensitive', ?3, 7, ?4, ?5, 0)",
    )
    .bind(&call_id)
    .bind(&zeros64)
    .bind(&raw_taint_json)
    .bind(old_email)
    .bind(now_iso)
    .execute(&legacy_pool)
    .await
    .expect("seed legacy audit");

    sqlx::query(
        "INSERT INTO call_outcomes (call_id, phase, policy_sha256, created_at) \
         VALUES (?1, 'started', ?2, ?3)",
    )
    .bind(&call_id)
    .bind(&zeros64)
    .bind(now_iso)
    .execute(&legacy_pool)
    .await
    .expect("seed legacy outcome started");

    sqlx::query(
        "INSERT INTO call_outcomes (call_id, phase, outcome, detail, created_at) \
         VALUES (?1, 'result', 'failed', ?2, ?3)",
    )
    .bind(&call_id)
    .bind(&raw_detail)
    .bind(now_iso)
    .execute(&legacy_pool)
    .await
    .expect("seed legacy outcome result");

    sqlx::query(
        "INSERT INTO taint_ledger (session_id, trust, sens, tainted_sources_json, updated_at) \
         VALUES ('s-old', 'untrusted', 'sensitive', ?1, ?2)",
    )
    .bind(&raw_taint_json)
    .bind(now_iso)
    .execute(&legacy_pool)
    .await
    .expect("seed legacy taint");

    sqlx::query(
        "INSERT INTO approval_grants (grant_id, scope, namespaced_tool, target_pattern, auth_strength, expires_at, created_at) \
         VALUES ('g-old', 'tool_and_target', 'mail__send', ?1, 'passkey', ?2, ?3)",
    )
    .bind(old_email)
    .bind(exp_iso)
    .bind(now_iso)
    .execute(&legacy_pool)
    .await
    .expect("seed legacy grant");

    async fn snapshot_all(pool: &sqlx::SqlitePool) -> Vec<(String, Vec<Vec<u8>>)> {
        let queries = [
            (
                "events",
                "SELECT call_id || '|' || COALESCE(target,'') || '|' || metadata_json FROM events ORDER BY id",
            ),
            (
                "spend_ledger",
                "SELECT idempotency_key || '|' || payee || '|' || amount_decimal || '|' || currency FROM spend_ledger ORDER BY id",
            ),
            (
                "staged_actions",
                "SELECT stage_id || '|' || canonical_call_json || '|' || status FROM staged_actions ORDER BY stage_id",
            ),
            (
                "held_actions",
                "SELECT stage_id || '|' || request_json || '|' || COALESCE(decided_by,'') || '|' || COALESCE(CAST(approved AS TEXT),'') FROM held_actions ORDER BY stage_id",
            ),
            (
                "audit_log",
                "SELECT call_id || '|' || canonical_args_sha256 || '|' || tainted_sources_json || '|' || COALESCE(approved_by,'') FROM audit_log ORDER BY id",
            ),
            (
                "call_outcomes",
                "SELECT call_id || '|' || phase || '|' || COALESCE(outcome,'') || '|' || COALESCE(detail,'') FROM call_outcomes ORDER BY id",
            ),
            (
                "taint_ledger",
                "SELECT session_id || '|' || trust || '|' || sens || '|' || tainted_sources_json FROM taint_ledger ORDER BY session_id",
            ),
            (
                "approval_grants",
                "SELECT grant_id || '|' || COALESCE(target_pattern,'') || '|' || COALESCE(revoked_at,'') FROM approval_grants ORDER BY grant_id",
            ),
        ];
        let mut snap = Vec::new();
        for (name, sql) in queries {
            let rows: Vec<String> = sqlx::query_scalar(sql)
                .fetch_all(pool)
                .await
                .unwrap_or_else(|e| panic!("snapshot {name}: {e}"));
            snap.push((
                name.to_owned(),
                rows.into_iter().map(String::into_bytes).collect(),
            ));
        }
        snap
    }

    let before = snapshot_all(&legacy_pool).await;
    legacy_pool.close().await;

    // Upgrade + boot #1: `SqliteStore::open` runs migration 0012_erasure_log.sql.
    let upgraded = SqliteStore::open(&db_path).await.expect("open upgraded");
    let after_upgrade = snapshot_all(upgraded.pool()).await;
    assert_eq!(
        before, after_upgrade,
        "opening/migrating an existing DB MUST leave EVERY existing row byte-for-byte unchanged!"
    );
    assert!(
        upgraded.list_erasure_log(10).await.unwrap().is_empty(),
        "migration/boot must not append erasure_log rows"
    );
    upgraded.close().await;

    // Boot #2: re-opening the upgraded DB must ALSO leave EVERY row byte-for-byte unchanged.
    let reopened = SqliteStore::open(&db_path).await.expect("reopen");
    let after_reopen = snapshot_all(reopened.pool()).await;
    assert_eq!(before, after_reopen);
    reopened.close().await;
}

#[tokio::test]
async fn upgrade_from_020_or_021_with_0013_and_0014_applies_0012_and_preserves_all_rows() {
    // Build a real 0.2.0/0.2.1-shaped database with migrations 0001..=0011, 0013, and 0014
    // already applied (skipping 0012), populate rows including `receipts`, `receipt_details`, and
    // `held_actions.seal`, then open with `SqliteStore::open` and verify 0012 applies cleanly
    // while every pre-existing row remains byte-for-byte unchanged.
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("legacy-021-schema.db");
    let options = SqliteConnectOptions::new()
        .filename(&db_path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true);
    let legacy_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("connect legacy 0.2.1");

    let mig_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let mut legacy_migs = Vec::new();
    for entry in fs::read_dir(&mig_dir).expect("read migrations dir") {
        let path = entry.expect("entry").path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if name.ends_with(".sql") && !name.starts_with("0012_") {
            legacy_migs.push((name, path));
        }
    }
    legacy_migs.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        legacy_migs.len(),
        13,
        "expected migrations 0001..=0011, 0013, and 0014"
    );

    let legacy_mig_dir = dir.path().join("mig-021");
    fs::create_dir_all(&legacy_mig_dir).expect("mkdir");
    for (name, src) in &legacy_migs {
        fs::copy(src, legacy_mig_dir.join(name)).expect("copy migration");
    }
    let legacy_migrator = sqlx::migrate::Migrator::new(legacy_mig_dir.as_path())
        .await
        .expect("legacy migrator");
    legacy_migrator
        .run(&legacy_pool)
        .await
        .expect("apply 0001..=0011, 0013, 0014");

    let pre_versions: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&legacy_pool)
            .await
            .expect("pre versions");
    assert_eq!(
        pre_versions,
        vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 14],
        "legacy DB must have 0001..=0011, 0013, 0014 applied and lack 0012"
    );

    let old_email = "existing.021.user@example.test";
    let call_id = Uuid::now_v7().to_string();
    let stage_id = Uuid::now_v7().to_string();
    let now_iso = "2026-12-26T00:00:00.000000000Z";
    let exp_iso = "2026-12-27T00:00:00.000000000Z";
    let zeros64 = "0".repeat(64);
    let sig128 = "a".repeat(128);
    let salt64 = "b".repeat(64);
    let raw_call_json = format!(r#"{{"to":"{old_email}","body":"from-021"}}"#);
    let raw_held_json = format!(r#"{{"stage_id":"{stage_id}","to":"{old_email}"}}"#);
    let raw_detail = format!("550 user {old_email} unknown");
    let raw_taint_json = format!(r#"["resource_read:mailto:{old_email}"]"#);
    let receipt_body = format!(r#"{{"kind":"decision","call_id":"{call_id}","verdict":"allow"}}"#);
    let receipt_content = format!(r#"{{"approved_by":"{old_email}"}}"#);

    sqlx::query(
        "INSERT INTO events (call_id, session_id, agent_id, upstream, tool, namespaced_tool, verdict, target, metadata_json, created_at) \
         VALUES (?1, 's-021', 'a-021', 'mail', 'send', 'mail__send', 'allow', ?2, ?3, 1798243200000)",
    )
    .bind(&call_id)
    .bind(old_email)
    .bind(format!(r#"{{"approved_by":"{old_email}"}}"#))
    .execute(&legacy_pool)
    .await
    .expect("seed 0.2.1 event");

    sqlx::query(
        "INSERT INTO spend_ledger (idempotency_key, call_id, session_id, agent_id, user_id, payee, amount_decimal, currency, created_at) \
         VALUES ('k-021', ?1, 's-021', 'a-021', 'u-021', ?2, '42.50', 'USD', 1798243200000)",
    )
    .bind(&call_id)
    .bind(old_email)
    .execute(&legacy_pool)
    .await
    .expect("seed 0.2.1 spend");

    sqlx::query(
        "INSERT INTO staged_actions (stage_id, call_id, session_id, agent_id, namespaced_tool, canonical_call_json, body_sha256, status, staged_at, updated_at, state_precondition_json) \
         VALUES (?1, ?2, 's-021', 'a-021', 'mail__send', ?3, ?4, 'pending', ?5, ?5, NULL)",
    )
    .bind(&stage_id)
    .bind(&call_id)
    .bind(&raw_call_json)
    .bind(&zeros64)
    .bind(now_iso)
    .execute(&legacy_pool)
    .await
    .expect("seed 0.2.1 staged");

    sqlx::query(
        "INSERT INTO held_actions (stage_id, request_json, created_at, expires_at, approved, decided_by, auth_strength, decided_at, pass_expires_at, seal) \
         VALUES (?1, ?2, ?3, ?4, 1, ?5, 'passkey', ?3, ?4, 'seal-021-hex')",
    )
    .bind(&stage_id)
    .bind(&raw_held_json)
    .bind(now_iso)
    .bind(exp_iso)
    .bind(old_email)
    .execute(&legacy_pool)
    .await
    .expect("seed 0.2.1 held with 0014 seal");

    sqlx::query(
        "INSERT INTO audit_log (call_id, session_id, agent_id, namespaced_tool, canonical_args_sha256, ring0_verdict, pdp_verdict, final_verdict, decision_status, taint_trust, taint_sens, tainted_sources_json, latency_ms, approved_by, created_at, sealed_handles_count) \
         VALUES (?1, 's-021', 'a-021', 'mail__send', ?2, 'allow', 'allow', 'allow', 'allowed_policy', 'untrusted', 'sensitive', ?3, 9, ?4, ?5, 0)",
    )
    .bind(&call_id)
    .bind(&zeros64)
    .bind(&raw_taint_json)
    .bind(old_email)
    .bind(now_iso)
    .execute(&legacy_pool)
    .await
    .expect("seed 0.2.1 audit");

    sqlx::query(
        "INSERT INTO call_outcomes (call_id, phase, policy_sha256, created_at) \
         VALUES (?1, 'started', ?2, ?3)",
    )
    .bind(&call_id)
    .bind(&zeros64)
    .bind(now_iso)
    .execute(&legacy_pool)
    .await
    .expect("seed 0.2.1 outcome started");

    sqlx::query(
        "INSERT INTO call_outcomes (call_id, phase, outcome, detail, created_at) \
         VALUES (?1, 'result', 'failed', ?2, ?3)",
    )
    .bind(&call_id)
    .bind(&raw_detail)
    .bind(now_iso)
    .execute(&legacy_pool)
    .await
    .expect("seed 0.2.1 outcome result");

    sqlx::query(
        "INSERT INTO taint_ledger (session_id, trust, sens, tainted_sources_json, updated_at) \
         VALUES ('s-021', 'untrusted', 'sensitive', ?1, ?2)",
    )
    .bind(&raw_taint_json)
    .bind(now_iso)
    .execute(&legacy_pool)
    .await
    .expect("seed 0.2.1 taint");

    sqlx::query(
        "INSERT INTO approval_grants (grant_id, scope, namespaced_tool, target_pattern, auth_strength, expires_at, created_at) \
         VALUES ('g-021', 'tool_and_target', 'mail__send', ?1, 'passkey', ?2, ?3)",
    )
    .bind(old_email)
    .bind(exp_iso)
    .bind(now_iso)
    .execute(&legacy_pool)
    .await
    .expect("seed 0.2.1 grant");

    sqlx::query(
        "INSERT INTO receipts (seq, call_id, body, hash, sig) \
         VALUES (1, ?1, ?2, ?3, ?4)",
    )
    .bind(&call_id)
    .bind(&receipt_body)
    .bind(&zeros64)
    .bind(&sig128)
    .execute(&legacy_pool)
    .await
    .expect("seed 0.2.1 receipt (0013)");

    sqlx::query(
        "INSERT INTO receipt_details (seq, salt, content) \
         VALUES (1, ?1, ?2)",
    )
    .bind(&salt64)
    .bind(&receipt_content)
    .execute(&legacy_pool)
    .await
    .expect("seed 0.2.1 receipt_details (0013)");

    async fn snapshot_021(pool: &sqlx::SqlitePool) -> Vec<(String, Vec<Vec<u8>>)> {
        let queries = [
            (
                "events",
                "SELECT call_id || '|' || COALESCE(target,'') || '|' || metadata_json FROM events ORDER BY id",
            ),
            (
                "spend_ledger",
                "SELECT idempotency_key || '|' || payee || '|' || amount_decimal || '|' || currency FROM spend_ledger ORDER BY id",
            ),
            (
                "staged_actions",
                "SELECT stage_id || '|' || canonical_call_json || '|' || status FROM staged_actions ORDER BY stage_id",
            ),
            (
                "held_actions",
                "SELECT stage_id || '|' || request_json || '|' || COALESCE(decided_by,'') || '|' || COALESCE(CAST(approved AS TEXT),'') || '|' || COALESCE(seal,'') FROM held_actions ORDER BY stage_id",
            ),
            (
                "audit_log",
                "SELECT call_id || '|' || canonical_args_sha256 || '|' || tainted_sources_json || '|' || COALESCE(approved_by,'') FROM audit_log ORDER BY id",
            ),
            (
                "call_outcomes",
                "SELECT call_id || '|' || phase || '|' || COALESCE(outcome,'') || '|' || COALESCE(detail,'') FROM call_outcomes ORDER BY id",
            ),
            (
                "taint_ledger",
                "SELECT session_id || '|' || trust || '|' || sens || '|' || tainted_sources_json FROM taint_ledger ORDER BY session_id",
            ),
            (
                "approval_grants",
                "SELECT grant_id || '|' || COALESCE(target_pattern,'') || '|' || COALESCE(revoked_at,'') FROM approval_grants ORDER BY grant_id",
            ),
            (
                "receipts",
                "SELECT CAST(seq AS TEXT) || '|' || COALESCE(call_id,'') || '|' || body || '|' || hash || '|' || sig FROM receipts ORDER BY seq",
            ),
            (
                "receipt_details",
                "SELECT CAST(seq AS TEXT) || '|' || salt || '|' || COALESCE(content,'') FROM receipt_details ORDER BY seq",
            ),
        ];
        let mut snap = Vec::new();
        for (name, sql) in queries {
            let rows: Vec<String> = sqlx::query_scalar(sql)
                .fetch_all(pool)
                .await
                .unwrap_or_else(|e| panic!("snapshot {name}: {e}"));
            snap.push((
                name.to_owned(),
                rows.into_iter().map(String::into_bytes).collect(),
            ));
        }
        snap
    }

    let before = snapshot_021(&legacy_pool).await;
    legacy_pool.close().await;

    // Upgrade #1: `SqliteStore::open` must apply missing migration 0012 even though 0013 & 0014
    // were already applied, and leave every pre-existing row unchanged.
    let upgraded = SqliteStore::open(&db_path)
        .await
        .expect("open upgraded 0.2.1 DB");

    let migs_after: Vec<(i64, bool)> =
        sqlx::query_as("SELECT version, success FROM _sqlx_migrations ORDER BY version")
            .fetch_all(upgraded.pool())
            .await
            .expect("post-upgrade migrations");
    assert_eq!(
        migs_after,
        (1..=14).map(|v| (v, true)).collect::<Vec<_>>(),
        "all 14 migrations including 0012 must be recorded as successful"
    );

    let erasure_objects: Vec<(String, String)> = sqlx::query_as(
        "SELECT type, name FROM sqlite_master WHERE tbl_name = 'erasure_log' AND name NOT LIKE 'sqlite_%' ORDER BY type, name",
    )
    .fetch_all(upgraded.pool())
    .await
    .expect("erasure_log schema objects");
    assert_eq!(
        erasure_objects,
        vec![
            (
                "index".to_owned(),
                "idx_erasure_log_subject_hmac".to_owned()
            ),
            ("table".to_owned(), "erasure_log".to_owned()),
            ("trigger".to_owned(), "trg_erasure_log_no_delete".to_owned()),
            ("trigger".to_owned(), "trg_erasure_log_no_update".to_owned()),
        ]
    );

    let (_mode, integrity_ok) = upgraded.check_wal_integrity().await.expect("integrity");
    assert!(integrity_ok, "PRAGMA integrity_check must pass");

    let after_upgrade = snapshot_021(upgraded.pool()).await;
    assert_eq!(
        before, after_upgrade,
        "upgrading a 0.2.0/0.2.1 DB must leave EVERY existing row byte-for-byte unchanged!"
    );
    assert!(
        upgraded.list_erasure_log(10).await.unwrap().is_empty(),
        "migration/boot must not append erasure_log rows"
    );
    let mig_rows_after_1: Vec<(i64, String, bool, i64)> = sqlx::query_as(
        "SELECT version, CAST(installed_on AS TEXT), success, execution_time FROM _sqlx_migrations ORDER BY version",
    )
    .fetch_all(upgraded.pool())
    .await
    .expect("mig rows 1");
    upgraded.close().await;

    // Reopen #2: idempotent — no error, no migration re-run, rows unchanged.
    let reopened = SqliteStore::open(&db_path)
        .await
        .expect("reopen upgraded DB");
    let mig_rows_after_2: Vec<(i64, String, bool, i64)> = sqlx::query_as(
        "SELECT version, CAST(installed_on AS TEXT), success, execution_time FROM _sqlx_migrations ORDER BY version",
    )
    .fetch_all(reopened.pool())
    .await
    .expect("mig rows 2");
    assert_eq!(
        mig_rows_after_1, mig_rows_after_2,
        "migrations must not re-run on reopen"
    );
    let after_reopen = snapshot_021(reopened.pool()).await;
    assert_eq!(before, after_reopen);
    reopened.close().await;
}

#[tokio::test]
async fn dry_run_reports_exact_counts_with_zero_mutations_and_zero_erasure_log() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let key = test_key();
    let (alice_stage_id, _bob_stage_id, _audit_id) = seed_alice_and_bob(&store, &key).await;

    let report = store
        .erase_recipient(
            "ALICE@EXAMPLE.TEST",
            &key,
            ErasureOptions {
                dry_run: true,
                actor: "owner:test".to_owned(),
                approvals_cancelled: 0,
            },
        )
        .await
        .expect("dry run");

    assert!(report.dry_run);
    assert_eq!(
        report.subject_hmac,
        key.hmac_recipient("alice@example.test")
    );
    assert_eq!(report.events_scrubbed, 2);
    assert_eq!(report.staged_actions_scrubbed, 1);
    assert_eq!(report.held_actions_scrubbed, 1);
    assert_eq!(report.held_actions_immutable, 0);
    assert_eq!(report.spend_ledger_scrubbed, 1);
    assert_eq!(report.grants_revoked, 1);
    assert_eq!(report.taint_scrubbed, 1);
    assert_eq!(report.receipts_scrubbed, 0);
    assert_eq!(report.may_still_hold_address, 0);
    assert_eq!(report.may_still_hold_truncated_address, 0);
    assert_eq!(report.total_scrubbed, 7);
    assert!(report.erasure_log_seq.is_none());
    assert!(report.erasure_log_hash.is_none());

    // Verify ZERO mutations occurred.
    let log = store.list_erasure_log(10).await.expect("list");
    assert!(log.is_empty(), "dry-run must append ZERO erasure_log rows");
    let staged = store
        .get_staged_action(alice_stage_id)
        .await
        .expect("get staged")
        .expect("still present");
    assert_eq!(staged.status, StagedActionStatus::Pending);
    let held = store
        .held_action(alice_stage_id)
        .await
        .expect("get held")
        .expect("present");
    assert!(held.approved.is_none());
    assert!(
        store
            .is_known_payee("owner", "alice@example.test")
            .await
            .expect("known payee")
    );
}

#[tokio::test]
async fn full_erasure_scrubs_mutable_tables_preserves_audit_and_others_and_is_idempotent() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let key = test_key();
    let (alice_stage_id, bob_stage_id, audit_call_id) = seed_alice_and_bob(&store, &key).await;

    let report = store
        .erase_recipient(
            "alice@example.test",
            &key,
            ErasureOptions {
                dry_run: false,
                actor: "owner:test".to_owned(),
                approvals_cancelled: 1,
            },
        )
        .await
        .expect("erase");

    assert!(!report.dry_run);
    assert_eq!(report.events_scrubbed, 2);
    assert_eq!(report.staged_actions_scrubbed, 1);
    assert_eq!(report.held_actions_scrubbed, 1);
    assert_eq!(report.held_actions_immutable, 0);
    assert_eq!(report.spend_ledger_scrubbed, 1);
    assert_eq!(report.approvals_cancelled, 1);
    assert_eq!(report.grants_revoked, 1);
    assert_eq!(report.taint_scrubbed, 1);
    assert_eq!(report.receipts_scrubbed, 0);
    assert_eq!(report.erasure_log_seq, Some(1));
    assert!(report.erasure_log_hash.is_some());
    assert_eq!(report.affected_held_stage_ids, vec![alice_stage_id]);

    // 1. Spend ledger: payee replaced with "[erased]", amount + currency intact!
    assert!(
        !store
            .is_known_payee("owner", "alice@example.test")
            .await
            .expect("alice payee gone")
    );
    assert!(
        store
            .is_known_payee("owner", ERASED_MARKER)
            .await
            .expect("erased marker present")
    );
    assert!(
        store
            .is_known_payee("owner", "bob@example.test")
            .await
            .expect("bob payee intact")
    );
    let total_spend = store
        .sum_spend_session("sess-spend", Currency::USD)
        .await
        .expect("sum spend");
    assert_eq!(
        total_spend,
        Decimal::from_str("52.50").unwrap(),
        "cumulative spend amount & currency must stay intact after payee erasure"
    );

    // 2. Staged actions + held actions: alice expired & cancelled; bob untouched!
    let raw_staged: (String, String) = sqlx::query_as(
        "SELECT status, canonical_call_json FROM staged_actions WHERE stage_id = ?1",
    )
    .bind(alice_stage_id.to_string())
    .fetch_one(store.pool())
    .await
    .expect("raw staged");
    assert_eq!(raw_staged.0, "expired");
    assert_eq!(raw_staged.1, ERASED_STAGED_CALL_JSON);
    assert!(
        store.get_staged_action(alice_stage_id).await.is_err(),
        "erased staged action must fail closed on decode"
    );
    assert_eq!(
        store
            .staged_action_status(alice_stage_id)
            .await
            .expect("status query works cleanly after erasure"),
        Some(StagedActionStatus::Expired)
    );
    let alice_held = store
        .held_action(alice_stage_id)
        .await
        .expect("erased held action still deserializes cleanly")
        .expect("present");
    assert_eq!(alice_held.approved, Some(false));
    assert_eq!(alice_held.decided_by.as_deref(), Some("system:erasure"));
    assert_eq!(
        alice_held.request.canonical_diff.canonical_args["to"],
        ERASED_MARKER
    );
    let bob_staged = store
        .get_staged_action(bob_stage_id)
        .await
        .expect("bob staged")
        .expect("present");
    assert_eq!(bob_staged.status, StagedActionStatus::Pending);

    // 3. Events: alice's masked/raw rows scrubbed; alex (same mask!) + bob + malice untouched!
    let targets: Vec<Option<String>> =
        sqlx::query_scalar("SELECT target FROM events ORDER BY id ASC")
            .fetch_all(store.pool())
            .await
            .expect("targets");
    assert_eq!(
        targets,
        vec![
            Some("[erased]".to_owned()),
            Some("[erased]".to_owned()),
            Some("a***@example.test".to_owned()), // alex untouched!
            Some("bob@example.test".to_owned()),
            Some("malice@example.test".to_owned()),
        ]
    );

    // 4. Grants revoked & scrubbed; taint_ledger scrubbed while keeping trust/sens monotone!
    let active_grants = store
        .list_active_approval_grants(Utc::now())
        .await
        .expect("active grants");
    assert!(active_grants.is_empty());
    let sess_taint = store
        .get_session_taint("sess-taint-alice")
        .await
        .expect("taint");
    assert_eq!(sess_taint.trust, TrustLevel::Untrusted);
    assert_eq!(sess_taint.sens, SensitivityLevel::Sensitive);
    assert!(
        sess_taint
            .tainted_sources
            .iter()
            .all(|s| !s.contains("alice@example.test"))
    );

    // 5. Rust audit_log untouched & append-only triggers still abort UPDATE/DELETE!
    assert!(
        store
            .get_audit_by_call_id(audit_call_id)
            .await
            .expect("get audit")
            .is_some()
    );
    let audit_upd = sqlx::query("UPDATE audit_log SET approved_by = 'x' WHERE call_id = ?1")
        .bind(audit_call_id.to_string())
        .execute(store.pool())
        .await;
    assert!(audit_upd.is_err(), "audit_log UPDATE must remain blocked");
    let audit_del = sqlx::query("DELETE FROM audit_log WHERE call_id = ?1")
        .bind(audit_call_id.to_string())
        .execute(store.pool())
        .await;
    assert!(audit_del.is_err(), "audit_log DELETE must remain blocked");

    // 6. erasure_log append-only triggers abort UPDATE/DELETE and chain verifies cleanly.
    let el_upd = sqlx::query("UPDATE erasure_log SET actor = 'tampered' WHERE seq = 1")
        .execute(store.pool())
        .await;
    assert!(el_upd.is_err(), "erasure_log UPDATE must be aborted");
    let el_del = sqlx::query("DELETE FROM erasure_log WHERE seq = 1")
        .execute(store.pool())
        .await;
    assert!(el_del.is_err(), "erasure_log DELETE must be aborted");

    let verify1 = store.verify_erasure_log().await.expect("verify 1");
    assert!(verify1.valid);
    assert_eq!(verify1.entries_verified, 1);

    // 7. Running erasure a SECOND time is cleanly idempotent (0 rows scrubbed, chain valid).
    let report2 = store
        .erase_recipient(
            "alice@example.test",
            &key,
            ErasureOptions {
                dry_run: false,
                actor: "owner:test".to_owned(),
                approvals_cancelled: 0,
            },
        )
        .await
        .expect("second erase");
    assert_eq!(report2.events_scrubbed, 0);
    assert_eq!(report2.staged_actions_scrubbed, 0);
    assert_eq!(report2.held_actions_scrubbed, 0);
    assert_eq!(report2.spend_ledger_scrubbed, 0);
    assert_eq!(report2.grants_revoked, 0);
    assert_eq!(report2.taint_scrubbed, 0);
    assert_eq!(report2.total_scrubbed, 0);
    assert_eq!(report2.erasure_log_seq, Some(2));

    let verify2 = store.verify_erasure_log().await.expect("verify 2");
    assert!(verify2.valid);
    assert_eq!(verify2.entries_verified, 2);
}

#[tokio::test]
async fn held_actions_mask_on_new_transitions_and_respect_0007_triggers_on_erasure() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let key = test_key();
    let now = Utc::now();

    // 1. NEW post-upgrade held action -> answered with owner email & consumed via `use_held_action_pass`:
    //    `decided_by` is masked on answer AND `request_json` is masked atomically before `used_at` freezes it!
    let s_new = Uuid::now_v7();
    let c_new = make_canonical_call("send", json!({ "to": "alice@example.test", "body": "Hi" }));
    let h_new = make_held_action(s_new, &c_new);
    store
        .insert_staged_and_held_action(
            &StagedAction {
                stage_id: s_new,
                call_id: c_new.call_id,
                canonical_call: c_new.clone(),
                body_sha256: [0x21; 32],
                status: StagedActionStatus::Pending,
                staged_at: now,
                state_precondition: None,
            },
            Some((&h_new, "seal")),
        )
        .await
        .expect("insert new held");

    let answered = store
        .answer_held_action(
            &HeldActionDecision {
                stage_id: s_new,
                body_sha256: h_new.body_sha256,
                approved: true,
                auth_strength: AuthStrength::Passkey,
                decided_by: "owner@example.test".to_owned(),
                decided_at: now,
                expires_at: now + Duration::minutes(15),
                cloud_sig: [0; 64],
            },
            "agent",
            "session",
            now + Duration::minutes(15),
            now,
        )
        .await
        .expect("answer");
    assert!(answered);
    let rec_after_ans = store.held_action(s_new).await.unwrap().unwrap();
    assert_eq!(
        rec_after_ans.decided_by.as_deref(),
        Some("o***@example.test")
    );

    let used = store
        .use_held_action_pass(s_new, Uuid::now_v7(), now)
        .await
        .expect("use pass");
    assert!(used);
    let rec_after_use = store.held_action(s_new).await.unwrap().unwrap();
    assert_eq!(
        rec_after_use.request.canonical_diff.canonical_args["to"], "a***@example.test",
        "use_held_action_pass must mask request_json before used_at freezes the row"
    );

    // 2. NEW denied held action masks BOTH `decided_by` and `request_json` atomically.
    let s_deny = Uuid::now_v7();
    let c_deny = make_canonical_call("send", json!({ "to": "alice@example.test" }));
    let h_deny = make_held_action(s_deny, &c_deny);
    store
        .insert_staged_and_held_action(
            &StagedAction {
                stage_id: s_deny,
                call_id: c_deny.call_id,
                canonical_call: c_deny,
                body_sha256: [0x22; 32],
                status: StagedActionStatus::Pending,
                staged_at: now,
                state_precondition: None,
            },
            Some((&h_deny, "seal")),
        )
        .await
        .expect("insert deny held");
    assert!(
        store
            .answer_held_action(
                &HeldActionDecision {
                    stage_id: s_deny,
                    body_sha256: h_deny.body_sha256,
                    approved: false,
                    auth_strength: AuthStrength::Passkey,
                    decided_by: "owner@example.test".to_owned(),
                    decided_at: now,
                    expires_at: now + Duration::minutes(15),
                    cloud_sig: [0; 64],
                },
                "agent",
                "session",
                now + Duration::minutes(15),
                now,
            )
            .await
            .unwrap()
    );
    let rec_deny = store.held_action(s_deny).await.unwrap().unwrap();
    assert_eq!(rec_deny.decided_by.as_deref(), Some("o***@example.test"));
    assert_eq!(
        rec_deny.request.canonical_diff.canonical_args["to"],
        "a***@example.test"
    );

    // 3. Approved-but-unused held action: erasure scrubs `request_json` and expires `staged_actions`
    //    so `use_held_action_pass` fails closed, while respecting `trg_held_actions_answer_once`.
    let s_unused = Uuid::now_v7();
    let c_unused = make_canonical_call("send", json!({ "to": "alice@example.test" }));
    let h_unused = make_held_action(s_unused, &c_unused);
    store
        .insert_staged_and_held_action(
            &StagedAction {
                stage_id: s_unused,
                call_id: c_unused.call_id,
                canonical_call: c_unused,
                body_sha256: [0x23; 32],
                status: StagedActionStatus::Pending,
                staged_at: now,
                state_precondition: None,
            },
            Some((&h_unused, "seal")),
        )
        .await
        .expect("insert unused");
    assert!(
        store
            .answer_held_action(
                &HeldActionDecision {
                    stage_id: s_unused,
                    body_sha256: h_unused.body_sha256,
                    approved: true,
                    auth_strength: AuthStrength::Passkey,
                    decided_by: "owner".to_owned(),
                    decided_at: now,
                    expires_at: now + Duration::minutes(15),
                    cloud_sig: [0; 64],
                },
                "agent",
                "session",
                now + Duration::minutes(15),
                now,
            )
            .await
            .unwrap()
    );

    // 4. Historical pre-upgrade already-used `held_actions` row (`used_at IS NOT NULL`) with raw email:
    //    `trg_held_actions_use_once` blocks UPDATE — erasure must leave it untouched and count it in `held_actions_immutable`!
    let s_hist_used = Uuid::now_v7();
    let c_hist_used = make_canonical_call("send", json!({ "to": "alice@example.test" }));
    let h_hist_used = make_held_action(s_hist_used, &c_hist_used);
    store
        .insert_staged_action(&StagedAction {
            stage_id: s_hist_used,
            call_id: c_hist_used.call_id,
            canonical_call: c_hist_used,
            body_sha256: [0x24; 32],
            status: StagedActionStatus::Released,
            staged_at: now,
            state_precondition: None,
        })
        .await
        .expect("insert hist staged");
    let now_str = now.to_rfc3339();
    let exp_str = (now + Duration::hours(1)).to_rfc3339();
    sqlx::query(
        "INSERT INTO held_actions (stage_id, request_json, created_at, expires_at, approved, decided_by, auth_strength, decided_at, pass_expires_at, used_at, used_call_id) \
         VALUES (?1, ?2, ?3, ?4, 1, 'owner', 'passkey', ?3, ?4, ?3, ?5)",
    )
    .bind(s_hist_used.to_string())
    .bind(serde_json::to_string(&h_hist_used).unwrap())
    .bind(&now_str)
    .bind(&exp_str)
    .bind(Uuid::now_v7().to_string())
    .execute(store.pool())
    .await
    .expect("seed hist used held");

    let dry = store
        .erase_recipient(
            "alice@example.test",
            &key,
            ErasureOptions {
                dry_run: true,
                actor: "owner:test".to_owned(),
                approvals_cancelled: 0,
            },
        )
        .await
        .expect("dry");
    assert_eq!(dry.held_actions_scrubbed, 1, "s_unused should be scrubbed");
    assert_eq!(
        dry.held_actions_immutable, 1,
        "historical already-used held_actions row must be reported in held_actions_immutable"
    );

    let real = store
        .erase_recipient("alice@example.test", &key, ErasureOptions::default())
        .await
        .expect("real erase");
    assert_eq!(real.held_actions_scrubbed, 1);
    assert_eq!(real.held_actions_immutable, 1);

    // Unused approved pass was scrubbed and can NEVER be used!
    let after_unused = store.held_action(s_unused).await.unwrap().unwrap();
    assert_eq!(
        after_unused.request.canonical_diff.canonical_args["to"],
        ERASED_MARKER
    );
    assert!(
        !store
            .use_held_action_pass(s_unused, Uuid::now_v7(), now)
            .await
            .unwrap(),
        "erased approved pass must NEVER be usable"
    );

    // Trigger `trg_held_actions_use_once` still exists and protects `s_hist_used`!
    let upd_used = sqlx::query("UPDATE held_actions SET request_json = '{}' WHERE stage_id = ?1")
        .bind(s_hist_used.to_string())
        .execute(store.pool())
        .await;
    assert!(
        upd_used.is_err(),
        "0007 trg_held_actions_use_once trigger must remain enforced"
    );
}

#[tokio::test]
async fn call_outcomes_new_writes_mask_before_truncation_and_old_rows_stay_append_only() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let key = test_key();
    let policy_sha = "a".repeat(64);

    // 1. New write where recipient email straddles the 300-char limit: MUST mask BEFORE cutting!
    let c_new = Uuid::now_v7();
    store
        .record_call_started(c_new, &policy_sha)
        .await
        .expect("start");
    let detail_straddling = format!("{} margaret.thornbury@example.com", "x".repeat(285));
    store
        .record_call_result(c_new, CallOutcome::Failed, Some(&detail_straddling))
        .await
        .expect("result");

    let outcomes = store.call_outcomes(&[c_new]).await.expect("get outcomes");
    let stored_detail = outcomes[&c_new].detail.as_deref().unwrap();
    assert!(stored_detail.chars().count() <= 300);
    assert!(
        !stored_detail.contains("margaret"),
        "call_outcomes.detail must mask emails BEFORE 300-char cut: {stored_detail}"
    );
    assert!(
        stored_detail.contains("m***@"),
        "expected masked email prefix: {stored_detail}"
    );

    // 2. Historical pre-upgrade append-only `call_outcomes` row stays untouched by erasure.
    let c_old = Uuid::now_v7();
    store
        .record_call_started(c_old, &policy_sha)
        .await
        .expect("start old");
    sqlx::query(
        "INSERT INTO call_outcomes (call_id, phase, outcome, detail, created_at) \
         VALUES (?1, 'result', 'failed', '550 unknown margaret.thornbury@example.com', '2025-01-01T00:00:00Z')",
    )
    .bind(c_old.to_string())
    .execute(store.pool())
    .await
    .expect("seed old outcome");

    let _ = store
        .erase_recipient(
            "margaret.thornbury@example.com",
            &key,
            ErasureOptions::default(),
        )
        .await
        .expect("erase");

    let old_out = store.call_outcomes(&[c_old]).await.expect("get old");
    assert_eq!(
        old_out[&c_old].detail.as_deref(),
        Some("550 unknown margaret.thornbury@example.com"),
        "append-only call_outcomes must never be altered"
    );
    let upd = sqlx::query("UPDATE call_outcomes SET detail = 'x' WHERE call_id = ?1")
        .bind(c_old.to_string())
        .execute(store.pool())
        .await;
    assert!(
        upd.is_err(),
        "call_outcomes UPDATE trigger must remain enforced"
    );
}

#[tokio::test]
async fn truncated_emails_case_a_corroborated_case_b_and_uncorroborated_case_b_through_erase_and_dry_run()
 {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let key = test_key();
    let now = Utc::now();
    let target = "margaret.thornbury@example.com";

    // Case A: `<local>@<domain-prefix>…` directly before `…` (erased to `[erased]…`).
    let id_case_a = store
        .record_event(&EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "s-trunc".to_owned(),
            agent_id: "a".to_owned(),
            upstream: "mail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "mail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some("to margaret.thornbury@exam…".to_owned()),
            metadata_json: json!({}),
            created_at: now,
        })
        .await
        .unwrap();

    // Case A with RFC prefix `o'` (ANOTHER person — must remain untouched!).
    let id_other_a = store
        .record_event(&EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "s-trunc".to_owned(),
            agent_id: "a".to_owned(),
            upstream: "mail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "mail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some("to o'margaret.thornbury@exam…".to_owned()),
            metadata_json: json!({}),
            created_at: now,
        })
        .await
        .unwrap();

    // Case B corroborated: event has `margaret.tho…`, sibling staged_actions row for SAME call_id proves full address!
    let corr_call = make_canonical_call("send", json!({ "to": target }));
    let corr_call_id = corr_call.call_id;
    let id_corr_b = store
        .record_event(&EventRecord {
            call_id: corr_call_id,
            session_id: "s-trunc".to_owned(),
            agent_id: "a".to_owned(),
            upstream: "mail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "mail__send".to_owned(),
            verdict: Verdict::Ask,
            target: Some("margaret.tho…".to_owned()),
            metadata_json: json!({}),
            created_at: now,
        })
        .await
        .unwrap();
    store
        .insert_staged_action(&StagedAction {
            stage_id: Uuid::now_v7(),
            call_id: corr_call_id,
            canonical_call: corr_call,
            body_sha256: [0x55; 32],
            status: StagedActionStatus::Pending,
            staged_at: now,
            state_precondition: None,
        })
        .await
        .unwrap();

    // Case B uncorroborated: event has `margaret.tho…` with NO sibling full record -> leave UNCHANGED & report!
    let id_uncorr_b = store
        .record_event(&EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "s-trunc".to_owned(),
            agent_id: "a".to_owned(),
            upstream: "mail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "mail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some("margaret.tho…".to_owned()),
            metadata_json: json!({}),
            created_at: now,
        })
        .await
        .unwrap();

    // Dry-run must match real erasure counts exactly!
    let dry = store
        .erase_recipient(
            target,
            &key,
            ErasureOptions {
                dry_run: true,
                actor: "owner:test".to_owned(),
                approvals_cancelled: 0,
            },
        )
        .await
        .unwrap();
    assert_eq!(dry.events_scrubbed, 2, "Case A + corroborated Case B");
    assert_eq!(dry.staged_actions_scrubbed, 1);
    assert_eq!(dry.may_still_hold_truncated_address, 1);

    let real = store
        .erase_recipient(target, &key, ErasureOptions::default())
        .await
        .unwrap();
    assert_eq!(real.events_scrubbed, 2);
    assert_eq!(real.staged_actions_scrubbed, 1);
    assert_eq!(real.may_still_hold_truncated_address, 1);

    let get_target = |id: i64| {
        let pool = store.pool().clone();
        async move {
            sqlx::query_scalar::<_, Option<String>>("SELECT target FROM events WHERE id = ?1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    assert_eq!(get_target(id_case_a).await.as_deref(), Some("to [erased]…"));
    assert_eq!(
        get_target(id_other_a).await.as_deref(),
        Some("to o'margaret.thornbury@exam…")
    );
    assert_eq!(get_target(id_corr_b).await.as_deref(), Some("[erased]…"));
    assert_eq!(
        get_target(id_uncorr_b).await.as_deref(),
        Some("margaret.tho…"),
        "uncorroborated Case B row must stay byte-for-byte unchanged"
    );

    // Idempotent second run scrubs 0 and continues reporting may_still_hold_truncated_address == 1.
    let second = store
        .erase_recipient(target, &key, ErasureOptions::default())
        .await
        .unwrap();
    assert_eq!(second.total_scrubbed, 0);
    assert_eq!(second.may_still_hold_truncated_address, 1);
}

#[tokio::test]
async fn json_escapes_nested_json_and_cut_json_through_erase_and_dry_run() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let key = test_key();
    let now = Utc::now();
    let target = "margaret.thornbury@example.com";

    // 1. Staged action + held action containing `\n`, `\r`, `\t`, `\u0001`, object key, and nested JSON!
    let nested_inner =
        serde_json::to_string(&json!({ "body": format!("Copy:\n{target}") })).unwrap();
    let s1 = Uuid::now_v7();
    let c1 = make_canonical_call(
        "send",
        json!({
            "body": format!("Copy to:\n{target}\r{target}\t{target}\u{0001}{target}"),
            "nested": nested_inner,
            format!("\n{target}"): "key-hit",
        }),
    );
    let h1 = make_held_action(s1, &c1);
    store
        .insert_staged_and_held_action(
            &StagedAction {
                stage_id: s1,
                call_id: c1.call_id,
                canonical_call: c1,
                body_sha256: [0x61; 32],
                status: StagedActionStatus::Pending,
                staged_at: now,
                state_precondition: None,
            },
            Some((&h1, "seal")),
        )
        .await
        .unwrap();

    // 2. Staged action containing ONLY literal `\\nmargaret...` and `nmargaret...` -> MUST stay untouched!
    let s_keep = Uuid::now_v7();
    let c_keep = make_canonical_call(
        "send",
        json!({
            "literal": format!("Copy:\\n{target}"),
            "other": format!("n{target}"),
        }),
    );
    store
        .insert_staged_action(&StagedAction {
            stage_id: s_keep,
            call_id: c_keep.call_id,
            canonical_call: c_keep,
            body_sha256: [0x62; 32],
            status: StagedActionStatus::Pending,
            staged_at: now,
            state_precondition: None,
        })
        .await
        .unwrap();

    // 3. Events holding cut/unparseable JSON and cut nested JSON (ending in `…`).
    let id_cut = store
        .record_event(&EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "s-json".to_owned(),
            agent_id: "a".to_owned(),
            upstream: "mail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "mail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some(format!(
                r#"{{"body":"Copy:\n{target} and \t{target} and \u0001{target}…"#
            )),
            metadata_json: json!({}),
            created_at: now,
        })
        .await
        .unwrap();
    let id_cut_nested = store
        .record_event(&EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "s-json".to_owned(),
            agent_id: "a".to_owned(),
            upstream: "mail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "mail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some(format!(r#"{{"inner":"{{\"body\":\"Copy:\\n{target}…"#)),
            metadata_json: json!({}),
            created_at: now,
        })
        .await
        .unwrap();
    let id_cut_literal = store
        .record_event(&EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "s-json".to_owned(),
            agent_id: "a".to_owned(),
            upstream: "mail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "mail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some(format!(r#"{{"body":"Copy:\\n{target}…"#)),
            metadata_json: json!({}),
            created_at: now,
        })
        .await
        .unwrap();

    // 3b. Cut-off triple-nested JSON preview (JSON inside JSON inside JSON with `\\\\n`) AND
    //     plain-text rows with real `\n`, `\r`, `\t`, `\b`, `\f`, `\u0001` directly before target
    //     must stay unchanged AND be counted in `may_still_hold_address` (real + dry run), while
    //     plain `nmargaret` / `rmargaret` / `tmargaret` / `bmargaret` / `fmargaret` (no backslash)
    //     stay neither erased nor counted.
    let id_cut_triple = store
        .record_event(&EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "s-json".to_owned(),
            agent_id: "a".to_owned(),
            upstream: "mail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "mail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some(format!(
                r#"{{"a":"{{\"b\":\"{{\\\"c\\\":\\\"Copy:\\\\n{target}…"#
            )),
            metadata_json: json!({}),
            created_at: now,
        })
        .await
        .unwrap();
    let mut plain_backslash_ids = Vec::new();
    for esc in [r"\n", r"\r", r"\t", r"\b", r"\f", r"\u0001"] {
        let text = format!("Copy to:{esc}{target}");
        let id = store
            .record_event(&EventRecord {
                call_id: Uuid::now_v7(),
                session_id: "s-json".to_owned(),
                agent_id: "a".to_owned(),
                upstream: "mail".to_owned(),
                tool: "send".to_owned(),
                namespaced_tool: "mail__send".to_owned(),
                verdict: Verdict::Allow,
                target: Some(text.clone()),
                metadata_json: json!({}),
                created_at: now,
            })
            .await
            .unwrap();
        plain_backslash_ids.push((id, text));
    }
    let mut bare_letter_ids = Vec::new();
    for prefix in ["n", "r", "t", "b", "f"] {
        let text = format!("Copy to: {prefix}{target}");
        let id = store
            .record_event(&EventRecord {
                call_id: Uuid::now_v7(),
                session_id: "s-json".to_owned(),
                agent_id: "a".to_owned(),
                upstream: "mail".to_owned(),
                tool: "send".to_owned(),
                namespaced_tool: "mail__send".to_owned(),
                verdict: Verdict::Allow,
                target: Some(text.clone()),
                metadata_json: json!({}),
                created_at: now,
            })
            .await
            .unwrap();
        bare_letter_ids.push((id, text));
    }

    // Dry-run and real erase must match identically!
    // Unchanged rows counted in `may_still_hold_address`:
    // - `s_keep` (decoded JSON literal `\n` before address)
    // - `id_cut_literal` (cut top-level JSON doubled `\\n`)
    // - `id_cut_triple` (cut triple-nested JSON `\\\\n`)
    // - 6 plain-text `\n`/`\r`/`\t`/`\b`/`\f`/`\u0001` rows
    // Total = 9 (and NONE of the 5 bare `n`/`r`/`t`/`b`/`f` rows without a backslash!).
    let dry = store
        .erase_recipient(
            target,
            &key,
            ErasureOptions {
                dry_run: true,
                actor: "owner:test".to_owned(),
                approvals_cancelled: 0,
            },
        )
        .await
        .unwrap();
    assert_eq!(dry.staged_actions_scrubbed, 1);
    assert_eq!(dry.held_actions_scrubbed, 1);
    assert_eq!(dry.events_scrubbed, 2);
    assert_eq!(dry.may_still_hold_address, 9);

    let real = store
        .erase_recipient(target, &key, ErasureOptions::default())
        .await
        .unwrap();
    assert_eq!(real.staged_actions_scrubbed, 1);
    assert_eq!(real.held_actions_scrubbed, 1);
    assert_eq!(real.events_scrubbed, 2);
    assert_eq!(real.may_still_hold_address, 9);

    // s1 erased; held_action h1 scrubbed cleanly with valid JSON!
    assert!(store.get_staged_action(s1).await.is_err());
    let held1 = store.held_action(s1).await.unwrap().unwrap();
    let args1 = &held1.request.canonical_diff.canonical_args;
    assert_eq!(
        args1["body"],
        "Copy to:\n[erased]\r[erased]\t[erased]\u{0001}[erased]"
    );
    assert_eq!(args1["\n[erased]"], "key-hit");
    let inner_val: serde_json::Value =
        serde_json::from_str(args1["nested"].as_str().unwrap()).unwrap();
    assert_eq!(inner_val["body"], "Copy:\n[erased]");

    // s_keep (literal \\nmargaret + nmargaret) MUST remain untouched!
    let kept = store.get_staged_action(s_keep).await.unwrap().unwrap();
    assert_eq!(kept.status, StagedActionStatus::Pending);
    assert_eq!(
        kept.canonical_call.canonical_args["literal"],
        format!("Copy:\\n{target}")
    );

    // Cut JSON & cut nested JSON erased; cut top-level literal `\\n`, cut triple-nested `\\\\n`,
    // plain `\n`/`\r`/`\t`/`\b`/`\f`/`\u0001`, and bare-letter prefixes all stay untouched!
    let t_cut: String = sqlx::query_scalar("SELECT target FROM events WHERE id = ?1")
        .bind(id_cut)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert!(!t_cut.contains(target), "{t_cut}");
    assert!(t_cut.contains(r"\n[erased]"), "{t_cut}");

    let t_cn: String = sqlx::query_scalar("SELECT target FROM events WHERE id = ?1")
        .bind(id_cut_nested)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert!(!t_cn.contains(target), "{t_cn}");
    assert!(t_cn.contains(r"\\n[erased]"), "{t_cn}");

    let t_lit: String = sqlx::query_scalar("SELECT target FROM events WHERE id = ?1")
        .bind(id_cut_literal)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(t_lit, format!(r#"{{"body":"Copy:\\n{target}…"#));

    let t_triple: String = sqlx::query_scalar("SELECT target FROM events WHERE id = ?1")
        .bind(id_cut_triple)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(
        t_triple,
        format!(r#"{{"a":"{{\"b\":\"{{\\\"c\\\":\\\"Copy:\\\\n{target}…"#)
    );

    for (id, orig) in &plain_backslash_ids {
        let got: String = sqlx::query_scalar("SELECT target FROM events WHERE id = ?1")
            .bind(id)
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(&got, orig, "plain backslash-escape row must stay unchanged");
    }
    for (id, orig) in &bare_letter_ids {
        let got: String = sqlx::query_scalar("SELECT target FROM events WHERE id = ?1")
            .bind(id)
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(&got, orig, "bare-letter row must stay unchanged");
    }

    // Second run scrubs 0 and keeps reporting may_still_hold_address == 9.
    let second = store
        .erase_recipient(target, &key, ErasureOptions::default())
        .await
        .unwrap();
    assert_eq!(second.total_scrubbed, 0);
    assert_eq!(second.may_still_hold_address, 9);
}

#[tokio::test]
async fn symbol_prefixed_rows_unchanged_and_reported_as_may_still_hold_address() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let key = test_key();
    let now = Utc::now();
    let target = "margaret.thornbury@example.com";

    // Seed symbol-prefixed rows across events & staged_actions (all must stay unchanged & be counted!).
    let ambiguous_targets = [
        format!("-{target}"),
        format!("|{target}|"),
        format!("_{target}_"),
        format!("#{target}"),
        format!("~{target}"),
        format!("!{target}"),
        format!("${target}"),
        format!("+{target}"),
        format!("\"...{target}\""),
        format!("*{target}"),
        format!("it's '{target}"),
    ];
    let mut amb_ids = Vec::new();
    for t in &ambiguous_targets {
        let id = store
            .record_event(&EventRecord {
                call_id: Uuid::now_v7(),
                session_id: "s-sym".to_owned(),
                agent_id: "a".to_owned(),
                upstream: "mail".to_owned(),
                tool: "send".to_owned(),
                namespaced_tool: "mail__send".to_owned(),
                verdict: Verdict::Allow,
                target: Some(t.clone()),
                metadata_json: json!({}),
                created_at: now,
            })
            .await
            .unwrap();
        amb_ids.push((id, t.clone()));
    }

    // Also seed a staged_action with symbol-prefixed body after JSON newline.
    let s_amb = Uuid::now_v7();
    let c_amb = make_canonical_call("send", json!({ "body": format!("list:\n-{target}") }));
    store
        .insert_staged_action(&StagedAction {
            stage_id: s_amb,
            call_id: c_amb.call_id,
            canonical_call: c_amb,
            body_sha256: [0x71; 32],
            status: StagedActionStatus::Pending,
            staged_at: now,
            state_precondition: None,
        })
        .await
        .unwrap();

    // Seed compound other-person rows (MUST stay unchanged AND MUST NOT increment may_still_hold_address!).
    let other_people = [
        format!("o'{target}"),
        format!("n{target}"),
        format!("r&{target}"),
    ];
    let mut other_ids = Vec::new();
    for t in &other_people {
        let id = store
            .record_event(&EventRecord {
                call_id: Uuid::now_v7(),
                session_id: "s-other".to_owned(),
                agent_id: "a".to_owned(),
                upstream: "mail".to_owned(),
                tool: "send".to_owned(),
                namespaced_tool: "mail__send".to_owned(),
                verdict: Verdict::Allow,
                target: Some(t.clone()),
                metadata_json: json!({}),
                created_at: now,
            })
            .await
            .unwrap();
        other_ids.push((id, t.clone()));
    }

    let expected_flagged = (ambiguous_targets.len() + 1) as u64; // 11 events + 1 staged_action = 12

    // Dry-run preview reports exact count!
    let dry = store
        .erase_recipient(
            target,
            &key,
            ErasureOptions {
                dry_run: true,
                actor: "owner:test".to_owned(),
                approvals_cancelled: 0,
            },
        )
        .await
        .unwrap();
    assert_eq!(dry.total_scrubbed, 0);
    assert_eq!(dry.may_still_hold_address, expected_flagged);
    assert_eq!(dry.may_still_hold_truncated_address, 0);

    // Real erase scrubs 0 rows, leaves EVERY row byte-for-byte unchanged, and reports exact count!
    let real = store
        .erase_recipient(target, &key, ErasureOptions::default())
        .await
        .unwrap();
    assert_eq!(real.total_scrubbed, 0);
    assert_eq!(real.may_still_hold_address, expected_flagged);
    assert_eq!(real.may_still_hold_truncated_address, 0);

    for (id, orig) in amb_ids.iter().chain(other_ids.iter()) {
        let got: String = sqlx::query_scalar("SELECT target FROM events WHERE id = ?1")
            .bind(*id)
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(&got, orig, "row {id} must remain byte-for-byte unchanged");
    }
    assert_eq!(
        store
            .get_staged_action(s_amb)
            .await
            .unwrap()
            .unwrap()
            .status,
        StagedActionStatus::Pending
    );
}

#[tokio::test]
async fn erasure_log_verifier_detects_tampering_and_reordering() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let key = test_key();
    let _ = store
        .erase_recipient("alice@example.test", &key, ErasureOptions::default())
        .await
        .expect("seq 1");
    let _ = store
        .erase_recipient("bob@example.test", &key, ErasureOptions::default())
        .await
        .expect("seq 2");

    assert!(store.verify_erasure_log().await.expect("ok").valid);

    // Simulate an attacker with raw DB access dropping the trigger and mutating seq=1.
    sqlx::query("DROP TRIGGER trg_erasure_log_no_update")
        .execute(store.pool())
        .await
        .expect("drop trigger");
    sqlx::query("UPDATE erasure_log SET events_scrubbed = 999 WHERE seq = 1")
        .execute(store.pool())
        .await
        .expect("tamper row");

    let tampered = store.verify_erasure_log().await.expect("verify tampered");
    assert!(!tampered.valid, "tampered row must fail chain verification");
    assert!(
        tampered
            .error
            .as_deref()
            .unwrap_or("")
            .contains("row_hash mismatch")
    );
}

#[tokio::test]
async fn crash_halfway_rolls_back_all_scrubs_and_leaves_zero_erasure_log() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let key = test_key();
    let (alice_stage_id, _bob_stage_id, _audit_id) = seed_alice_and_bob(&store, &key).await;

    sqlx::query(
        "CREATE TRIGGER test_crash_mid_erasure BEFORE INSERT ON erasure_log \
         BEGIN SELECT RAISE(ABORT, 'simulated crash before commit'); END;",
    )
    .execute(store.pool())
    .await
    .expect("create fail trigger");

    let err = store
        .erase_recipient("alice@example.test", &key, ErasureOptions::default())
        .await
        .expect_err("mid-tx crash must return error");
    assert!(err.to_string().contains("simulated crash before commit"));

    sqlx::query("DROP TRIGGER test_crash_mid_erasure")
        .execute(store.pool())
        .await
        .expect("drop fail trigger");

    // Verify ZERO partial scrubs across events, staged_actions, held_actions, spend_ledger, and erasure_log.
    assert!(
        store.list_erasure_log(10).await.expect("list").is_empty(),
        "rollback must leave zero orphaned erasure_log entries"
    );
    let staged = store
        .get_staged_action(alice_stage_id)
        .await
        .expect("staged still intact")
        .expect("present");
    assert_eq!(staged.status, StagedActionStatus::Pending);
    let held = store
        .held_action(alice_stage_id)
        .await
        .expect("held still intact")
        .expect("present");
    assert!(held.approved.is_none());
    assert!(
        store
            .is_known_payee("owner", "alice@example.test")
            .await
            .expect("payee still intact")
    );
    let raw_target: String =
        sqlx::query_scalar("SELECT target FROM events ORDER BY id ASC LIMIT 1")
            .fetch_one(store.pool())
            .await
            .expect("first event target");
    assert_eq!(raw_target, "Alice@Example.Test");
    assert!(store.verify_erasure_log().await.expect("valid").valid);
}

#[tokio::test]
async fn rejects_empty_invalid_and_accented_idn_recipient_inputs_fail_closed() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let key = test_key();
    for bad in [
        "",
        "   ",
        "not-an-email",
        "@example.test",
        "alice@",
        "alice@localhost",
        "alice@example.123",
        "alice bob@example.test",
        "alice\n@example.test",
        "josé@example.test",
        "alice@münchen.de",
    ] {
        let err = store
            .erase_recipient(bad, &key, ErasureOptions::default())
            .await
            .expect_err("must reject invalid recipient");
        assert!(
            matches!(err, StoreError::InvalidInput(_)),
            "bad={bad:?}: {err}"
        );
    }
    assert!(store.list_erasure_log(10).await.expect("list").is_empty());
}

#[tokio::test]
async fn file_backed_erasure_wipes_raw_db_bytes_survives_restart_and_writes_0600_ledger() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("icy.db");
    let key = test_key();

    let store = SqliteStore::open(&db_path).await.expect("open file db");
    let _ = seed_alice_and_bob(&store, &key).await;

    // Take a backup copy BEFORE erasure to test out-of-band HMAC ledger replay after restore.
    let backup_path = dir.path().join("icy.backup.db");
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(store.pool())
        .await
        .expect("checkpoint before backup");
    fs::copy(&db_path, &backup_path).expect("copy backup");

    let mut ledger = open_erasure_ledger_for_append(&db_path).expect("pre-open ledger");
    let report = store
        .erase_recipient("alice@example.test", &key, ErasureOptions::default())
        .await
        .expect("erase file db");
    let ledger_path = ledger
        .append_entry(&report.subject_hmac, report.created_at)
        .expect("write ledger");
    store.close().await;

    // 1. Out-of-band ledger exists, has 0600 permissions, contains HMAC only (ZERO raw email).
    assert_eq!(ledger_path, erasure_ledger_path(&db_path));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&ledger_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "erasure ledger must have 0600 permissions");
    }
    let ledger_text = fs::read_to_string(&ledger_path).expect("read ledger");
    assert!(ledger_text.contains(&report.subject_hmac));
    assert!(
        !ledger_text.contains('@'),
        "ledger must contain ZERO raw emails"
    );

    // 2. Raw DB + WAL file bytes contain ZERO standalone occurrences of alice@example.test.
    let raw_db = fs::read(&db_path).expect("read db bytes");
    let raw_db_lossy = String::from_utf8_lossy(&raw_db);
    assert!(
        !contains_email_case_insensitive(&raw_db_lossy, "alice@example.test"),
        "secure_delete + wal_checkpoint(TRUNCATE) must remove raw email from DB bytes"
    );
    assert!(
        raw_db_lossy
            .to_ascii_lowercase()
            .contains("bob@example.test"),
        "unrelated recipient must survive"
    );
    assert!(
        raw_db_lossy
            .to_ascii_lowercase()
            .contains("malice@example.test"),
        "superstring recipient malice@example.test must survive"
    );
    let wal_path = dir.path().join("icy.db-wal");
    if wal_path.exists() {
        let raw_wal = fs::read(&wal_path).expect("read wal");
        let raw_wal_lossy = String::from_utf8_lossy(&raw_wal);
        assert!(!contains_email_case_insensitive(
            &raw_wal_lossy,
            "alice@example.test"
        ));
    }

    // 3. Reopening survives restart with valid erasure_log chain and zero alice rows.
    let reopened = SqliteStore::open(&db_path).await.expect("reopen");
    let verified = reopened
        .verify_erasure_log()
        .await
        .expect("verify after reopen");
    assert!(verified.valid);
    assert_eq!(verified.entries_verified, 1);
    assert!(
        !reopened
            .is_known_payee("owner", "alice@example.test")
            .await
            .expect("check payee")
    );
    reopened.close().await;

    // 4. Out-of-band HMAC ledger replay on restored backup re-scrubs post-upgrade HMAC-tagged events.
    let restored_path = dir.path().join("restored.db");
    fs::copy(&backup_path, &restored_path).expect("restore backup");
    let restored = SqliteStore::open(&restored_path)
        .await
        .expect("open restored");
    let entries = read_erased_recipient_ledger(&db_path).expect("read ledger");
    let hmacs: Vec<String> = entries.into_iter().map(|(h, _)| h).collect();
    let replayed = restored
        .replay_erasure_ledger_hmacs(&hmacs, "owner:restore-replay")
        .await
        .expect("replay");
    assert_eq!(
        replayed, 1,
        "post-upgrade HMAC-tagged alice event must be re-scrubbed on restore"
    );
    assert!(restored.verify_erasure_log().await.expect("verify").valid);
    restored.close().await;

    // 5. Symlink and permissive mode at erased-recipients.log fail closed!
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let sym_dir = tempdir().expect("sym dir");
        let sym_db = sym_dir.path().join("icy.db");
        let target_file = sym_dir.path().join("real.log");
        fs::write(&target_file, "").unwrap();
        fs::set_permissions(&target_file, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target_file, erasure_ledger_path(&sym_db)).unwrap();
        assert!(
            open_erasure_ledger_for_append(&sym_db).is_err(),
            "symlink ledger must be rejected fail-closed"
        );

        let perm_dir = tempdir().expect("perm dir");
        let perm_db = perm_dir.path().join("icy.db");
        let perm_ledger = erasure_ledger_path(&perm_db);
        fs::write(&perm_ledger, "").unwrap();
        fs::set_permissions(&perm_ledger, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            record_erased_recipient_ledger(&perm_db, &report.subject_hmac, report.created_at)
                .is_err(),
            "0644 ledger must be rejected fail-closed"
        );
    }
}

#[tokio::test]
async fn replay_erasure_ledger_hmacs_handles_multi_recipient_and_duplicate_entries_without_resurrection()
 {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let key = test_key();
    let now = Utc::now();
    let hmac_alice = key.hmac_recipient("alice@example.test");
    let hmac_bob = key.hmac_recipient("bob@example.test");
    let hmac_carol = key.hmac_recipient("carol@example.test");

    let multi_id = store
        .record_event(&EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "sess-multi".to_owned(),
            agent_id: "mail-agent".to_owned(),
            upstream: "gmail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "gmail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some("a***@example.test".to_owned()),
            metadata_json: json!({
                "primary_target_hmac": &hmac_alice,
                "target_hmacs": [&hmac_alice, &hmac_bob],
            }),
            created_at: now,
        })
        .await
        .expect("record multi");

    let carol_bob_id = store
        .record_event(&EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "sess-multi".to_owned(),
            agent_id: "mail-agent".to_owned(),
            upstream: "gmail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "gmail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some("c***@example.test".to_owned()),
            metadata_json: json!({
                "primary_target_hmac": &hmac_carol,
                "target_hmacs": [&hmac_carol, &hmac_bob],
            }),
            created_at: now,
        })
        .await
        .expect("record carol+bob");

    let ledger_hmacs = vec![
        hmac_alice.clone(),
        hmac_alice.clone(),
        hmac_bob.clone(),
        hmac_alice.clone(),
        hmac_bob.clone(),
    ];
    let replayed = store
        .replay_erasure_ledger_hmacs(&ledger_hmacs, "owner:restore-replay")
        .await
        .expect("replay");
    assert_eq!(replayed, 3);

    let (multi_target, multi_meta): (Option<String>, String) =
        sqlx::query_as("SELECT target, metadata_json FROM events WHERE id = ?1")
            .bind(multi_id)
            .fetch_one(store.pool())
            .await
            .expect("multi row");
    assert_eq!(multi_target.as_deref(), Some(ERASED_MARKER));
    assert!(!multi_meta.contains(&hmac_alice));
    assert!(!multi_meta.contains(&hmac_bob));

    let (cb_target, cb_meta): (Option<String>, String) =
        sqlx::query_as("SELECT target, metadata_json FROM events WHERE id = ?1")
            .bind(carol_bob_id)
            .fetch_one(store.pool())
            .await
            .expect("carol+bob row");
    assert_eq!(cb_target.as_deref(), Some("c***@example.test"));
    assert!(cb_meta.contains(&hmac_carol));
    assert!(!cb_meta.contains(&hmac_bob));

    let log = store.list_erasure_log(10).await.expect("list log");
    assert_eq!(log.len(), 2);
    assert!(store.verify_erasure_log().await.expect("verify").valid);

    let again = store
        .replay_erasure_ledger_hmacs(&ledger_hmacs, "owner:restore-replay")
        .await
        .expect("replay 2");
    assert_eq!(again, 0);
    assert_eq!(
        store.list_erasure_log(10).await.expect("list log 2").len(),
        2
    );
}

#[tokio::test]
async fn display_name_mailto_comma_list_and_percent40_events_are_indexed_and_scrubbed() {
    use icy_store_sqlite::{
        extract_normalized_emails, extract_normalized_emails_from_json, mask_emails_in_str,
    };

    assert_eq!(
        extract_normalized_emails("Alice Smith <Alice@Example.Test>, bob@example.test"),
        vec!["alice@example.test", "bob@example.test"]
    );
    assert_eq!(
        extract_normalized_emails("mailto:alice@example.test"),
        vec!["alice@example.test"]
    );
    assert_eq!(
        extract_normalized_emails(
            "https://api.example.test/u?email=alice%40example.test&pct=100%400"
        ),
        vec!["alice@example.test"]
    );
    assert_eq!(
        mask_emails_in_str("https://api.example.test/u?email=alice%40example.test&pct=100%400"),
        "https://api.example.test/u?email=a***@example.test&pct=100%400"
    );
    let nested = json!({
        "message": {
            "recipient_email": "Alice Smith <alice@example.test>",
            "cc": ["bob@example.test", "malice@example.test", "o'brien@x.com"]
        }
    });
    assert_eq!(
        extract_normalized_emails_from_json(&nested),
        vec![
            "alice@example.test",
            "bob@example.test",
            "malice@example.test",
            "o'brien@x.com"
        ]
    );

    let store = SqliteStore::open_in_memory().await.expect("open");
    let key = test_key();
    let now = Utc::now();
    let hmac_alice = key.hmac_recipient("alice@example.test");
    let hmac_alex = key.hmac_recipient("alex@example.test");
    let hmac_bob = key.hmac_recipient("bob@example.test");

    let disp_id = store
        .record_event(&EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "sess-disp".to_owned(),
            agent_id: "mail-agent".to_owned(),
            upstream: "gmail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "gmail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some("Alice Smith <a***@example.test>".to_owned()),
            metadata_json: json!({
                "primary_target_hmac": &hmac_alice,
                "target_hmacs": [&hmac_alice],
            }),
            created_at: now,
        })
        .await
        .expect("display event");

    let mailto_id = store
        .record_event(&EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "sess-disp".to_owned(),
            agent_id: "mail-agent".to_owned(),
            upstream: "gmail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "gmail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some("mailto:a***@example.test".to_owned()),
            metadata_json: json!({
                "primary_target_hmac": &hmac_alice,
                "target_hmacs": [&hmac_alice, &hmac_bob],
            }),
            created_at: now,
        })
        .await
        .expect("mailto event");

    let alex_cc_alice_id = store
        .record_event(&EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "sess-disp".to_owned(),
            agent_id: "mail-agent".to_owned(),
            upstream: "gmail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "gmail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some("a***@example.test".to_owned()),
            metadata_json: json!({
                "primary_target_hmac": &hmac_alex,
                "target_hmacs": [&hmac_alex, &hmac_alice],
            }),
            created_at: now,
        })
        .await
        .expect("alex primary cc alice");

    let report = store
        .erase_recipient("alice@example.test", &key, ErasureOptions::default())
        .await
        .expect("erase");
    assert_eq!(report.events_scrubbed, 3);

    let disp_target: Option<String> = sqlx::query_scalar("SELECT target FROM events WHERE id = ?1")
        .bind(disp_id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(disp_target.as_deref(), Some("Alice Smith <[erased]>"));

    let (mailto_target, mailto_meta): (Option<String>, String) =
        sqlx::query_as("SELECT target, metadata_json FROM events WHERE id = ?1")
            .bind(mailto_id)
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(mailto_target.as_deref(), Some("mailto:[erased]"));
    assert!(!mailto_meta.contains(&hmac_alice));
    assert!(mailto_meta.contains(&hmac_bob));

    let (alex_target, alex_meta): (Option<String>, String) =
        sqlx::query_as("SELECT target, metadata_json FROM events WHERE id = ?1")
            .bind(alex_cc_alice_id)
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(alex_target.as_deref(), Some("a***@example.test"));
    assert!(alex_meta.contains(&hmac_alex));
    assert!(!alex_meta.contains(&hmac_alice));
}

#[tokio::test]
async fn deep_json_nesting_depth_50_and_64_through_erase_recipient() {
    fn nest(mut val: serde_json::Value, depth: usize) -> serde_json::Value {
        for _ in 0..depth {
            val = json!({ "n": val });
        }
        val
    }

    let store = SqliteStore::open_in_memory().await.expect("open");
    let key = test_key();
    let now = Utc::now();
    let target = "alice@example.test";

    for depth in [50usize, 64usize] {
        let stage_id = Uuid::now_v7();
        let call = make_canonical_call("send", nest(json!({ "to": target }), depth));
        let held = make_held_action(stage_id, &call);
        store
            .insert_staged_and_held_action(
                &StagedAction {
                    stage_id,
                    call_id: call.call_id,
                    canonical_call: call,
                    body_sha256: [0x88; 32],
                    status: StagedActionStatus::Pending,
                    staged_at: now,
                    state_precondition: None,
                },
                Some((&held, "seal")),
            )
            .await
            .expect("seed deep staged+held");
    }

    let dry = store
        .erase_recipient(
            target,
            &key,
            ErasureOptions {
                dry_run: true,
                actor: "owner:test".to_owned(),
                approvals_cancelled: 0,
            },
        )
        .await
        .expect("dry");
    assert_eq!(dry.staged_actions_scrubbed, 2);
    assert_eq!(dry.held_actions_scrubbed, 2);

    let real = store
        .erase_recipient(target, &key, ErasureOptions::default())
        .await
        .expect("real");
    assert_eq!(real.staged_actions_scrubbed, 2);
    assert_eq!(real.held_actions_scrubbed, 2);

    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM held_actions WHERE request_json LIKE '%alice@example.test%'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(remaining, 0);
}

#[tokio::test]
async fn held_actions_masked_fields_masked_on_denial_use_and_erased_when_unused() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    let key = test_key();
    let now = Utc::now();
    let target = "alice@example.com";
    let masked_entry = r#"$["alice@example.com"]"#.to_owned();

    // Helper to build a HeldAction carrying recipient-keyed `masked_fields` only (args themselves
    // are clean so we specifically prove `masked_fields` is masked & scrubbed).
    let make_held_with_masked = |stage_id: Uuid, call: &CanonicalCall| -> HeldAction {
        let mut h = make_held_action(stage_id, call);
        h.masked_fields = vec![masked_entry.clone()];
        h
    };

    // 1. Denied held action: `answer_held_action(approved=false)` masks `masked_fields`.
    let s_deny = Uuid::now_v7();
    let c_deny = make_canonical_call("send", json!({ "note": "clean" }));
    let h_deny = make_held_with_masked(s_deny, &c_deny);
    store
        .insert_staged_and_held_action(
            &StagedAction {
                stage_id: s_deny,
                call_id: c_deny.call_id,
                canonical_call: c_deny,
                body_sha256: [0x91; 32],
                status: StagedActionStatus::Pending,
                staged_at: now,
                state_precondition: None,
            },
            Some((&h_deny, "seal")),
        )
        .await
        .unwrap();
    let denied = store
        .answer_held_action(
            &HeldActionDecision {
                stage_id: s_deny,
                body_sha256: h_deny.body_sha256,
                approved: false,
                auth_strength: AuthStrength::Passkey,
                decided_by: "owner@example.com".to_owned(),
                decided_at: now,
                expires_at: now + chrono::Duration::minutes(5),
                cloud_sig: [0; 64],
            },
            "agent",
            "session",
            now + chrono::Duration::minutes(5),
            now,
        )
        .await
        .unwrap();
    assert!(denied);
    let rec_deny = store.held_action(s_deny).await.unwrap().unwrap();
    assert_eq!(
        rec_deny.request.masked_fields,
        vec![r#"$["a***@example.com"]"#.to_owned()]
    );

    // 2. Approved & used held action: `use_held_action_pass` masks `masked_fields`.
    let s_use = Uuid::now_v7();
    let c_use = make_canonical_call("send", json!({ "note": "clean" }));
    let h_use = make_held_with_masked(s_use, &c_use);
    store
        .insert_staged_and_held_action(
            &StagedAction {
                stage_id: s_use,
                call_id: c_use.call_id,
                canonical_call: c_use,
                body_sha256: [0x92; 32],
                status: StagedActionStatus::Pending,
                staged_at: now,
                state_precondition: None,
            },
            Some((&h_use, "seal")),
        )
        .await
        .unwrap();
    assert!(
        store
            .answer_held_action(
                &HeldActionDecision {
                    stage_id: s_use,
                    body_sha256: h_use.body_sha256,
                    approved: true,
                    auth_strength: AuthStrength::Passkey,
                    decided_by: "owner@example.com".to_owned(),
                    decided_at: now,
                    expires_at: now + chrono::Duration::minutes(5),
                    cloud_sig: [0; 64],
                },
                "agent",
                "session",
                now + chrono::Duration::minutes(5),
                now,
            )
            .await
            .unwrap()
    );
    assert!(
        store
            .use_held_action_pass(s_use, Uuid::now_v7(), now)
            .await
            .unwrap()
    );
    let rec_use = store.held_action(s_use).await.unwrap().unwrap();
    assert_eq!(
        rec_use.request.masked_fields,
        vec![r#"$["a***@example.com"]"#.to_owned()]
    );

    // 3. Unused pending held action: `erase_recipient` (dry-run + real) scrubs `masked_fields`.
    let s_erase = Uuid::now_v7();
    let c_erase = make_canonical_call("send", json!({ "note": "clean" }));
    let h_erase = make_held_with_masked(s_erase, &c_erase);
    store
        .insert_staged_and_held_action(
            &StagedAction {
                stage_id: s_erase,
                call_id: c_erase.call_id,
                canonical_call: c_erase,
                body_sha256: [0x93; 32],
                status: StagedActionStatus::Pending,
                staged_at: now,
                state_precondition: None,
            },
            Some((&h_erase, "seal")),
        )
        .await
        .unwrap();

    let dry = store
        .erase_recipient(
            target,
            &key,
            ErasureOptions {
                dry_run: true,
                actor: "owner:test".to_owned(),
                approvals_cancelled: 0,
            },
        )
        .await
        .unwrap();
    assert_eq!(dry.held_actions_scrubbed, 1);

    let real = store
        .erase_recipient(target, &key, ErasureOptions::default())
        .await
        .unwrap();
    assert_eq!(real.held_actions_scrubbed, 1);
    let rec_erased = store.held_action(s_erase).await.unwrap().unwrap();
    assert_eq!(rec_erased.approved, Some(false));
    assert_eq!(
        rec_erased.request.masked_fields,
        vec![r#"$["[erased]"]"#.to_owned()]
    );
}

#[tokio::test]
async fn held_actions_concurrent_wal_writes_avoid_sqlite_busy_snapshot() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("wal-held-concurrent.db");
    let store = SqliteStore::open(&db_path).await.expect("open file WAL db");
    let now = Utc::now();

    let mut stage_ids = Vec::new();
    for i in 0..16 {
        let sid = Uuid::now_v7();
        let call = make_canonical_call("send", json!({ "to": format!("user{i}@example.test") }));
        let held = make_held_action(sid, &call);
        store
            .insert_staged_and_held_action(
                &StagedAction {
                    stage_id: sid,
                    call_id: call.call_id,
                    canonical_call: call,
                    body_sha256: [0xA0; 32],
                    status: StagedActionStatus::Pending,
                    staged_at: now,
                    state_precondition: None,
                },
                Some((&held, "seal")),
            )
            .await
            .unwrap();
        stage_ids.push(sid);
    }

    // Spawn a second connection pool (separate WAL connection) performing continuous concurrent
    // writes while answering and consuming held actions on the primary store.
    let writer_store = SqliteStore::open(&db_path).await.expect("open writer");
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_w = std::sync::Arc::clone(&stop);
    let writer_task = tokio::spawn(async move {
        let mut n = 0u64;
        while !stop_w.load(std::sync::atomic::Ordering::Acquire) {
            writer_store
                .record_event(&EventRecord {
                    call_id: Uuid::now_v7(),
                    session_id: "wal-writer".to_owned(),
                    agent_id: "bg".to_owned(),
                    upstream: "mail".to_owned(),
                    tool: "noop".to_owned(),
                    namespaced_tool: "mail__noop".to_owned(),
                    verdict: Verdict::Allow,
                    target: Some(format!("bg-{n}")),
                    metadata_json: json!({}),
                    created_at: Utc::now(),
                })
                .await
                .expect("concurrent WAL event write must succeed");
            n += 1;
        }
        writer_store.close().await;
    });

    // Concurrently deny half and approve+consume the other half using `BEGIN IMMEDIATE`.
    let mut handles = Vec::new();
    for (idx, sid) in stage_ids.into_iter().enumerate() {
        let s = store.clone();
        handles.push(tokio::spawn(async move {
            let approve = idx % 2 == 0;
            let answered = s
                .answer_held_action(
                    &HeldActionDecision {
                        stage_id: sid,
                        body_sha256: [0xA0; 32],
                        approved: approve,
                        auth_strength: AuthStrength::Passkey,
                        decided_by: "owner@example.test".to_owned(),
                        decided_at: now,
                        expires_at: now + chrono::Duration::minutes(5),
                        cloud_sig: [0; 64],
                    },
                    "agent",
                    "session",
                    now + chrono::Duration::minutes(5),
                    now,
                )
                .await
                .expect("answer_held_action must never hit SQLITE_BUSY_SNAPSHOT");
            assert!(answered);
            if approve {
                let used = s
                    .use_held_action_pass(sid, Uuid::now_v7(), now)
                    .await
                    .expect("use_held_action_pass must never hit SQLITE_BUSY_SNAPSHOT");
                assert!(used);
            }
            let rec = s.held_action(sid).await.unwrap().unwrap();
            let raw = serde_json::to_string(&rec.request).unwrap();
            assert!(!raw.contains(&format!("user{idx}@example.test")));
        }));
    }

    for h in handles {
        h.await.expect("task ok");
    }
    stop.store(true, std::sync::atomic::Ordering::Release);
    writer_task.await.expect("writer join");
    store.close().await;
}

/// Every saved detail as text, and how many receipts have one.
async fn receipt_details(store: &SqliteStore) -> (usize, String) {
    let rows: Vec<String> =
        sqlx::query_scalar("SELECT COALESCE(content, '') FROM receipt_details ORDER BY seq")
            .fetch_all(store.pool())
            .await
            .expect("details");
    (rows.len(), rows.join("\n"))
}

#[tokio::test]
async fn erasing_someone_erases_their_receipt_details_and_ends_a_yes() {
    let signing = icy_receipt::SigningKey::from_bytes(&[5; 32]);
    let trusted = vec![signing.verifying_key()];
    let store = SqliteStore::open_in_memory()
        .await
        .expect("open")
        .with_receipts(icy_receipt::ReceiptSigner::new(signing), false)
        .await
        .expect("receipts");
    let now = Utc::now();
    let mut stages = Vec::new();
    // The owner said yes to one action about Alice and one about Bob. Alice answered a third.
    for (to, by) in [
        ("alice@example.test", "owner@example.test"),
        ("bob@example.test", "owner@example.test"),
        ("carol@example.test", "alice@example.test"),
    ] {
        let stage_id = Uuid::now_v7();
        let call = make_canonical_call("send", json!({ "to": to }));
        let held = make_held_action(stage_id, &call);
        let call_id = call.call_id;
        store
            .insert_staged_and_held_action(
                &StagedAction {
                    stage_id,
                    call_id,
                    canonical_call: call,
                    body_sha256: held.body_sha256,
                    status: StagedActionStatus::Pending,
                    staged_at: now,
                    state_precondition: None,
                },
                Some((&held, "seal")),
            )
            .await
            .expect("hold");
        store
            .record_call_started(call_id, &"0".repeat(64))
            .await
            .expect("sent");
        store
            .record_call_result(call_id, CallOutcome::Failed, Some("no such user"))
            .await
            .expect("result");
        let ends = now + chrono::Duration::minutes(5);
        let decision = HeldActionDecision {
            stage_id,
            body_sha256: held.body_sha256,
            approved: true,
            auth_strength: AuthStrength::Passkey,
            decided_by: by.to_owned(),
            decided_at: now,
            expires_at: ends,
            cloud_sig: [0; 64],
        };
        assert!(
            store
                .answer_held_action(&decision, "agent", "session", ends, now)
                .await
                .expect("answer")
        );
        stages.push(stage_id);
    }
    // A result and an answer each.
    let (before, text) = receipt_details(&store).await;
    assert_eq!(before, 6);
    assert!(text.contains("alice@example.test"));

    let erase = |dry_run| {
        let options = ErasureOptions {
            dry_run,
            actor: "owner".to_owned(),
            approvals_cancelled: 0,
        };
        let store = &store;
        async move {
            store
                .erase_recipient("alice@example.test", &test_key(), options)
                .await
                .expect("erase")
        }
    };
    assert_eq!(erase(true).await.receipts_scrubbed, 3);
    assert_eq!(receipt_details(&store).await, (before, text));

    assert_eq!(erase(false).await.receipts_scrubbed, 3);
    let (after, text) = receipt_details(&store).await;
    assert_eq!(after, 3, "Bob's two, and the result of Carol's call");
    assert!(!text.contains("alice@example.test"));
    assert!(text.contains(&stages[1].to_string()));
    let report = store
        .check_receipts(trusted.clone(), Vec::new(), &[])
        .await
        .expect("check");
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert_eq!(report.erased, 3);

    let alice = store
        .held_action(stages[0])
        .await
        .expect("read")
        .expect("row");
    assert!(alice.yes_spent && alice.usable_yes.is_none());
    for (stage_id, works) in [(stages[0], false), (stages[1], true)] {
        let used = store
            .use_held_action_pass(stage_id, Uuid::now_v7(), now)
            .await
            .expect("use");
        assert_eq!(used, works);
    }

    assert_eq!(erase(false).await.receipts_scrubbed, 0);
    let report = store
        .check_receipts(trusted, Vec::new(), &[])
        .await
        .expect("check");
    assert!(report.problems.is_empty(), "{:?}", report.problems);
}

#[tokio::test]
async fn details_are_not_erased_where_nothing_can_sign_it() {
    let dir = tempdir().expect("dir");
    let path = dir.path().join("icy.db");
    let signing = icy_receipt::SigningKey::from_bytes(&[5; 32]);
    let signed = SqliteStore::open(&path)
        .await
        .expect("open")
        .with_receipts(icy_receipt::ReceiptSigner::new(signing), false)
        .await
        .expect("receipts");
    let call_id = Uuid::now_v7();
    signed
        .record_call_started(call_id, &"0".repeat(64))
        .await
        .expect("sent");
    signed
        .record_call_result(call_id, CallOutcome::Failed, Some("no such user"))
        .await
        .expect("result");
    signed
        .record_spend(&SpendRecord {
            idempotency_key: "one".to_owned(),
            call_id,
            session_id: "s".to_owned(),
            agent_id: "agent".to_owned(),
            user_id: "owner".to_owned(),
            payee: "alice@example.test".to_owned(),
            amount: serde_json::from_value(json!({ "amount": "1.00", "currency": "USD" }))
                .expect("money"),
            created_at: Utc::now(),
        })
        .await
        .expect("spend");
    signed.close().await;

    let store = SqliteStore::open(&path).await.expect("open");
    let options = ErasureOptions {
        dry_run: false,
        actor: "owner".to_owned(),
        approvals_cancelled: 0,
    };
    let refused = store
        .erase_recipient("alice@example.test", &test_key(), options)
        .await;
    assert!(refused.is_err());
    // Nothing else was erased either.
    assert_eq!(receipt_details(&store).await.0, 1);
    let payee: String = sqlx::query_scalar("SELECT payee FROM spend_ledger")
        .fetch_one(store.pool())
        .await
        .expect("payee");
    assert_eq!(payee, "alice@example.test");
}

#[test]
fn masking_never_loses_a_value_whose_name_becomes_the_same() {
    let mut args = json!({
        "alice@example.test": "one", "adam@example.test": "two", "a***@example.test": "three",
    });
    icy_store_sqlite::mask_emails_in_json_value(&mut args);
    let fields = args.as_object().expect("object");
    assert_eq!(fields.len(), 3, "{args}");
    let text = args.to_string();
    assert!(
        !text.contains("alice@") && !text.contains("adam@"),
        "{text}"
    );
    for value in ["one", "two", "three"] {
        assert!(fields.values().any(|v| v == value), "{text}");
    }
}
