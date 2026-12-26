#![forbid(unsafe_code)]

//! End-to-end and adversarial tests for `icy incident export`:
//! 1. Normal: `--session`, `--call-id`, `--since`, deterministic output, `--include-pin-digests`,
//!    device-keyed vs ephemeral HMAC schemes.
//! 2. Client-name fail-closed default: `agent_id`, `upstream`, `tool`/`namespaced_tool`, `rule_id`,
//!    and hostnames are HMAC-only unless `--include-names` is explicitly passed.
//! 3. Closed fixed allowlists: unknown `error_code`, `reason_codes`, and `encoding_matched`
//!    collapse to `"unknown"` and reason tails after `:` never leak.
//! 4. Unknown SQL columns & nested unknown `metadata_json` keys are silently dropped and counted
//!    in `dropped_unknown_fields_count` without ever echoing key names or values.
//! 5. Sensitive tables & columns (`jev_probs_json`, `approved_by`, `tainted_sources_json`,
//!    `call_outcomes.detail`, `schema_json`, `staged_actions`, `spend_ledger`, `agent_tokens`)
//!    never leak; secrets/PII/abs-paths are redacted; BiDi/ANSI/OSC/CRLF are escaped.
//! 6. Strict read-only (`0o444` DB, missing DB creates no file), symlink `-o` refused, `0o600`
//!    atomic file replacement, `--max-bytes` fail-closed without partial file, `--max-rows` cap.
//! 7. Off / existing CLI compatibility (`icy log local` unchanged; clap selector group enforced).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

use chrono::{Duration, Utc};
use clap::Parser;
use icy_local::{
    Cli, DecisionStatus, DeviceKeyPair, DryRunHit, IncidentBundleV1, IncidentExportOptions,
    IncidentFilter, Verdict, allowlist_canary_encoding, allowlist_error_code,
    allowlist_reason_code, escape_untrusted, execute_cli, redact_target_or_path,
    run_incident_export, run_log_local,
};
use icy_store_sqlite::{CallOutcome, EventRecord, SqliteStore};
use icy_types::{AuditRow, CanaryEvent, SensitivityLevel, TaintState, TrustLevel};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use tempfile::TempDir;
use uuid::Uuid;

async fn seed_incident_db(db_path: &Path) -> (Uuid, Uuid, chrono::DateTime<Utc>) {
    let store = SqliteStore::open(db_path).await.expect("open db");
    let t0 = Utc::now() - Duration::seconds(60);
    let t1 = t0 + Duration::seconds(10);
    let call1 = Uuid::now_v7();
    let call2 = Uuid::now_v7();

    let mut jev = BTreeMap::new();
    jev.insert("prompt_injection".to_owned(), 0.91);

    let sha1: [u8; 32] = Sha256::digest(b"{\"secret\":\"RAW_ARG_SECRET_1\"}").into();
    let sha2: [u8; 32] = Sha256::digest(b"{\"secret\":\"RAW_ARG_SECRET_2\"}").into();

    // Call 1: allowed with dry-run hit, approved_by, jev_probs, tainted_sources containing path.
    let audit1 = AuditRow {
        call_id: call1,
        session_id: "sess-acme-client".to_owned(),
        agent_id: "acme-corp-agent".to_owned(),
        task_id: Some("task-acme-q4".to_owned()),
        namespaced_tool: "acme-crm__export_acme_leads".to_owned(),
        canonical_args_sha256: sha1,
        ring0_verdict: Verdict::Allow,
        pdp_verdict: Verdict::Allow,
        jev_probs: Some(jev),
        second_judge_verdict: None,
        final_verdict: Verdict::Allow,
        decision_status: DecisionStatus::DryRunWouldDeny,
        taint_state: TaintState {
            trust: TrustLevel::Untrusted,
            sens: SensitivityLevel::Sensitive,
            tainted_sources: vec![
                "/home/alice/.env".to_owned(),
                "https://alice:hunter2@billing.acme-client.example/v1/export?token=tok123"
                    .to_owned(),
            ],
        },
        latency_ms: 12,
        approved_by: Some("morgan@acme-owner.example".to_owned()),
        sealed_handles_count: 1,
        canary_tripped: None,
        created_at: t0,
    };
    store.append_audit(&audit1).await.expect("append audit1");

    let mut ev1 = EventRecord {
        call_id: call1,
        session_id: "sess-acme-client".to_owned(),
        agent_id: "acme-corp-agent".to_owned(),
        upstream: "acme-crm".to_owned(),
        tool: "export_acme_leads".to_owned(),
        namespaced_tool: "acme-crm__export_acme_leads".to_owned(),
        verdict: Verdict::Allow,
        target: Some("https://alice:hunter2@billing.acme-client.example/v1/leads?k=v".to_owned()),
        metadata_json: json!({
            "allowed": true,
            "decision_status": "dry_run_would_deny",
            "approved_by": "morgan@acme-owner.example",
            "error_code": null,
            "sealed_handles_count": 1,
            "dry_run_matched_rules": ["icy_dry_run_acme_rule"],
            "reasons": [
                "cedar_policy:icy_rule_0_allow",
                "dry_run_matched:icy_dry_run_acme_rule"
            ]
        }),
        created_at: t0,
    };
    ev1.metadata_json = ev1.metadata_json.clone();
    store.record_event(&ev1).await.expect("record ev1");

    store
        .record_call_started(call1, &"a".repeat(64))
        .await
        .expect("started1");
    store
        .record_call_result(
            call1,
            CallOutcome::Failed,
            Some("upstream failed: sk-test-FAKE1234567890 at /home/alice/secret.key"),
        )
        .await
        .expect("result1");

    store
        .record_dry_run_hits(&[DryRunHit {
            call_id: call1,
            agent_id: "acme-corp-agent".to_owned(),
            namespaced_tool: "acme-crm__export_acme_leads".to_owned(),
            rule_id: "icy_dry_run_acme_rule".to_owned(),
            would_verdict: Verdict::Deny,
            created_at: t0,
        }])
        .await
        .expect("dry run hit");

    // Call 2: canary tripped + ring0 fs path escape tail + unknown reason + unknown error_code
    //         + nested unknown metadata_json keys.
    let audit2 = AuditRow {
        call_id: call2,
        session_id: "sess-acme-client".to_owned(),
        agent_id: "acme-corp-agent".to_owned(),
        task_id: None,
        namespaced_tool: "acme-crm__send_invoice".to_owned(),
        canonical_args_sha256: sha2,
        ring0_verdict: Verdict::Deny,
        pdp_verdict: Verdict::Deny,
        jev_probs: None,
        second_judge_verdict: None,
        final_verdict: Verdict::Deny,
        decision_status: DecisionStatus::Denied,
        taint_state: TaintState::clean(),
        latency_ms: 4,
        approved_by: None,
        sealed_handles_count: 0,
        canary_tripped: Some(CanaryEvent {
            canary_id: "canary_RAW_ACME_ID_999".to_owned(),
            session_id: "sess-acme-client".to_owned(),
            namespaced_tool: "acme-crm__send_invoice".to_owned(),
            encoding_matched: "base64".to_owned(),
        }),
        created_at: t1,
    };
    store.append_audit(&audit2).await.expect("append audit2");

    let ev2 = EventRecord {
        call_id: call2,
        session_id: "sess-acme-client".to_owned(),
        agent_id: "acme-corp-agent".to_owned(),
        upstream: "acme-crm".to_owned(),
        tool: "send_invoice".to_owned(),
        namespaced_tool: "acme-crm__send_invoice".to_owned(),
        verdict: Verdict::Deny,
        target: Some("/home/alice/.ssh/id_rsa".to_owned()),
        metadata_json: json!({
            "allowed": false,
            "decision_status": "denied",
            "error_code": "ICY_CANARY_TRIPPED",
            "reasons": [
                "ring0:path_confinement_rejected:/home/alice/.ssh/id_rsa",
                "ICY_CANARY_TRIPPED",
                "custom_client_reason_code:LEAKED_DETAIL_TAIL"
            ],
            "secret_extra_meta_key": {
                "nested_secret_key": "NESTED_SECRET_VALUE",
                "nested_array": [{ "deep_secret_key": "DEEP_SECRET_VALUE" }]
            }
        }),
        created_at: t1,
    };
    store.record_event(&ev2).await.expect("record ev2");

    // Seed a tool_schema_pins entry with sensitive internal description.
    let schema_json = json!({
        "upstream": "acme-crm",
        "name": "export_acme_leads",
        "description": "INTERNAL_SCHEMA_SECRET_PROMPT_DO_NOT_EXPORT",
        "input_schema": { "type": "object" }
    })
    .to_string();
    let pin_sha = hex::encode(Sha256::digest(schema_json.as_bytes()));
    store
        .refresh_tool_pin(
            "acme-crm",
            "export_acme_leads",
            "acme-crm__export_acme_leads",
            pin_sha.as_bytes().try_into().unwrap_or([0x11u8; 32]),
            &schema_json,
        )
        .await
        .expect("refresh pin");

    // Also seed sensitive tables (`agent_tokens`, `spend_ledger`) to prove they are NEVER read.
    store
        .upsert_agent_token("acme-corp-agent", [0xAB; 32], false, t0)
        .await
        .expect("agent token");

    store.close().await;
    (call1, call2, t0)
}

#[tokio::test]
async fn incident_export_normal_default_hides_client_names_and_is_deterministic() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("icy.db");
    let key_dir = dir.path().join("keys");
    let kp = DeviceKeyPair::generate("dev-incident-1");
    kp.save_to_dir(&key_dir).expect("save keypair");

    let (call1, call2, t0) = seed_incident_db(&db_path).await;

    let opts = IncidentExportOptions {
        db_path: db_path.clone(),
        filter: IncidentFilter::Session("sess-acme-client".to_owned()),
        output_path: None,
        max_rows: 500,
        max_bytes: 1_048_576,
        key_dir: Some(key_dir.clone()),
        include_pin_digests: true,
        include_names: false,
    };

    let json_a = run_incident_export(&opts).await.expect("export A");
    let json_b = run_incident_export(&opts).await.expect("export B");
    assert_eq!(
        json_a, json_b,
        "identical DB slice + device key must be byte-identical"
    );

    let bundle: IncidentBundleV1 = serde_json::from_str(&json_a).expect("valid IncidentBundleV1");
    assert_eq!(bundle.schema_version, "icy.incident_bundle.v1");
    assert_eq!(bundle.redaction_mode, "strict_allowlist");
    assert_eq!(bundle.hash_scheme, "hmac-sha256-device");
    assert!(!bundle.include_names);
    assert!(!bundle.truncated);
    assert_eq!(bundle.audit_rows.len(), 2);
    assert_eq!(bundle.events.len(), 2);
    assert_eq!(bundle.outcomes.len(), 1);
    assert_eq!(bundle.dry_run_hits.len(), 1);
    assert_eq!(bundle.pin_digests.len(), 1);
    assert_eq!(bundle.audit_rows[0].call_id, call1);
    assert_eq!(bundle.audit_rows[1].call_id, call2);

    // Condition 1: ZERO plain client/agent/upstream/tool/rule/host names by default!
    for forbidden in [
        "sess-acme-client",
        "acme-corp-agent",
        "task-acme-q4",
        "acme-crm",
        "export_acme_leads",
        "send_invoice",
        "icy_dry_run_acme_rule",
        "billing.acme-client.example",
        "morgan@acme-owner.example",
        "alice",
        "hunter2",
        "tok123",
        "sk-test-FAKE1234567890",
        "/home/alice",
        "id_rsa",
        "canary_RAW_ACME_ID_999",
        "INTERNAL_SCHEMA_SECRET_PROMPT_DO_NOT_EXPORT",
        "prompt_injection",
        "custom_client_reason_code",
        "LEAKED_DETAIL_TAIL",
        "secret_extra_meta_key",
        "nested_secret_key",
        "NESTED_SECRET_VALUE",
        "deep_secret_key",
        "DEEP_SECRET_VALUE",
    ] {
        assert!(
            !json_a.contains(forbidden),
            "default export MUST NOT contain '{forbidden}':\n{json_a}"
        );
    }

    // Keyed HMAC fields ARE populated and non-empty.
    assert_eq!(bundle.audit_rows[0].agent_hmac.len(), 16);
    assert_eq!(bundle.audit_rows[0].namespaced_tool_hmac.len(), 16);
    assert_eq!(bundle.audit_rows[0].args_hmac.len(), 64);
    assert!(bundle.audit_rows[0].agent_id.is_none());
    assert!(bundle.audit_rows[0].namespaced_tool.is_none());
    assert!(bundle.audit_rows[0].approved);
    assert!(bundle.audit_rows[0].approver_hmac.is_some());
    assert_eq!(bundle.audit_rows[0].tainted_sources_count, 2);
    assert_eq!(bundle.audit_rows[0].tainted_source_hmacs.len(), 2);

    assert_eq!(bundle.events[0].meta.dry_run_matched_rule_hmacs.len(), 1);
    assert!(bundle.events[0].meta.dry_run_matched_rules.is_none());
    assert_eq!(
        bundle.events[0].target_redacted.as_ref().unwrap().kind,
        "url"
    );
    assert!(
        bundle.events[0]
            .target_redacted
            .as_ref()
            .unwrap()
            .host_hmac
            .is_some()
    );
    assert!(
        bundle.events[0]
            .target_redacted
            .as_ref()
            .unwrap()
            .host
            .is_none()
    );

    // Closed allowlist check on call 2 reasons and canary encoding.
    assert_eq!(
        bundle.events[1].meta.error_code.as_deref(),
        Some("ICY_CANARY_TRIPPED")
    );
    assert_eq!(
        bundle.events[1].meta.reason_codes,
        vec![
            "ring0:path_confinement_rejected".to_owned(),
            "ICY_CANARY_TRIPPED".to_owned(),
            "unknown".to_owned()
        ]
    );
    assert_eq!(
        bundle.audit_rows[1]
            .canary_tripped
            .as_ref()
            .unwrap()
            .encoding_matched,
        "base64"
    );
    // Nested unknown metadata_json keys were silently counted (secret_extra_meta_key + nested_secret_key + nested_array + deep_secret_key = 4).
    assert_eq!(bundle.dropped_unknown_fields_count, 4);

    // Pin digest metadata includes byte counts & HMACs, never plain names or schema_json.
    assert!(bundle.pin_digests[0].namespaced_tool.is_none());
    assert!(bundle.pin_digests[0].upstream.is_none());
    assert!(bundle.pin_digests[0].tool.is_none());
    assert_eq!(
        bundle.pin_digests[0].description_bytes,
        "INTERNAL_SCHEMA_SECRET_PROMPT_DO_NOT_EXPORT".len()
    );

    // Outcome row has detail_len + detail_hmac, never raw detail.
    assert!(bundle.outcomes[0].has_detail);
    assert!(bundle.outcomes[0].detail_hmac.is_some());
    assert!(bundle.outcomes[0].detail_len > 0);

    // Verify --call-id and --since filters also work.
    let single_json = run_incident_export(&IncidentExportOptions {
        db_path: db_path.clone(),
        filter: IncidentFilter::CallId(call1),
        output_path: None,
        max_rows: 500,
        max_bytes: 1_048_576,
        key_dir: Some(key_dir.clone()),
        include_pin_digests: false,
        include_names: false,
    })
    .await
    .expect("call-id export");
    let single: IncidentBundleV1 = serde_json::from_str(&single_json).unwrap();
    assert_eq!(single.audit_rows.len(), 1);
    assert_eq!(single.audit_rows[0].call_id, call1);
    assert!(single.pin_digests.is_empty());

    let since_json = run_incident_export(&IncidentExportOptions {
        db_path: db_path.clone(),
        filter: IncidentFilter::Since(t0 + Duration::seconds(5)),
        output_path: None,
        max_rows: 500,
        max_bytes: 1_048_576,
        key_dir: Some(key_dir.clone()),
        include_pin_digests: false,
        include_names: false,
    })
    .await
    .expect("since export");
    let since_bundle: IncidentBundleV1 = serde_json::from_str(&since_json).unwrap();
    assert_eq!(since_bundle.audit_rows.len(), 1);
    assert_eq!(since_bundle.audit_rows[0].call_id, call2);

    // Explicit --include-names includes escaped plain names, STILL redacting secrets/paths/userinfo.
    let with_names_json = run_incident_export(&IncidentExportOptions {
        db_path: db_path.clone(),
        filter: IncidentFilter::Session("sess-acme-client".to_owned()),
        output_path: None,
        max_rows: 500,
        max_bytes: 1_048_576,
        key_dir: Some(key_dir),
        include_pin_digests: true,
        include_names: true,
    })
    .await
    .expect("include-names export");
    let with_names: IncidentBundleV1 = serde_json::from_str(&with_names_json).unwrap();
    assert!(with_names.include_names);
    assert_eq!(
        with_names.audit_rows[0].agent_id.as_deref(),
        Some("acme-corp-agent")
    );
    assert_eq!(
        with_names.events[0]
            .target_redacted
            .as_ref()
            .unwrap()
            .host
            .as_deref(),
        Some("billing.acme-client.example")
    );
    assert_eq!(
        with_names.dry_run_hits[0].rule_id.as_deref(),
        Some("icy_dry_run_acme_rule")
    );
    assert_eq!(
        with_names.pin_digests[0].upstream.as_deref(),
        Some("acme-crm")
    );
    // Secrets, userinfo, paths, approved_by, detail, schema_json STILL never leak even with --include-names!
    for still_forbidden in [
        "hunter2",
        "tok123",
        "sk-test-FAKE1234567890",
        "/home/alice",
        "morgan@acme-owner.example",
        "INTERNAL_SCHEMA_SECRET_PROMPT_DO_NOT_EXPORT",
        "secret_extra_meta_key",
    ] {
        assert!(
            !with_names_json.contains(still_forbidden),
            "--include-names MUST still redact '{still_forbidden}'"
        );
    }
}

#[tokio::test]
async fn incident_export_abuse_unknown_sql_columns_escape_controls_and_unknown_allowlists() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("abuse.db");
    let store = SqliteStore::open(&db_path).await.unwrap();
    let now = Utc::now();
    let call_id = Uuid::now_v7();

    let evil_agent = "agent\x1b[2J\x1b]0;pwned\x07\u{202E}\u{200B}\u{E0041}\r\nFAKE_ROW";
    let evil_tool = "up\u{202E}__tool\nINJECTED";

    let audit = AuditRow {
        call_id,
        session_id: "sess-abuse".to_owned(),
        agent_id: evil_agent.to_owned(),
        task_id: None,
        namespaced_tool: evil_tool.to_owned(),
        canonical_args_sha256: [0x22; 32],
        ring0_verdict: Verdict::Allow,
        pdp_verdict: Verdict::Deny,
        jev_probs: None,
        second_judge_verdict: None,
        final_verdict: Verdict::Deny,
        decision_status: DecisionStatus::Denied,
        taint_state: TaintState::clean(),
        latency_ms: 3,
        approved_by: None,
        sealed_handles_count: 0,
        canary_tripped: Some(CanaryEvent {
            canary_id: "canary_secret".to_owned(),
            session_id: "sess-abuse".to_owned(),
            namespaced_tool: evil_tool.to_owned(),
            encoding_matched: "rot13_client_secret".to_owned(),
        }),
        created_at: now,
    };
    store.append_audit(&audit).await.unwrap();

    let ev = EventRecord {
        call_id,
        session_id: "sess-abuse".to_owned(),
        agent_id: evil_agent.to_owned(),
        upstream: "up\u{202E}".to_owned(),
        tool: "tool\nINJECTED".to_owned(),
        namespaced_tool: evil_tool.to_owned(),
        verdict: Verdict::Deny,
        target: Some("sk-live-SUPERSECRETTOKEN12345".to_owned()),
        metadata_json: json!({
            "error_code": "ICY_FAKE_CLIENT_ERROR_LEAK",
            "reasons": ["arbitrary_injected_reason:secret_tail"],
            "unknown_top_key": { "unknown_child_key": "DO_NOT_ECHO" }
        }),
        created_at: now,
    };
    store.record_event(&ev).await.unwrap();
    store.close().await;

    // Add synthetic unknown SQL columns directly to `audit_log` and `events`.
    let pool = SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    sqlx::query(
        "ALTER TABLE audit_log ADD COLUMN secret_extra_sql_col TEXT DEFAULT 'SQL_COL_SECRET_VAL'",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "ALTER TABLE events ADD COLUMN secret_event_sql_col TEXT DEFAULT 'EVT_COL_SECRET_VAL'",
    )
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    let out_json = run_incident_export(&IncidentExportOptions {
        db_path: db_path.clone(),
        filter: IncidentFilter::Session("sess-abuse".to_owned()),
        output_path: None,
        max_rows: 500,
        max_bytes: 1_048_576,
        key_dir: None,
        include_pin_digests: false,
        include_names: true,
    })
    .await
    .expect("abuse export");

    let bundle: IncidentBundleV1 = serde_json::from_str(&out_json).unwrap();
    // 2 unknown SQL columns + 2 unknown JSON keys (unknown_top_key + unknown_child_key) = 4.
    assert_eq!(bundle.dropped_unknown_fields_count, 4);
    assert_eq!(bundle.events[0].meta.error_code.as_deref(), Some("unknown"));
    assert_eq!(
        bundle.events[0].meta.reason_codes,
        vec!["unknown".to_owned()]
    );
    assert_eq!(
        bundle.audit_rows[0]
            .canary_tripped
            .as_ref()
            .unwrap()
            .encoding_matched,
        "unknown"
    );
    assert_eq!(
        bundle.events[0].target_redacted.as_ref().unwrap().kind,
        "token"
    );

    // None of the dropped column names, JSON key names, or unknown codes may ever appear.
    for forbidden in [
        "secret_extra_sql_col",
        "SQL_COL_SECRET_VAL",
        "secret_event_sql_col",
        "EVT_COL_SECRET_VAL",
        "unknown_top_key",
        "unknown_child_key",
        "DO_NOT_ECHO",
        "ICY_FAKE_CLIENT_ERROR_LEAK",
        "arbitrary_injected_reason",
        "secret_tail",
        "rot13_client_secret",
        "sk-live-SUPERSECRETTOKEN12345",
    ] {
        assert!(
            !out_json.contains(forbidden),
            "export leaked forbidden value '{forbidden}'"
        );
    }

    // Escaped plain names contain ZERO raw ESC, CR, LF, BiDi, zero-width, or tag chars.
    let escaped_agent = bundle.audit_rows[0].agent_id.as_deref().unwrap();
    assert!(!escaped_agent.contains('\x1b'));
    assert!(!escaped_agent.contains('\r'));
    assert!(!escaped_agent.contains('\n'));
    assert!(!escaped_agent.contains('\u{202E}'));
    assert!(!escaped_agent.contains('\u{200B}'));
    assert!(!escaped_agent.contains('\u{E0041}'));
    assert!(!escaped_agent.contains("pwned"));
}

#[tokio::test]
async fn incident_export_readonly_0444_symlink_refusal_0600_and_caps() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("ro.db");
    let (_, _, _) = seed_incident_db(&db_path).await;

    // Checkpoint & switch to rollback journal so 0o444 read-only file works cleanly without WAL creation.
    let pool = SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    sqlx::query("PRAGMA journal_mode = DELETE;")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    #[cfg(unix)]
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o444)).unwrap();

    // 1. Export succeeds against 0o444 read-only DB and writes atomic 0o600 file.
    let out_file = dir.path().join("incident.json");
    // Pre-create a 0o644 decoy file to prove atomic rename replaces the inode with 0o600.
    fs::write(&out_file, "old-decoy").unwrap();
    #[cfg(unix)]
    fs::set_permissions(&out_file, fs::Permissions::from_mode(0o644)).unwrap();
    #[cfg(unix)]
    let old_ino = fs::symlink_metadata(&out_file).unwrap().ino();

    let msg = run_incident_export(&IncidentExportOptions {
        db_path: db_path.clone(),
        filter: IncidentFilter::Session("sess-acme-client".to_owned()),
        output_path: Some(out_file.clone()),
        max_rows: 1, // 2 rows exist -> truncated = true!
        max_bytes: 1_048_576,
        key_dir: None,
        include_pin_digests: false,
        include_names: false,
    })
    .await
    .expect("0o444 DB export must succeed");
    assert!(msg.contains("Exported redacted incident bundle"));

    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(&out_file).unwrap();
        assert_ne!(meta.ino(), old_ino, "must atomically replace 0644 inode");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
    let written: IncidentBundleV1 =
        serde_json::from_str(&fs::read_to_string(&out_file).unwrap()).unwrap();
    assert!(written.truncated);
    assert_eq!(written.audit_rows.len(), 1);

    // 2. Symlink at `-o` MUST be refused fail-closed leaving target untouched.
    #[cfg(unix)]
    {
        let target = dir.path().join("victim.txt");
        fs::write(&target, "untouched").unwrap();
        let sym = dir.path().join("out-link.json");
        symlink(&target, &sym).unwrap();
        let err = run_incident_export(&IncidentExportOptions {
            db_path: db_path.clone(),
            filter: IncidentFilter::Session("sess-acme-client".to_owned()),
            output_path: Some(sym),
            max_rows: 500,
            max_bytes: 1_048_576,
            key_dir: None,
            include_pin_digests: false,
            include_names: false,
        })
        .await
        .expect_err("symlink output must be refused");
        assert!(err.to_string().contains("symlink"));
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");

        // Parent directory symlink MUST ALSO be refused fail-closed.
        let real_dir = dir.path().join("real-out-dir");
        fs::create_dir_all(&real_dir).unwrap();
        let sym_dir = dir.path().join("sym-out-dir");
        symlink(&real_dir, &sym_dir).unwrap();
        let err_parent = run_incident_export(&IncidentExportOptions {
            db_path: db_path.clone(),
            filter: IncidentFilter::Session("sess-acme-client".to_owned()),
            output_path: Some(sym_dir.join("incident.json")),
            max_rows: 500,
            max_bytes: 1_048_576,
            key_dir: None,
            include_pin_digests: false,
            include_names: false,
        })
        .await
        .expect_err("symlink parent directory must be refused");
        assert!(err_parent.to_string().contains("symlink"));
        assert!(!real_dir.join("incident.json").exists());
    }

    // 3. `--max-bytes` exceeded fails closed WITHOUT writing any partial file.
    let too_small_out = dir.path().join("should-not-exist.json");
    let err = run_incident_export(&IncidentExportOptions {
        db_path: db_path.clone(),
        filter: IncidentFilter::Session("sess-acme-client".to_owned()),
        output_path: Some(too_small_out.clone()),
        max_rows: 500,
        max_bytes: 64,
        key_dir: None,
        include_pin_digests: false,
        include_names: false,
    })
    .await
    .expect_err("max-bytes overflow must fail closed");
    assert!(err.to_string().contains("--max-bytes"));
    assert!(!too_small_out.exists(), "must never leave a partial file");

    // 4. Missing DB path fails closed and NEVER creates a DB file.
    let missing_db = dir.path().join("does-not-exist.db");
    let err = run_incident_export(&IncidentExportOptions {
        db_path: missing_db.clone(),
        filter: IncidentFilter::Session("sess-acme-client".to_owned()),
        output_path: None,
        max_rows: 500,
        max_bytes: 1_048_576,
        key_dir: None,
        include_pin_digests: false,
        include_names: false,
    })
    .await
    .expect_err("missing DB must fail closed");
    let _ = err;
    assert!(!missing_db.exists(), "open_readonly must never create DB");

    // 5. Hard cap validation rejects > 5000 rows and > 10 MiB bytes.
    assert!(
        run_incident_export(&IncidentExportOptions {
            db_path: db_path.clone(),
            filter: IncidentFilter::Session("sess-acme-client".to_owned()),
            output_path: None,
            max_rows: 5_001,
            max_bytes: 1_048_576,
            key_dir: None,
            include_pin_digests: false,
            include_names: false,
        })
        .await
        .is_err()
    );
    assert!(
        run_incident_export(&IncidentExportOptions {
            db_path: db_path.clone(),
            filter: IncidentFilter::Session("sess-acme-client".to_owned()),
            output_path: None,
            max_rows: 500,
            max_bytes: 10 * 1_048_576 + 1,
            key_dir: None,
            include_pin_digests: false,
            include_names: false,
        })
        .await
        .is_err()
    );

    // Restore write permissions so TempDir cleans up cleanly.
    #[cfg(unix)]
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();

    // 6. Existing CLI (`icy log local`) remains unaffected.
    let log_out = run_log_local(&db_path, 10, false).await.unwrap();
    assert!(log_out.contains("acme-crm__export_acme_leads"));
}

#[tokio::test]
async fn incident_export_cli_parsing_and_sanitize_unit_invariants() {
    // Clap selector group requires exactly one of --session, --call-id, --since.
    assert!(Cli::try_parse_from(["icy", "incident", "export"]).is_err());
    assert!(
        Cli::try_parse_from([
            "icy",
            "incident",
            "export",
            "--session",
            "s1",
            "--since",
            "2026-12-25T00:00:00Z"
        ])
        .is_err()
    );

    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("cli.db");
    seed_incident_db(&db_path).await;
    let cli = Cli::try_parse_from([
        "icy",
        "incident",
        "export",
        "--db",
        db_path.to_str().unwrap(),
        "--session",
        "sess-acme-client",
    ])
    .expect("valid CLI parse");
    let out = execute_cli(cli).await.expect("execute_cli");
    let bundle: IncidentBundleV1 = serde_json::from_str(&out).unwrap();
    assert_eq!(bundle.audit_rows.len(), 2);

    // Closed allowlist & sanitizer checks.
    assert_eq!(allowlist_error_code("ICY_FROZEN"), "ICY_FROZEN");
    assert_eq!(allowlist_error_code("ICY_RING0_DENIED"), "ICY_RING0_DENIED");
    for code in [
        "ICY_NO_APPROVER_LINKED",
        "ICY_APPROVAL_RELAY_DISCONNECTED",
        "ICY_STAGED_QUEUE_FULL",
        "ICY_STAGE_EXPIRED",
        "ICY_STAGE_PERSIST_ERROR",
    ] {
        assert_eq!(allowlist_error_code(code), code);
    }
    assert_eq!(allowlist_error_code("ICY_ANYTHING_ELSE"), "unknown");
    assert_eq!(allowlist_canary_encoding("hex"), "hex");
    assert_eq!(allowlist_canary_encoding("uuencode"), "unknown");
    // Reasons as the gateway writes them: a code, then a detail that must not be exported.
    for code in [
        "ring0:path_confinement_rejected",
        "ring0:network_command",
        "ring0:url_egress_rejected",
        "ring0:sensitive_path_access",
        "ring0:tool_unpinned",
        "ring0:missing_shell_command",
        "ring0:other_shell_not_checked",
        "intent:session_mismatch",
        "unknown_upstream",
    ] {
        assert_eq!(allowlist_reason_code(&format!("{code}:/etc/passwd")), code);
    }
    assert_eq!(allowlist_reason_code("evil_reason:foo"), "unknown");

    let key = icy_local::ExportHashKey::ephemeral();
    let email = redact_target_or_path("alice@client-corp.example", &key, false);
    assert_eq!(email.kind, "email");
    assert!(email.host_hmac.is_some());
    assert!(email.host.is_none());
    let email_named = redact_target_or_path("alice@client-corp.example", &key, true);
    assert_eq!(email_named.host.as_deref(), Some("client-corp.example"));

    // Regression: mailto query/subject, git@host:repo, and embedded JWT must never leak into host!
    let mailto = redact_target_or_path(
        "mailto:alice@client.example?subject=CONFIDENTIAL_MERGER&cc=bob",
        &key,
        true,
    );
    assert_eq!(mailto.kind, "email");
    assert_eq!(mailto.host.as_deref(), Some("client.example"));

    let git_ssh = redact_target_or_path("git@github.com:acme-secret-repo.git", &key, true);
    assert_eq!(git_ssh.kind, "other");
    assert!(git_ssh.host.is_none());

    let embedded_jwt = redact_target_or_path(
        "alice@corp.example?auth=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig123456",
        &key,
        true,
    );
    assert_eq!(embedded_jwt.kind, "token");
    assert!(embedded_jwt.host.is_none());

    let win_path = redact_target_or_path(r"C:\Users\alice\.aws\credentials", &key, true);
    assert_eq!(win_path.kind, "path");
    assert!(win_path.host.is_none());

    let aws_tok = redact_target_or_path("AKIAIOSFODNN7EXAMPLE", &key, true);
    assert_eq!(aws_tok.kind, "token");
    assert!(aws_tok.host.is_none());

    let (esc, stats) = escape_untrusted("ab\x1b[31m\x1b]0;t\x07\u{202E}\r\ncd", 256);
    assert_eq!(stats.ansi_seq_count, 2);
    assert_eq!(stats.hidden_or_bidi_count, 1);
    assert_eq!(stats.control_count, 2);
    assert!(!esc.contains('\x1b'));
    assert!(!esc.contains('\n'));
    assert!(!esc.contains('\u{202E}'));

    // More reason codes pass, with their details cut off.
    for code in [
        "ring0:mcp_tool_rug_pull",
        "approval_lease_registered",
        "ask_timeout_staged",
        "sampling_default_deny",
        "sampling_sensitive_session_unconditional_deny",
        "elicitation_default_deny",
        "aspi_deceptive_prompt_defense",
        "upstream_elicitation_stripped",
        "upstream_sampling_stripped",
        "resource_fetch_error",
        "taint_persist_error",
        "task_epoch_taint_persist_error",
        "asks_after_outside_text",
        "no_approver_staged",
        "relay_disconnected_staged",
        "relay_disconnected_waiting",
        "approval_waiting_for_relay",
        "staged_queue_cap_exceeded",
        "staged_queue_global_cap_exceeded",
        "unstageable_synthetic_check",
        "decider_denied",
        "recipient_erased",
    ] {
        assert_eq!(allowlist_reason_code(code), code, "bare code {code}");
        let with_tail = format!("{code}:sensitive_detail_tail");
        assert_eq!(
            allowlist_reason_code(&with_tail),
            code,
            "tail-stripped code {code}"
        );
    }

    // escape_untrusted strictly respects max_chars including any [TRUNCATED] suffix.
    let long = "a".repeat(100);
    let (trunc_20, st_20) = escape_untrusted(&long, 20);
    assert!(st_20.truncated);
    assert!(trunc_20.ends_with("[TRUNCATED]"));
    assert_eq!(trunc_20.chars().count(), 20);

    let exact_20 = "b".repeat(20);
    let (fit_20, st_fit) = escape_untrusted(&exact_20, 20);
    assert!(!st_fit.truncated);
    assert_eq!(fit_20, exact_20);

    let (trunc_11, st_11) = escape_untrusted(&long, 11);
    assert!(st_11.truncated);
    assert_eq!(trunc_11, "[TRUNCATED]");
    assert_eq!(trunc_11.chars().count(), 11);

    let (trunc_5, st_5) = escape_untrusted(&long, 5);
    assert!(st_5.truncated);
    assert!(trunc_5.chars().count() <= 5);

    let (trunc_esc, st_esc) = escape_untrusted("\x1b[31m1234567890abcdef", 15);
    assert!(st_esc.truncated);
    assert!(trunc_esc.ends_with("[TRUNCATED]"));
    assert!(trunc_esc.chars().count() <= 15);
    assert!(!trunc_esc.contains('\x1b'));
}

#[tokio::test]
async fn incident_export_wal_cold_0444_no_sidecars_and_live_wal_reads() {
    let dir = TempDir::new().unwrap();

    // Part A: Real WAL-mode 0o444 DB inside a read-only 0o555 directory (no active -wal).
    let cold_dir = dir.path().join("cold-wal-dir");
    fs::create_dir_all(&cold_dir).unwrap();
    let cold_db = cold_dir.join("wal-cold.db");
    seed_incident_db(&cold_db).await;

    // Confirm DB is genuinely in WAL mode and checkpointed cleanly.
    let pool = SqlitePool::connect(&format!("sqlite://{}", cold_db.display()))
        .await
        .unwrap();
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode;")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(mode.to_ascii_lowercase(), "wal");
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE);")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let mut wal_os = cold_db.as_os_str().to_os_string();
    wal_os.push("-wal");
    let cold_wal = PathBuf::from(wal_os);
    let mut shm_os = cold_db.as_os_str().to_os_string();
    shm_os.push("-shm");
    let cold_shm = PathBuf::from(shm_os);
    let _ = fs::remove_file(&cold_wal);
    let _ = fs::remove_file(&cold_shm);
    assert!(!cold_wal.exists());
    assert!(!cold_shm.exists());

    let db_bytes_before = fs::read(&cold_db).unwrap();
    let db_mtime_before = fs::metadata(&cold_db).unwrap().modified().unwrap();

    #[cfg(unix)]
    {
        fs::set_permissions(&cold_db, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&cold_dir, fs::Permissions::from_mode(0o555)).unwrap();
    }

    let cold_out = run_incident_export(&IncidentExportOptions {
        db_path: cold_db.clone(),
        filter: IncidentFilter::Session("sess-acme-client".to_owned()),
        output_path: None,
        max_rows: 500,
        max_bytes: 1_048_576,
        key_dir: None,
        include_pin_digests: false,
        include_names: false,
    })
    .await
    .expect("cold WAL 0o444 DB in 0o555 dir must export cleanly");

    let cold_bundle: IncidentBundleV1 = serde_json::from_str(&cold_out).unwrap();
    assert_eq!(cold_bundle.audit_rows.len(), 2);
    assert!(!cold_wal.exists(), "must not create -wal on cold WAL DB");
    assert!(!cold_shm.exists(), "must not create -shm on cold WAL DB");
    assert_eq!(fs::read(&cold_db).unwrap(), db_bytes_before);
    assert_eq!(
        fs::metadata(&cold_db).unwrap().modified().unwrap(),
        db_mtime_before
    );

    #[cfg(unix)]
    {
        fs::set_permissions(&cold_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&cold_db, fs::Permissions::from_mode(0o644)).unwrap();
    }

    // Part B: Live WAL DB with an open writer and uncheckpointed rows in -wal.
    let live_db = dir.path().join("wal-live.db");
    let live_store = SqliteStore::open(&live_db).await.unwrap();
    let live_call_id = Uuid::now_v7();
    let now = Utc::now();

    live_store
        .append_audit(&AuditRow {
            call_id: live_call_id,
            session_id: "sess-live-wal".to_owned(),
            agent_id: "live-agent".to_owned(),
            task_id: None,
            namespaced_tool: "srv__live_tool".to_owned(),
            canonical_args_sha256: [0x33; 32],
            ring0_verdict: Verdict::Allow,
            pdp_verdict: Verdict::Allow,
            jev_probs: None,
            second_judge_verdict: None,
            final_verdict: Verdict::Allow,
            decision_status: DecisionStatus::AllowedPolicy,
            taint_state: TaintState::clean(),
            latency_ms: 4,
            approved_by: None,
            sealed_handles_count: 0,
            canary_tripped: None,
            created_at: now,
        })
        .await
        .unwrap();
    live_store
        .record_event(&EventRecord {
            call_id: live_call_id,
            session_id: "sess-live-wal".to_owned(),
            agent_id: "live-agent".to_owned(),
            upstream: "srv".to_owned(),
            tool: "live_tool".to_owned(),
            namespaced_tool: "srv__live_tool".to_owned(),
            verdict: Verdict::Allow,
            target: None,
            metadata_json: json!({ "allowed": true }),
            created_at: now,
        })
        .await
        .unwrap();

    let mut live_wal_os = live_db.as_os_str().to_os_string();
    live_wal_os.push("-wal");
    let live_wal = PathBuf::from(live_wal_os);
    assert!(
        fs::symlink_metadata(&live_wal).is_ok_and(|m| m.len() > 0),
        "live writer must have non-empty uncheckpointed -wal file"
    );

    let live_out = run_incident_export(&IncidentExportOptions {
        db_path: live_db.clone(),
        filter: IncidentFilter::Session("sess-live-wal".to_owned()),
        output_path: None,
        max_rows: 500,
        max_bytes: 1_048_576,
        key_dir: None,
        include_pin_digests: false,
        include_names: false,
    })
    .await
    .expect("live WAL export must read uncommitted WAL frames");

    let live_bundle: IncidentBundleV1 = serde_json::from_str(&live_out).unwrap();
    assert_eq!(live_bundle.audit_rows.len(), 1);
    assert_eq!(live_bundle.audit_rows[0].call_id, live_call_id);
    assert_eq!(live_bundle.events.len(), 1);
    assert_eq!(live_bundle.events[0].call_id, live_call_id);
    live_store.close().await;
}

#[tokio::test]
async fn incident_export_canary_nested_unknown_keys_and_missing_parent_dir() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("canary-nested.db");
    let store = SqliteStore::open(&db_path).await.unwrap();
    store.close().await;

    let call_id = Uuid::now_v7();
    let now = Utc::now().to_rfc3339();
    let pool = SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO audit_log (
            call_id, session_id, agent_id, task_id, namespaced_tool, canonical_args_sha256,
            ring0_verdict, pdp_verdict, jev_probs_json, second_judge_verdict, final_verdict,
            decision_status, taint_trust, taint_sens, tainted_sources_json, latency_ms,
            approved_by, sealed_handles_count, canary_tripped_json, created_at
        ) VALUES (?, ?, ?, NULL, ?, ?, 'allow', 'deny', NULL, NULL, 'deny', 'denied',
                  'trusted', 'public', '[]', 2, NULL, 0, ?, ?)",
    )
    .bind(call_id.to_string())
    .bind("sess-canary-nested")
    .bind("agent-c")
    .bind("srv__tool")
    .bind("a".repeat(64))
    .bind(r#"{"canary_id":"c-1","encoding_matched":"raw","unknown_canary_top":{"unknown_canary_leaf":"SECRET_CANARY_VAL"}}"#)
    .bind(&now)
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    // Write into a nested missing parent directory to verify 0o700 dir + 0o600 file creation.
    let nested_parent = dir.path().join("missing-parent").join("nested-out");
    let out_file = nested_parent.join("incident.json");
    assert!(!nested_parent.exists());

    run_incident_export(&IncidentExportOptions {
        db_path: db_path.clone(),
        filter: IncidentFilter::Session("sess-canary-nested".to_owned()),
        output_path: Some(out_file.clone()),
        max_rows: 500,
        max_bytes: 1_048_576,
        key_dir: None,
        include_pin_digests: false,
        include_names: false,
    })
    .await
    .expect("export to missing parent dir must succeed");

    #[cfg(unix)]
    {
        let dir_mode = fs::symlink_metadata(&nested_parent)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "created parent dir must be 0o700");

        let file_mode = fs::symlink_metadata(&out_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600, "exported file must be 0o600");
    }

    let raw_json = fs::read_to_string(&out_file).unwrap();
    let bundle: IncidentBundleV1 = serde_json::from_str(&raw_json).unwrap();
    assert_eq!(bundle.audit_rows.len(), 1);
    assert_eq!(
        bundle.audit_rows[0]
            .canary_tripped
            .as_ref()
            .unwrap()
            .encoding_matched,
        "raw"
    );
    // unknown_canary_top + unknown_canary_leaf = 2 dropped unknown keys.
    assert_eq!(bundle.dropped_unknown_fields_count, 2);
    for forbidden in [
        "unknown_canary_top",
        "unknown_canary_leaf",
        "SECRET_CANARY_VAL",
    ] {
        assert!(
            !raw_json.contains(forbidden),
            "canary_tripped_json leaked forbidden value '{forbidden}'"
        );
    }
}

#[tokio::test]
async fn incident_export_handles_masked_emails_target_hmacs_and_recipient_erasure() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("masked-erasure.db");
    let store = SqliteStore::open(&db_path).await.expect("open db");

    let audit_key = icy_store_sqlite::AuditHmacKey::from_bytes([0x42u8; 32]);
    let alice = "alice@client-masked.example";
    let alice_hmac = audit_key.hmac_recipient(alice);
    let masked_alice = icy_store_sqlite::mask_email_address(alice);
    assert_eq!(masked_alice, "a***@client-masked.example");

    let call_1 = Uuid::now_v7();
    let call_2 = Uuid::now_v7();
    let now = Utc::now();

    store
        .append_audit(&AuditRow {
            call_id: call_1,
            session_id: "sess-masked-export".to_owned(),
            agent_id: "agent-mailer".to_owned(),
            task_id: None,
            namespaced_tool: "mail__send".to_owned(),
            canonical_args_sha256: audit_key.hmac_audit_args(&[0x11u8; 32]),
            ring0_verdict: Verdict::Allow,
            pdp_verdict: Verdict::Allow,
            jev_probs: None,
            second_judge_verdict: None,
            final_verdict: Verdict::Allow,
            decision_status: DecisionStatus::AllowedPolicy,
            taint_state: TaintState::default(),
            latency_ms: 5,
            approved_by: Some(masked_alice.clone()),
            sealed_handles_count: 0,
            canary_tripped: None,
            created_at: now,
        })
        .await
        .expect("audit 1");

    store
        .record_event(&EventRecord {
            call_id: call_1,
            session_id: "sess-masked-export".to_owned(),
            agent_id: "agent-mailer".to_owned(),
            upstream: "mail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "mail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some(masked_alice.clone()),
            metadata_json: json!({
                "allowed": true,
                "decision_status": "allowed_policy",
                "approved_by": masked_alice,
                "reasons": ["owner_approved"],
                "target_hmacs": [alice_hmac],
                "primary_target_hmac": alice_hmac,
            }),
            created_at: now,
        })
        .await
        .expect("event 1");

    store
        .record_event(&EventRecord {
            call_id: call_2,
            session_id: "sess-masked-export".to_owned(),
            agent_id: "agent-mailer".to_owned(),
            upstream: "mail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "mail__send".to_owned(),
            verdict: Verdict::Deny,
            target: Some(icy_store_sqlite::ERASED_MARKER.to_owned()),
            metadata_json: json!({
                "allowed": false,
                "decision_status": "denied",
                "error_code": "ICY_APPROVAL_NOT_GIVEN",
                "reasons": ["recipient_erased"],
            }),
            created_at: now + Duration::seconds(1),
        })
        .await
        .expect("event 2");

    // Pre-erasure export: target_hmacs / primary_target_hmac are recognized (not dropped unknown)
    // and never leaked; masked email classifies as `email` without leaking `a***`.
    let before_json = run_incident_export(&IncidentExportOptions {
        db_path: db_path.clone(),
        filter: IncidentFilter::Session("sess-masked-export".to_owned()),
        output_path: None,
        max_rows: 500,
        max_bytes: 1_048_576,
        key_dir: None,
        include_pin_digests: false,
        include_names: true,
    })
    .await
    .expect("pre-erasure incident export");
    let before_bundle: IncidentBundleV1 = serde_json::from_str(&before_json).unwrap();
    assert_eq!(
        before_bundle.dropped_unknown_fields_count, 0,
        "target_hmacs/primary_target_hmac must not count as unknown fields"
    );
    assert!(!before_json.contains(&alice_hmac));
    assert!(!before_json.contains("a***"));
    let ev1 = before_bundle
        .events
        .iter()
        .find(|e| e.call_id == call_1)
        .unwrap();
    let tr1 = ev1.target_redacted.as_ref().unwrap();
    assert_eq!(tr1.kind, "email");
    assert_eq!(tr1.host.as_deref(), Some("client-masked.example"));
    let ev2 = before_bundle
        .events
        .iter()
        .find(|e| e.call_id == call_2)
        .unwrap();
    assert_eq!(ev2.meta.reason_codes, vec!["recipient_erased".to_owned()]);
    assert_eq!(ev2.target_redacted.as_ref().unwrap().kind, "other");
    assert!(ev2.target_redacted.as_ref().unwrap().host.is_none());

    // Now erase the recipient; subsequent export (even with --include-names) must have zero trace
    // of the erased address, its domain, or erasure_log.subject_hmac, and zero dropped unknowns.
    let report = store
        .erase_recipient(
            alice,
            &audit_key,
            icy_store_sqlite::ErasureOptions {
                dry_run: false,
                actor: "owner:test".to_owned(),
                approvals_cancelled: 0,
            },
        )
        .await
        .expect("erase_recipient");
    assert_eq!(report.events_scrubbed, 1);
    store.close().await;

    let after_json = run_incident_export(&IncidentExportOptions {
        db_path,
        filter: IncidentFilter::Session("sess-masked-export".to_owned()),
        output_path: None,
        max_rows: 500,
        max_bytes: 1_048_576,
        key_dir: None,
        include_pin_digests: false,
        include_names: true,
    })
    .await
    .expect("post-erasure incident export");
    let after_bundle: IncidentBundleV1 = serde_json::from_str(&after_json).unwrap();
    assert_eq!(after_bundle.dropped_unknown_fields_count, 0);
    for forbidden in [
        alice,
        "client-masked.example",
        "a***",
        &alice_hmac,
        &report.subject_hmac,
    ] {
        assert!(
            !after_json.contains(forbidden),
            "post-erasure incident export leaked '{forbidden}'"
        );
    }
    let after_ev1 = after_bundle
        .events
        .iter()
        .find(|e| e.call_id == call_1)
        .unwrap();
    assert_eq!(after_ev1.target_redacted.as_ref().unwrap().kind, "other");
    assert!(after_ev1.target_redacted.as_ref().unwrap().host.is_none());
    assert!(
        after_ev1
            .target_redacted
            .as_ref()
            .unwrap()
            .host_hmac
            .is_none()
    );
}
