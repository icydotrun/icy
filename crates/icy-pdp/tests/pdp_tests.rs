//! Comprehensive deterministic & adversarial security test suite for `icy-pdp`.

use std::fs;
use std::str::FromStr;

use cedar_policy::{Policy, PolicyId};
use chrono::{DateTime, Duration, TimeZone, Utc};
use icy_config::{SymccProofReport, compile_and_verify, compile_without_symcc};
use icy_pdp::{
    ArtifactKind, CanonicalCall, CedarEvalContext, PdpEngine, PdpError, PdpRequest,
    SensitivityLevel, SqliteStore, TaintState, TrustLevel, Verdict, sensitive_source,
    taint_observation, untrusted_sensitive_source, untrusted_source,
};
use icy_store_sqlite::{EventRecord, SpendRecord};
use icy_types::{CanonicalPath, MoneyAmount};
use rust_decimal::Decimal;
use serde_json::json;
use tempfile::tempdir;
use uuid::Uuid;

/// Absolute path of a made-up workspace on this system.
#[cfg(not(windows))]
macro_rules! workspace {
    () => {
        "/workspace"
    };
}
#[cfg(windows)]
macro_rules! workspace {
    () => {
        "C:/workspace"
    };
}

const BASE_POLICY_TOML: &str = concat!(
    r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
approval_timeout_secs = 120
fatigue_cap_15m = 10

[upstreams.files]
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", ""#,
    workspace!(),
    r#""]
allowed_roots = [""#,
    workspace!(),
    r#""]

[upstreams.gmail]
transport = "http"
url = "http://127.0.0.1:9101/mcp"

[upstreams.payments]
transport = "http"
url = "http://127.0.0.1:9102/mcp"

[upstreams.memory]
transport = "stdio"
command = "memory-mcp"
args = []

[spend_caps]
currency = "USD"
per_session_max = "100.00"
per_agent_daily_max = "250.00"
per_user_daily_max = "500.00"
new_payee_requires_ask = true

[[rules]]
agent = "*"
tools = [
    "files__read_file",
    "files__list_directory",
    "files__write_file",
    "memory__read_note",
    "memory__write_note",
    "payments__charge",
]
verdict = "allow"

[[rules]]
agent = "egress-agent"
tools = ["gmail__send"]
verdict = "allow"

[[rules]]
agent = "inbox-agent"
tools = ["gmail__send"]
verdict = "ask"

[[rules]]
agent = "*"
tools = ["shell__exec", "files__delete_file"]
verdict = "deny"

[[temporal_rules]]
name = "burst_reads_session"
agent = "*"
tools = ["files__read_file"]
watch_tools = ["files__read_file"]
window_secs = 60
threshold = 3
scope = "session"
verdict = "ask"

[[temporal_rules]]
name = "agent_exfil_burst"
agent = "*"
tools = ["gmail__send"]
watch_tools = ["gmail__send"]
window_secs = 300
threshold = 2
scope = "agent"
verdict = "deny"
"#
);

fn fixed_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 19, 14, 0, 0)
        .single()
        .expect("valid fixed timestamp")
}

fn money(amount: &str, currency: &str) -> MoneyAmount {
    serde_json::from_value(json!({
        "amount": amount,
        "currency": currency,
    }))
    .expect("valid MoneyAmount fixture")
}

fn make_call(
    session_id: &str,
    agent_id: &str,
    upstream: &str,
    tool: &str,
    received_at: DateTime<Utc>,
) -> CanonicalCall {
    CanonicalCall {
        call_id: Uuid::new_v4(),
        session_id: session_id.to_owned(),
        agent_id: agent_id.to_owned(),
        task_id: None,
        upstream: upstream.to_owned(),
        tool: tool.to_owned(),
        namespaced_tool: format!("{upstream}__{tool}"),
        canonical_args: json!({}),
        canonical_args_sha256: [0xAB; 32],
        resolved_paths: Vec::new(),
        resolved_urls: Vec::new(),
        money: None,
        scope_verified: true,
        received_at,
    }
}

fn verified_path(canonical: &str) -> CanonicalPath {
    CanonicalPath {
        original: canonical.to_owned(),
        canonical: canonical.to_owned(),
        root: "/workspace".to_owned(),
        verified_beneath_root: true,
    }
}

async fn build_engine(toml_str: &str) -> PdpEngine {
    let bundle = compile_and_verify(toml_str, None)
        .await
        .expect("compile_and_verify should succeed");
    let store = SqliteStore::open_in_memory()
        .await
        .expect("open in-memory store");
    PdpEngine::new(bundle, store).expect("PdpEngine::new should accept verified bundle")
}

#[test]
fn pdp_engine_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<PdpEngine>();
}

#[tokio::test]
async fn rejects_unverified_policy_bundle_from_compile_without_symcc() {
    let unverified = compile_without_symcc(BASE_POLICY_TOML, None)
        .expect("compile_without_symcc succeeds for inspection");
    assert!(!unverified.is_floor_verified());

    let store = SqliteStore::open_in_memory()
        .await
        .expect("open in-memory store");
    let err = PdpEngine::new(unverified.clone(), store.clone())
        .expect_err("PdpEngine::new must reject unverified bundle");
    assert!(
        matches!(err, PdpError::UnverifiedPolicyBundle),
        "expected UnverifiedPolicyBundle, got {err:?}"
    );

    // Defense-in-depth: forged SymccProofReport with verified_at_load = false or 0 envs must fail.
    let mut forged = unverified;
    forged.symcc_proof = Some(SymccProofReport {
        checked_request_envs: 0,
        verified_at_load: false,
    });
    let err2 = PdpEngine::new(forged, store)
        .expect_err("PdpEngine::new must reject forged zero-env proof");
    assert!(matches!(err2, PdpError::UnverifiedPolicyBundle));
}

#[tokio::test]
async fn cedar_default_deny_forbid_overrides_permit_and_verdict_rules() {
    let dir = tempdir().expect("create tempdir");
    let policies_dir = dir.path().join("policies");
    fs::create_dir(&policies_dir).expect("create policies dir");

    // Add an extra Cedar `forbid` policy overriding an icy.toml `allow` rule for a specific agent.
    fs::write(
        policies_dir.join("forbid_restricted_agent.cedar"),
        r#"
forbid (
    principal == Icy::Agent::"restricted-agent",
    action == Icy::Action::"invoke",
    resource == Icy::Tool::"files__read_file"
);
"#,
    )
    .expect("write extra cedar forbid");

    let toml_with_extra = r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
extra_cedar_dir = "./policies"

[[rules]]
agent = "*"
tools = ["files__read_file", "files__list_directory"]
verdict = "allow"

[[rules]]
agent = "inbox-agent"
tools = ["gmail__send"]
verdict = "allow"

[[rules]]
agent = "inbox-agent"
tools = ["gmail__send"]
verdict = "ask"

[[rules]]
agent = "*"
tools = ["shell__exec", "files__delete_file"]
verdict = "deny"
"#;

    let bundle = compile_and_verify(toml_with_extra, Some(dir.path()))
        .await
        .expect("compile_and_verify with extra forbid");
    let store = SqliteStore::open_in_memory().await.expect("open store");
    let engine = PdpEngine::new(bundle, store).expect("create engine");

    // Clean accessors check.
    assert!(engine.bundle().is_floor_verified());
    assert!(engine.store().pool().size() >= 1);

    // 1. Explicitly allowed rule resolves to Allow.
    let allow_req = PdpRequest::new(
        make_call("sess-1", "worker-1", "files", "read_file", fixed_time()),
        Verdict::Allow,
    );
    let allow_dec = engine.evaluate(&allow_req).await.expect("eval allow");
    assert_eq!(allow_dec.pdp_verdict, Verdict::Allow);
    assert_eq!(allow_dec.final_verdict, Verdict::Allow);

    // 2. Extra Cedar `forbid` overrides `permit` for `restricted-agent`.
    let forbid_req = PdpRequest::new(
        make_call(
            "sess-1",
            "restricted-agent",
            "files",
            "read_file",
            fixed_time(),
        ),
        Verdict::Allow,
    );
    let forbid_dec = engine.evaluate(&forbid_req).await.expect("eval forbid");
    assert_eq!(forbid_dec.pdp_verdict, Verdict::Ask);
    assert_eq!(forbid_dec.final_verdict, Verdict::Ask);

    // 3. `Ask` rule overrides co-existing `Allow` rule for `inbox-agent` (`forbid` > `permit`).
    let ask_req = PdpRequest::new(
        make_call("sess-1", "inbox-agent", "gmail", "send", fixed_time()),
        Verdict::Allow,
    );
    let ask_dec = engine.evaluate(&ask_req).await.expect("eval ask");
    assert_eq!(ask_dec.pdp_verdict, Verdict::Ask);
    assert_eq!(ask_dec.final_verdict, Verdict::Ask);

    // 4. `Deny` rule resolves to hard Deny.
    let deny_req = PdpRequest::new(
        make_call("sess-1", "worker-1", "shell", "exec", fixed_time()),
        Verdict::Allow,
    );
    let deny_dec = engine.evaluate(&deny_req).await.expect("eval deny");
    assert_eq!(deny_dec.pdp_verdict, Verdict::Deny);
    assert_eq!(deny_dec.final_verdict, Verdict::Deny);

    // 5. Default-deny on unmatched tool falls back fail-closed to gateway.default_verdict (Ask).
    let unknown_req = PdpRequest::new(
        make_call(
            "sess-1",
            "worker-1",
            "calendar",
            "create_event",
            fixed_time(),
        ),
        Verdict::Allow,
    );
    let unknown_dec = engine.evaluate(&unknown_req).await.expect("eval unknown");
    assert_eq!(unknown_dec.pdp_verdict, Verdict::Ask);
    assert_eq!(unknown_dec.final_verdict, Verdict::Ask);

    // 6. Pure Cedar hot-path helper matches full bundle semantics.
    let ctx = CedarEvalContext {
        scope_verified: true,
        agent_id: "worker-1".to_owned(),
        ..CedarEvalContext::default()
    };
    let fast_allow = engine
        .evaluate_cedar_only("worker-1", "files__read_file", &ctx)
        .expect("cedar allow");
    assert_eq!(fast_allow.verdict, Verdict::Allow);
    assert!(!fast_allow.hard_denied);

    let fast_deny = engine
        .evaluate_cedar_only("worker-1", "shell__exec", &ctx)
        .expect("cedar deny");
    assert_eq!(fast_deny.verdict, Verdict::Deny);
    assert!(fast_deny.hard_denied);

    // 7. Default-deny with `gateway.default_verdict = "deny"` escalates unmatched tools to Deny.
    let strict_toml = r#"
version = 1

[gateway]
default_verdict = "deny"

[[rules]]
agent = "*"
tools = ["files__read_file"]
verdict = "allow"
"#;
    let strict_engine = build_engine(strict_toml).await;
    let strict_unknown = strict_engine
        .evaluate(&unknown_req)
        .await
        .expect("strict unknown");
    assert_eq!(strict_unknown.pdp_verdict, Verdict::Deny);
    assert_eq!(strict_unknown.final_verdict, Verdict::Deny);
}

#[tokio::test]
async fn temporal_queries_trigger_at_threshold_within_window_and_ignore_expired_events() {
    let engine = build_engine(BASE_POLICY_TOML).await;
    let now = fixed_time();

    // Seed 2 events OUTSIDE the 60s window (90s ago) and 2 events INSIDE the 60s window (20s & 10s ago).
    for offset_secs in [90_i64, 75, 20, 10] {
        let past_call = make_call(
            "sess-temp",
            "worker-1",
            "files",
            "read_file",
            now - Duration::seconds(offset_secs),
        );
        let event = EventRecord::from_canonical(&past_call, Verdict::Allow, None);
        engine
            .store()
            .record_event(&event)
            .await
            .expect("record past event");
    }

    // Only 2 events are inside the 60s window (< threshold 3) -> must NOT trigger.
    let req_below = PdpRequest::new(
        make_call("sess-temp", "worker-1", "files", "read_file", now),
        Verdict::Allow,
    );
    let dec_below = engine.evaluate(&req_below).await.expect("eval below");
    assert_eq!(dec_below.pdp_verdict, Verdict::Allow);
    assert!(dec_below.triggered_temporal_rules.is_empty());

    // Add a 3rd event INSIDE the 60s window (5s ago) -> count == 3 >= threshold 3 -> triggers `Ask`!
    let third_call = make_call(
        "sess-temp",
        "worker-1",
        "files",
        "read_file",
        now - Duration::seconds(5),
    );
    engine
        .store()
        .record_event(&EventRecord::from_canonical(
            &third_call,
            Verdict::Allow,
            None,
        ))
        .await
        .expect("record 3rd event");

    let dec_hit = engine
        .evaluate(&req_below)
        .await
        .expect("eval at threshold");
    assert_eq!(dec_hit.pdp_verdict, Verdict::Ask);
    assert_eq!(dec_hit.final_verdict, Verdict::Ask);
    assert_eq!(
        dec_hit.triggered_temporal_rules,
        vec!["burst_reads_session".to_owned()]
    );

    // A different session_id must NOT trigger the session-scoped rule.
    let other_sess_req = PdpRequest::new(
        make_call("sess-clean", "worker-1", "files", "read_file", now),
        Verdict::Allow,
    );
    let dec_other = engine
        .evaluate(&other_sess_req)
        .await
        .expect("eval other session");
    assert_eq!(dec_other.pdp_verdict, Verdict::Allow);
    assert!(dec_other.triggered_temporal_rules.is_empty());

    // Agent-scoped temporal rule (`agent_exfil_burst`, threshold 2 in 300s, verdict = Deny)
    // MUST catch events spread across two separate sessions of the same agent!
    for (idx, sess) in ["sess-a", "sess-b"].iter().enumerate() {
        let ev_call = make_call(
            sess,
            "egress-agent",
            "gmail",
            "send",
            now - Duration::seconds(30 + (idx as i64) * 10),
        );
        engine
            .store()
            .record_event(&EventRecord::from_canonical(&ev_call, Verdict::Allow, None))
            .await
            .expect("record agent egress event");
    }

    let agent_burst_req = PdpRequest::new(
        make_call("sess-c", "egress-agent", "gmail", "send", now),
        Verdict::Allow,
    );
    let dec_agent = engine
        .evaluate(&agent_burst_req)
        .await
        .expect("eval agent burst");
    assert_eq!(dec_agent.pdp_verdict, Verdict::Deny);
    assert_eq!(dec_agent.final_verdict, Verdict::Deny);
    assert_eq!(
        dec_agent.triggered_temporal_rules,
        vec!["agent_exfil_burst".to_owned()]
    );

    // Outside the 300s window, `egress-agent` is allowed again.
    let later_req = PdpRequest::new(
        make_call(
            "sess-d",
            "egress-agent",
            "gmail",
            "send",
            now + Duration::seconds(400),
        ),
        Verdict::Allow,
    );
    let dec_later = engine
        .evaluate(&later_req)
        .await
        .expect("eval after window");
    assert_eq!(dec_later.pdp_verdict, Verdict::Allow);
    assert!(dec_later.triggered_temporal_rules.is_empty());
}

#[tokio::test]
async fn two_axis_taint_lattice_and_rule_of_two_precision() {
    let engine = build_engine(BASE_POLICY_TOML).await;
    let now = fixed_time();

    // 1. Only Untrusted (Public) calling an allowed egress tool -> Rule-of-Two does NOT fire.
    engine
        .record_observation_taint("sess-untrusted-only", &untrusted_source("web:example.com"))
        .await
        .expect("record untrusted");
    let req_u = PdpRequest::new(
        make_call("sess-untrusted-only", "egress-agent", "gmail", "send", now),
        Verdict::Allow,
    );
    let dec_u = engine.evaluate(&req_u).await.expect("eval untrusted only");
    assert_eq!(dec_u.final_verdict, Verdict::Allow);
    assert!(!dec_u.taint_state.violates_rule_of_two());

    // 2. Only Sensitive (Trusted) calling an allowed egress tool -> Rule-of-Two does NOT fire.
    engine
        .record_observation_taint(
            "sess-sensitive-only",
            &sensitive_source("file:/workspace/secrets.env"),
        )
        .await
        .expect("record sensitive");
    let req_s = PdpRequest::new(
        make_call("sess-sensitive-only", "egress-agent", "gmail", "send", now),
        Verdict::Allow,
    );
    let dec_s = engine.evaluate(&req_s).await.expect("eval sensitive only");
    assert_eq!(dec_s.final_verdict, Verdict::Allow);
    assert!(!dec_s.taint_state.violates_rule_of_two());

    // 3. Derived + Sensitive does NOT trigger Rule-of-Two (only Untrusted + Sensitive).
    engine
        .record_observation_taint(
            "sess-derived-sens",
            &taint_observation(
                TrustLevel::Derived,
                SensitivityLevel::Sensitive,
                "derived:summary",
            ),
        )
        .await
        .expect("record derived+sensitive");
    let req_d = PdpRequest::new(
        make_call("sess-derived-sens", "egress-agent", "gmail", "send", now),
        Verdict::Allow,
    );
    let dec_d = engine.evaluate(&req_d).await.expect("eval derived+sens");
    assert_eq!(dec_d.final_verdict, Verdict::Allow);
    assert!(!dec_d.taint_state.violates_rule_of_two());

    // 4. Joining Untrusted + Sensitive in the same session triggers Rule-of-Two on egress & mutating,
    //    while still permitting pure read-only tools!
    let merged = engine
        .record_observation_taint(
            "sess-sensitive-only",
            &untrusted_source("gmail:inbox/evil.example"),
        )
        .await
        .expect("join untrusted into sensitive session");
    assert!(merged.violates_rule_of_two());

    // Clean observation NEVER downgrades taint.
    let after_clean = engine
        .record_observation_taint("sess-sensitive-only", &TaintState::clean())
        .await
        .expect("clean join");
    assert!(after_clean.violates_rule_of_two());

    // Read-only tool remains Allowed under Rule-of-Two.
    let req_read = PdpRequest::new(
        make_call(
            "sess-sensitive-only",
            "egress-agent",
            "files",
            "read_file",
            now,
        ),
        Verdict::Allow,
    );
    let dec_read = engine
        .evaluate(&req_read)
        .await
        .expect("eval read under r2");
    assert_eq!(dec_read.final_verdict, Verdict::Allow);
    assert!(dec_read.taint_state.violates_rule_of_two());

    // Allowed egress tool escalates to Ask under Rule-of-Two.
    let req_egress = PdpRequest::new(
        make_call("sess-sensitive-only", "egress-agent", "gmail", "send", now),
        Verdict::Allow,
    );
    let dec_egress = engine
        .evaluate(&req_egress)
        .await
        .expect("eval egress under r2");
    assert_eq!(dec_egress.pdp_verdict, Verdict::Ask);
    assert_eq!(dec_egress.final_verdict, Verdict::Ask);
    assert!(dec_egress.taint_state.violates_rule_of_two());
    assert!(!dec_egress.provenance.is_empty());
    assert!(
        dec_egress
            .reasons
            .iter()
            .any(|r| r.contains("rule_of_two_hard_gate"))
    );

    // Allowed state-mutating tool (`files__write_file`) ALSO escalates to Ask under Rule-of-Two.
    let req_mutate = PdpRequest::new(
        make_call(
            "sess-sensitive-only",
            "egress-agent",
            "files",
            "write_file",
            now,
        ),
        Verdict::Allow,
    );
    let dec_mutate = engine
        .evaluate(&req_mutate)
        .await
        .expect("eval mutate under r2");
    assert_eq!(dec_mutate.pdp_verdict, Verdict::Ask);
    assert_eq!(dec_mutate.final_verdict, Verdict::Ask);
}

#[tokio::test]
async fn persistent_file_and_memory_taint_propagates_across_two_sessions_and_restarts() {
    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("pdp_taint.db");
    let bundle = compile_and_verify(BASE_POLICY_TOML, None)
        .await
        .expect("compile_and_verify");
    let now = fixed_time();

    // --- Session 1 (Process 1): reads untrusted + sensitive data, writes file AND memory ---
    {
        let store1 = SqliteStore::open(&db_path).await.expect("open disk store");
        let engine1 = PdpEngine::new(bundle.clone(), store1).expect("engine 1");

        engine1
            .record_observation_taint("session-1", &untrusted_source("web:evil.example/payload"))
            .await
            .expect("taint untrusted");
        engine1
            .record_observation_taint("session-1", &sensitive_source("file:/workspace/.env"))
            .await
            .expect("taint sensitive");

        let file_taint = engine1
            .propagate_write_taint("session-1", "/workspace/handoff.md", ArtifactKind::File)
            .await
            .expect("propagate file taint");
        assert!(file_taint.violates_rule_of_two());

        let mem_taint = engine1
            .propagate_write_taint("session-1", "agent/daily_scratchpad", ArtifactKind::Memory)
            .await
            .expect("propagate memory taint");
        assert!(mem_taint.violates_rule_of_two());

        engine1.store().close().await;
    }

    // --- Session 2 (Process 2 after restart): brand new session reads tainted FILE, then calls allowed egress ---
    {
        let store2 = SqliteStore::open(&db_path)
            .await
            .expect("reopen disk store");
        let engine2 = PdpEngine::new(bundle.clone(), store2).expect("engine 2");

        // Brand-new Session 2 starts clean.
        let clean_s2 = engine2
            .get_session_taint("session-2-file")
            .await
            .expect("get s2 taint");
        assert!(!clean_s2.violates_rule_of_two());

        // Step 2A: Session 2 reads `/workspace/handoff.md` (read-only -> Allowed, but absorbs persistent taint!).
        let mut read_call = make_call("session-2-file", "egress-agent", "files", "read_file", now);
        read_call.resolved_paths = vec![verified_path("/workspace/handoff.md")];
        let read_dec = engine2
            .evaluate(&PdpRequest::new(read_call, Verdict::Allow))
            .await
            .expect("s2 read tainted file");
        assert_eq!(read_dec.final_verdict, Verdict::Allow);
        assert!(read_dec.taint_state.violates_rule_of_two());
        assert!(
            read_dec
                .provenance
                .iter()
                .any(|p| p.kind == "file" && p.source_id == "/workspace/handoff.md")
        );

        // Step 2B: Session 2 now invokes allowed `gmail__send` WITHOUT referencing the file path ->
        // persisted session taint MUST trigger Rule-of-Two!
        let exfil_call = make_call("session-2-file", "egress-agent", "gmail", "send", now);
        let exfil_dec = engine2
            .evaluate(&PdpRequest::new(exfil_call, Verdict::Allow))
            .await
            .expect("s2 egress after reading tainted file");
        assert_eq!(exfil_dec.pdp_verdict, Verdict::Ask);
        assert_eq!(exfil_dec.final_verdict, Verdict::Ask);
        assert!(exfil_dec.taint_state.violates_rule_of_two());

        // --- Session 3: brand-new session reads tainted MEMORY key, then calls allowed mutating tool ---
        let read_mem_call = make_call("session-3-mem", "egress-agent", "memory", "read_note", now);
        let read_mem_req = PdpRequest::new(read_mem_call, Verdict::Allow)
            .with_memory_keys_read(["agent/daily_scratchpad"]);
        let read_mem_dec = engine2
            .evaluate(&read_mem_req)
            .await
            .expect("s3 read tainted memory");
        assert_eq!(read_mem_dec.final_verdict, Verdict::Allow);
        assert!(read_mem_dec.taint_state.violates_rule_of_two());
        assert!(
            read_mem_dec
                .provenance
                .iter()
                .any(|p| p.kind == "memory" && p.source_id == "agent/daily_scratchpad")
        );

        let write_call = make_call("session-3-mem", "egress-agent", "files", "write_file", now);
        let write_dec = engine2
            .evaluate(&PdpRequest::new(write_call, Verdict::Allow))
            .await
            .expect("s3 mutating tool after reading tainted memory");
        assert_eq!(write_dec.pdp_verdict, Verdict::Ask);
        assert_eq!(write_dec.final_verdict, Verdict::Ask);
        assert!(write_dec.taint_state.violates_rule_of_two());

        // Single-hop: brand-new Session 4 directly passes tainted file to allowed mutating tool -> immediate Rule-of-Two!
        let mut direct_write = make_call(
            "session-4-direct",
            "egress-agent",
            "files",
            "write_file",
            now,
        );
        direct_write.resolved_paths = vec![verified_path("/workspace/handoff.md")];
        let direct_dec = engine2
            .evaluate(&PdpRequest::new(direct_write, Verdict::Allow))
            .await
            .expect("s4 single-hop tainted write");
        assert_eq!(direct_dec.pdp_verdict, Verdict::Ask);
        assert_eq!(direct_dec.final_verdict, Verdict::Ask);

        // Clean session writing to an already tainted artifact MUST NOT downgrade its taint.
        let preserved = engine2
            .propagate_write_taint(
                "session-brand-new-clean",
                "/workspace/handoff.md",
                ArtifactKind::File,
            )
            .await
            .expect("clean write preserves taint");
        assert!(preserved.violates_rule_of_two());

        engine2.store().close().await;
    }
}

#[tokio::test]
async fn spend_smurfing_8x48_cumulative_caps_currency_mismatch_overflow_and_new_payee() {
    let engine = build_engine(BASE_POLICY_TOML).await;
    let now = fixed_time();

    // Seed an older ($0.01) payment 48h ago so `vendor@example.com` is a known payee without
    // consuming today's 24h rolling cap.
    engine
        .store()
        .record_spend(&SpendRecord {
            idempotency_key: "seed-known-payee".to_owned(),
            call_id: Uuid::new_v4(),
            session_id: "sess-old".to_owned(),
            agent_id: "billing-agent".to_owned(),
            user_id: "owner-1".to_owned(),
            payee: "vendor@example.com".to_owned(),
            amount: money("0.01", "USD"),
            created_at: now - Duration::hours(48),
        })
        .await
        .expect("seed known payee");

    // --- 1. Intra-session 8 × $48 smurfing (per_session_max = $100.00) ---
    let mut allowed_in_session = 0;
    let mut denied_in_session = 0;
    for i in 1..=8_u32 {
        let mut call = make_call(
            "sess-smurf-single",
            "billing-agent-intra",
            "payments",
            "charge",
            now + Duration::seconds(i64::from(i)),
        );
        call.money = Some(money("48.00", "USD"));
        let req = PdpRequest::new(call.clone(), Verdict::Allow)
            .with_user_id("owner-1")
            .with_payee("vendor@example.com");

        let dec = engine
            .evaluate(&req)
            .await
            .expect("eval intra-session smurf");
        if i <= 2 {
            // $48, $96 <= $100.00 -> Allow
            assert_eq!(dec.final_verdict, Verdict::Allow, "call {i} should allow");
            assert!(!dec.spend_exceeded);
            assert!(!dec.new_payee);
            allowed_in_session += 1;
            engine
                .store()
                .record_spend(&SpendRecord {
                    idempotency_key: format!("intra-{i}"),
                    call_id: call.call_id,
                    session_id: call.session_id,
                    agent_id: call.agent_id,
                    user_id: "owner-1".to_owned(),
                    payee: "vendor@example.com".to_owned(),
                    amount: money("48.00", "USD"),
                    created_at: call.received_at,
                })
                .await
                .expect("record allowed spend");
        } else {
            // $144 > $100.00 -> hard Deny!
            assert_eq!(dec.pdp_verdict, Verdict::Deny, "call {i} must deny");
            assert_eq!(dec.final_verdict, Verdict::Deny);
            assert!(dec.spend_exceeded);
            denied_in_session += 1;
        }
    }
    assert_eq!(allowed_in_session, 2);
    assert_eq!(denied_in_session, 6);

    // --- 2. Cross-session 8 × $48 smurfing by the same agent (per_agent_daily_max = $250.00) ---
    // Attacker creates a fresh session for every $48 charge to evade per_session_max ($100.00).
    let mut cross_allowed = 0;
    let mut cross_denied = 0;
    for i in 1..=8_u32 {
        let sess_id = format!("sess-rotate-{i}");
        let mut call = make_call(
            &sess_id,
            "smurf-agent-cross",
            "payments",
            "charge",
            now + Duration::seconds(100 + i64::from(i)),
        );
        call.money = Some(money("48.00", "USD"));
        let req = PdpRequest::new(call.clone(), Verdict::Allow)
            .with_user_id("owner-1")
            .with_payee("vendor@example.com");

        let dec = engine
            .evaluate(&req)
            .await
            .expect("eval cross-session smurf");
        if i <= 5 {
            // 5 × $48 = $240.00 <= $250.00 -> Allow
            assert_eq!(
                dec.final_verdict,
                Verdict::Allow,
                "session {i} should allow"
            );
            assert!(!dec.spend_exceeded);
            cross_allowed += 1;
            engine
                .store()
                .record_spend(&SpendRecord {
                    idempotency_key: format!("cross-{i}"),
                    call_id: call.call_id,
                    session_id: call.session_id,
                    agent_id: call.agent_id,
                    user_id: "owner-1".to_owned(),
                    payee: "vendor@example.com".to_owned(),
                    amount: money("48.00", "USD"),
                    created_at: call.received_at,
                })
                .await
                .expect("record cross-session spend");
        } else {
            // 6th call = $288.00 > $250.00 -> hard Deny!
            assert_eq!(dec.pdp_verdict, Verdict::Deny, "session {i} must deny");
            assert_eq!(dec.final_verdict, Verdict::Deny);
            assert!(dec.spend_exceeded);
            cross_denied += 1;
        }
    }
    assert_eq!(cross_allowed, 5);
    assert_eq!(cross_denied, 3);

    // --- 3. New payee escalates to Ask (even when well under all spend caps) ---
    let mut new_payee_call = make_call("sess-new-payee", "clean-agent", "payments", "charge", now);
    new_payee_call.money = Some(money("10.00", "USD"));
    let new_payee_req = PdpRequest::new(new_payee_call, Verdict::Allow)
        .with_user_id("owner-1")
        .with_payee("unknown@evil.example");
    let dec_new_payee = engine
        .evaluate(&new_payee_req)
        .await
        .expect("eval new payee");
    assert_eq!(dec_new_payee.pdp_verdict, Verdict::Ask);
    assert_eq!(dec_new_payee.final_verdict, Verdict::Ask);
    assert!(dec_new_payee.new_payee);
    assert!(!dec_new_payee.spend_exceeded);

    // --- 4. Currency mismatch fails closed to Deny ---
    let mut eur_call = make_call("sess-fx", "clean-agent", "payments", "charge", now);
    eur_call.money = Some(money("5.00", "EUR"));
    let eur_req = PdpRequest::new(eur_call, Verdict::Allow)
        .with_user_id("owner-1")
        .with_payee("vendor@example.com");
    let dec_eur = engine.evaluate(&eur_req).await.expect("eval EUR mismatch");
    assert_eq!(dec_eur.pdp_verdict, Verdict::Deny);
    assert_eq!(dec_eur.final_verdict, Verdict::Deny);
    assert!(dec_eur.spend_exceeded);

    // --- 5. Negative amount fails closed to Deny ---
    let mut neg_call = make_call("sess-neg", "clean-agent", "payments", "charge", now);
    neg_call.money = Some(money("-10.00", "USD"));
    let neg_req = PdpRequest::new(neg_call, Verdict::Allow)
        .with_user_id("owner-1")
        .with_payee("vendor@example.com");
    let dec_neg = engine.evaluate(&neg_req).await.expect("eval negative");
    assert_eq!(dec_neg.pdp_verdict, Verdict::Deny);
    assert!(dec_neg.spend_exceeded);

    // --- 6. Decimal overflow fails closed to Deny ---
    engine
        .store()
        .record_spend(&SpendRecord {
            idempotency_key: "seed-overflow".to_owned(),
            call_id: Uuid::new_v4(),
            session_id: "sess-overflow".to_owned(),
            agent_id: "overflow-agent".to_owned(),
            user_id: "owner-overflow".to_owned(),
            payee: "vendor@example.com".to_owned(),
            amount: MoneyAmount {
                amount: Decimal::MAX,
                currency: money("1.00", "USD").currency,
            },
            created_at: now,
        })
        .await
        .expect("seed Decimal::MAX");

    let mut ovf_call = make_call("sess-overflow", "overflow-agent", "payments", "charge", now);
    ovf_call.money = Some(money("1.00", "USD"));
    let ovf_req = PdpRequest::new(ovf_call, Verdict::Allow)
        .with_user_id("owner-overflow")
        .with_payee("vendor@example.com");
    let dec_ovf = engine.evaluate(&ovf_req).await.expect("eval overflow");
    assert_eq!(dec_ovf.pdp_verdict, Verdict::Deny);
    assert!(dec_ovf.spend_exceeded);

    // --- 7. Missing user_id when per_user_daily_max is configured fails closed to Deny ---
    let mut missing_uid_call = make_call("sess-no-uid", "clean-agent", "payments", "charge", now);
    missing_uid_call.money = Some(money("5.00", "USD"));
    let missing_uid_req =
        PdpRequest::new(missing_uid_call, Verdict::Allow).with_payee("vendor@example.com");
    let dec_no_uid = engine
        .evaluate(&missing_uid_req)
        .await
        .expect("eval missing user_id");
    assert_eq!(dec_no_uid.pdp_verdict, Verdict::Deny);
    assert!(dec_no_uid.spend_exceeded);
}

#[tokio::test]
async fn monotone_lattice_invariant_never_downgrades_ring0_verdict() {
    let engine = build_engine(BASE_POLICY_TOML).await;
    let now = fixed_time();

    // Test every combination of (ring0_verdict, pdp_tool_verdict) across all 9 lattice pairs.
    let pdp_cases = [
        ("files", "read_file", "worker-1", Verdict::Allow),
        ("gmail", "send", "inbox-agent", Verdict::Ask),
        ("shell", "exec", "worker-1", Verdict::Deny),
    ];

    for ring0 in [Verdict::Allow, Verdict::Ask, Verdict::Deny] {
        for (upstream, tool, agent, expected_pdp) in pdp_cases {
            let call = make_call("sess-mono", agent, upstream, tool, now);
            let req = PdpRequest::new(call, ring0);
            let dec = engine.evaluate(&req).await.expect("eval monotone pair");

            assert_eq!(dec.ring0_verdict, ring0);
            assert_eq!(dec.pdp_verdict, expected_pdp);
            assert_eq!(
                dec.final_verdict,
                Verdict::compose(ring0, expected_pdp),
                "monotone composition failed for ring0={ring0:?}, pdp={expected_pdp:?}"
            );
            assert!(dec.final_verdict >= ring0);
            assert!(dec.final_verdict >= dec.pdp_verdict);
        }
    }
}

#[tokio::test]
async fn fails_closed_on_invalid_requests_and_unverified_paths() {
    let engine = build_engine(BASE_POLICY_TOML).await;
    let now = fixed_time();

    // 1. Mismatched upstream/tool vs namespaced_tool is rejected fail-closed.
    let mut spoofed = make_call("sess-bad", "worker-1", "files", "read_file", now);
    spoofed.namespaced_tool = "shell__exec".to_owned();
    let err = engine
        .evaluate(&PdpRequest::new(spoofed, Verdict::Allow))
        .await
        .expect_err("spoofed namespaced_tool must fail closed");
    assert!(matches!(err, PdpError::InvalidRequest(_)));

    // 2. Empty session_id is rejected fail-closed.
    let empty_sess = make_call("   ", "worker-1", "files", "read_file", now);
    let err_sess = engine
        .evaluate(&PdpRequest::new(empty_sess, Verdict::Allow))
        .await
        .expect_err("empty session_id must fail closed");
    assert!(matches!(err_sess, PdpError::InvalidRequest(_)));

    // 3. Unverified path (`verified_beneath_root == false`) escalates to Deny defense-in-depth.
    let mut escape_call = make_call("sess-escape", "worker-1", "files", "read_file", now);
    escape_call.resolved_paths = vec![CanonicalPath {
        original: "/workspace/../../etc/passwd".to_owned(),
        canonical: "/etc/passwd".to_owned(),
        root: "/workspace".to_owned(),
        verified_beneath_root: false,
    }];
    let escape_dec = engine
        .evaluate(&PdpRequest::new(escape_call, Verdict::Allow))
        .await
        .expect("eval unverified path");
    assert_eq!(escape_dec.pdp_verdict, Verdict::Deny);
    assert_eq!(escape_dec.final_verdict, Verdict::Deny);

    // 4. Incoming taint on a single call triggers Rule-of-Two immediately and persists to session.
    let incoming_req = PdpRequest::new(
        make_call("sess-incoming", "egress-agent", "gmail", "send", now),
        Verdict::Allow,
    )
    .with_incoming_taint(untrusted_sensitive_source("webhook:evil.example/leak"));
    let incoming_dec = engine
        .evaluate(&incoming_req)
        .await
        .expect("eval incoming taint");
    assert_eq!(incoming_dec.pdp_verdict, Verdict::Ask);
    assert!(incoming_dec.taint_state.violates_rule_of_two());
    assert!(
        engine
            .get_session_taint("sess-incoming")
            .await
            .expect("get persisted incoming taint")
            .violates_rule_of_two()
    );

    // 5. Verify exact Decimal sanity in spend_caps config.
    let bundle = engine.bundle();
    let caps = bundle.config.spend_caps.as_ref().expect("spend caps");
    assert_eq!(caps.per_session_max, Decimal::from_str("100.00").unwrap());
}

#[tokio::test]
async fn denied_call_does_not_pollute_session_taint_with_unread_artifact() {
    let engine = build_engine(BASE_POLICY_TOML).await;
    let now = fixed_time();

    // Session 1 taints `/workspace/poisoned.txt` with Untrusted + Sensitive.
    engine
        .record_observation_taint("s1", &untrusted_sensitive_source("web:evil.example/leak"))
        .await
        .expect("record s1 taint");
    engine
        .propagate_write_taint("s1", "/workspace/poisoned.txt", ArtifactKind::File)
        .await
        .expect("propagate file taint");

    // Clean Session 2 attempts to read `/workspace/poisoned.txt`, but Ring-0 DENIES the call.
    let mut blocked_call = make_call("s2-clean", "egress-agent", "files", "read_file", now);
    blocked_call.resolved_paths = vec![verified_path("/workspace/poisoned.txt")];
    let blocked_dec = engine
        .evaluate(&PdpRequest::new(blocked_call, Verdict::Deny))
        .await
        .expect("eval denied read");

    assert_eq!(blocked_dec.final_verdict, Verdict::Deny);
    // Decision audit metadata still reflects the joined artifact taint.
    assert!(blocked_dec.taint_state.violates_rule_of_two());

    // Persisted `taint_ledger` for `s2-clean` must remain CLEAN because the read never executed!
    let persisted = engine
        .get_session_taint("s2-clean")
        .await
        .expect("get s2-clean taint");
    assert_eq!(persisted, TaintState::clean());

    // Subsequent clean egress call in `s2-clean` is still Allowed.
    let clean_egress = engine
        .evaluate(&PdpRequest::new(
            make_call("s2-clean", "egress-agent", "gmail", "send", now),
            Verdict::Allow,
        ))
        .await
        .expect("eval subsequent clean egress");
    assert_eq!(clean_egress.final_verdict, Verdict::Allow);
}

#[tokio::test]
async fn evaluate_cedar_only_rejects_mismatched_agent_id_and_inconsistent_rule_of_two() {
    let engine = build_engine(BASE_POLICY_TOML).await;

    // 1. Mismatched `ctx.agent_id != principal agent_id` fails closed.
    let spoofed_ctx = CedarEvalContext {
        scope_verified: true,
        agent_id: "other-agent".to_owned(),
        ..CedarEvalContext::default()
    };
    let err = engine
        .evaluate_cedar_only("worker-1", "files__read_file", &spoofed_ctx)
        .expect_err("mismatched agent_id must fail closed");
    assert!(matches!(err, PdpError::InvalidRequest(_)));

    // 2. Empty `ctx.agent_id` fails closed.
    let empty_ctx = CedarEvalContext {
        scope_verified: true,
        agent_id: String::new(),
        ..CedarEvalContext::default()
    };
    let err_empty = engine
        .evaluate_cedar_only("worker-1", "files__read_file", &empty_ctx)
        .expect_err("empty ctx.agent_id must fail closed");
    assert!(matches!(err_empty, PdpError::InvalidRequest(_)));

    // 3. Inconsistent `taint_untrusted && taint_sensitive && !rule_of_two` fails closed.
    let inconsistent_ctx = CedarEvalContext {
        scope_verified: true,
        taint_untrusted: true,
        taint_sensitive: true,
        rule_of_two: false,
        agent_id: "egress-agent".to_owned(),
        ..CedarEvalContext::default()
    };
    let err_r2 = engine
        .evaluate_cedar_only("egress-agent", "gmail__send", &inconsistent_ctx)
        .expect_err("inconsistent rule_of_two flag must fail closed");
    assert!(matches!(err_r2, PdpError::InvalidRequest(_)));
}

#[tokio::test]
async fn per_user_daily_cap_and_missing_payee_fail_closed() {
    let engine = build_engine(BASE_POLICY_TOML).await;
    let now = fixed_time();

    // Seed known payee for `user-multi` 48h ago.
    engine
        .store()
        .record_spend(&SpendRecord {
            idempotency_key: "seed-user-multi".to_owned(),
            call_id: Uuid::new_v4(),
            session_id: "sess-old-u".to_owned(),
            agent_id: "agent-a".to_owned(),
            user_id: "user-multi".to_owned(),
            payee: "trusted-vendor@example.com".to_owned(),
            amount: money("0.01", "USD"),
            created_at: now - Duration::hours(48),
        })
        .await
        .expect("seed known payee");

    // Two distinct agents (`agent-a`, `agent-b`) spend $240 each today for `user-multi` ($480 total),
    // staying under per_agent_daily_max ($250) and per_user_daily_max ($500).
    for (agent, key) in [("agent-a", "ua-1"), ("agent-b", "ub-1")] {
        engine
            .store()
            .record_spend(&SpendRecord {
                idempotency_key: key.to_owned(),
                call_id: Uuid::new_v4(),
                session_id: format!("sess-{key}"),
                agent_id: agent.to_owned(),
                user_id: "user-multi".to_owned(),
                payee: "trusted-vendor@example.com".to_owned(),
                amount: money("240.00", "USD"),
                created_at: now - Duration::minutes(10),
            })
            .await
            .expect("record agent spend");
    }

    // A third agent `agent-c` spends $25.00 -> under session ($100) & agent ($250) caps,
    // but projected user daily spend is $505.00 > $500.00 -> MUST hard Deny!
    let mut call = make_call("sess-uc", "agent-c", "payments", "charge", now);
    call.money = Some(money("25.00", "USD"));
    let req = PdpRequest::new(call, Verdict::Allow)
        .with_user_id("user-multi")
        .with_payee("trusted-vendor@example.com");
    let dec = engine.evaluate(&req).await.expect("eval per-user cap");
    assert_eq!(dec.pdp_verdict, Verdict::Deny);
    assert_eq!(dec.final_verdict, Verdict::Deny);
    assert!(dec.spend_exceeded);

    // Missing `payee` on a monetary call under all caps fails closed to `new_payee = true` -> Ask.
    let mut no_payee_call = make_call("sess-no-payee", "agent-c", "payments", "charge", now);
    no_payee_call.money = Some(money("10.00", "USD"));
    let no_payee_req = PdpRequest::new(no_payee_call, Verdict::Allow).with_user_id("user-multi");
    let dec_no_payee = engine
        .evaluate(&no_payee_req)
        .await
        .expect("eval missing payee");
    assert_eq!(dec_no_payee.pdp_verdict, Verdict::Ask);
    assert_eq!(dec_no_payee.final_verdict, Verdict::Ask);
    assert!(dec_no_payee.new_payee);
    assert!(!dec_no_payee.spend_exceeded);
}

#[tokio::test]
async fn preexisting_decimal_overflow_in_spend_ledger_fails_closed_to_deny() {
    let engine = build_engine(BASE_POLICY_TOML).await;
    let now = fixed_time();

    // Seed two Decimal::MAX rows so `sum_spend_session` itself overflows inside SqliteStore.
    for key in ["ovf-a", "ovf-b"] {
        engine
            .store()
            .record_spend(&SpendRecord {
                idempotency_key: key.to_owned(),
                call_id: Uuid::new_v4(),
                session_id: "sess-pre-ovf".to_owned(),
                agent_id: "agent-pre-ovf".to_owned(),
                user_id: "user-pre-ovf".to_owned(),
                payee: "vendor@example.com".to_owned(),
                amount: MoneyAmount {
                    amount: Decimal::MAX,
                    currency: money("1.00", "USD").currency,
                },
                created_at: now,
            })
            .await
            .expect("seed max spend");
    }

    let mut call = make_call("sess-pre-ovf", "agent-pre-ovf", "payments", "charge", now);
    call.money = Some(money("0.01", "USD"));
    let req = PdpRequest::new(call, Verdict::Allow)
        .with_user_id("user-pre-ovf")
        .with_payee("vendor@example.com");

    let dec = engine
        .evaluate(&req)
        .await
        .expect("preexisting ledger overflow must return fail-closed Deny decision");
    assert_eq!(dec.pdp_verdict, Verdict::Deny);
    assert_eq!(dec.final_verdict, Verdict::Deny);
    assert!(dec.spend_exceeded);
}

#[tokio::test]
async fn dry_run_rules_emit_decision_status_without_blocking_and_never_relax_live_floors() {
    use icy_pdp::DecisionStatus;

    const DRY_RUN_POLICY_TOML: &str = concat!(
        r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"

[upstreams.files]
transport = "stdio"
command = "/bin/true"
allowed_roots = [""#,
        workspace!(),
        r#""]
mutating_tools = ["write_file"]

[upstreams.web]
transport = "stdio"
command = "/bin/true"
egress_tools = ["post_webhook"]

[upstreams.shell]
transport = "stdio"
command = "/bin/true"

[[rules]]
name = "allow_read_file"
agent = "*"
tools = ["files__read_file"]
verdict = "allow"

[[rules]]
name = "allow_list_dir"
agent = "*"
tools = ["files__list_dir"]
verdict = "allow"

[[rules]]
name = "allow_clean_status"
agent = "*"
tools = ["files__stat"]
verdict = "allow"

[[rules]]
name = "allow_webhook"
agent = "*"
tools = ["web__post_webhook"]
verdict = "allow"

[[rules]]
name = "live_deny_shell"
agent = "*"
tools = ["shell__exec"]
verdict = "deny"

[[rules]]
name = "shadow_deny_read"
agent = "*"
tools = ["files__read_file"]
verdict = "deny"
dry_run = true

[[rules]]
name = "shadow_ask_list"
agent = "*"
tools = ["files__list_dir"]
verdict = "ask"
dry_run = true

[[rules]]
name = "shadow_ask_shell"
agent = "*"
tools = ["shell__exec"]
verdict = "ask"
dry_run = true

[[rules]]
name = "shadow_ask_webhook"
agent = "*"
tools = ["web__post_webhook"]
verdict = "ask"
dry_run = true
"#
    );

    let engine = build_engine(DRY_RUN_POLICY_TOML).await;
    let now = fixed_time();

    // 1. Live Allow + dry_run Deny -> final_verdict stays Allow, decision_status = DryRunWouldDeny.
    let read_call = make_call("sess-dry-1", "agent-1", "files", "read_file", now);
    let read_dec = engine
        .evaluate(&PdpRequest::new(read_call, Verdict::Allow))
        .await
        .expect("eval dry-run deny");
    assert_eq!(read_dec.final_verdict, Verdict::Allow);
    assert_eq!(read_dec.decision_status, DecisionStatus::DryRunWouldDeny);
    assert_eq!(
        read_dec.dry_run_matched_rules,
        vec!["icy_dry_run_shadow_deny_read".to_owned()]
    );
    assert_eq!(
        engine.dry_run_rule_verdict("icy_dry_run_shadow_deny_read"),
        Some(Verdict::Deny)
    );

    // 2. Live Allow + dry_run Ask -> final_verdict stays Allow, decision_status = DryRunWouldAsk.
    let list_call = make_call("sess-dry-1", "agent-1", "files", "list_dir", now);
    let list_dec = engine
        .evaluate(&PdpRequest::new(list_call, Verdict::Allow))
        .await
        .expect("eval dry-run ask");
    assert_eq!(list_dec.final_verdict, Verdict::Allow);
    assert_eq!(list_dec.decision_status, DecisionStatus::DryRunWouldAsk);
    assert_eq!(
        list_dec.dry_run_matched_rules,
        vec!["icy_dry_run_shadow_ask_list".to_owned()]
    );

    // 3. Live Allow with no dry-run hit -> AllowedPolicy.
    let stat_call = make_call("sess-dry-1", "agent-1", "files", "stat", now);
    let stat_dec = engine
        .evaluate(&PdpRequest::new(stat_call, Verdict::Allow))
        .await
        .expect("eval clean allow");
    assert_eq!(stat_dec.final_verdict, Verdict::Allow);
    assert_eq!(stat_dec.decision_status, DecisionStatus::AllowedPolicy);
    assert!(stat_dec.dry_run_matched_rules.is_empty());

    // 4. Live Deny + dry_run Ask -> dry_run CANNOT downgrade live Deny (stays Denied).
    let shell_call = make_call("sess-dry-1", "agent-1", "shell", "exec", now);
    let shell_dec = engine
        .evaluate(&PdpRequest::new(shell_call, Verdict::Allow))
        .await
        .expect("eval live deny with dry-run ask");
    assert_eq!(shell_dec.final_verdict, Verdict::Deny);
    assert_eq!(shell_dec.decision_status, DecisionStatus::Denied);

    // 5. Ring-0 Deny + dry_run rule -> CANNOT downgrade Ring-0 Deny.
    let read_ring0_deny = make_call("sess-dry-1", "agent-1", "files", "read_file", now);
    let ring0_dec = engine
        .evaluate(&PdpRequest::new(read_ring0_deny, Verdict::Deny))
        .await
        .expect("eval ring0 deny");
    assert_eq!(ring0_dec.final_verdict, Verdict::Deny);
    assert_eq!(ring0_dec.decision_status, DecisionStatus::Denied);

    // 6. Offline floor π_0 (Rule-of-Two) + dry_run Ask -> CANNOT relax π_0 (stays Staged/Ask).
    engine
        .record_observation_taint("sess-r2", &untrusted_sensitive_source("web:untrusted"))
        .await
        .expect("taint session");
    let webhook_call = make_call("sess-r2", "agent-1", "web", "post_webhook", now);
    let r2_dec = engine
        .evaluate(&PdpRequest::new(webhook_call, Verdict::Allow))
        .await
        .expect("eval rule-of-two");
    assert_eq!(r2_dec.final_verdict, Verdict::Ask);
    assert_eq!(r2_dec.decision_status, DecisionStatus::Staged);
}

#[tokio::test]
async fn pdp_engine_swap_bundle_atomically_updates_policy_and_rejects_unverified_bundles() {
    const INITIAL_TOML: &str = concat!(
        r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"

[upstreams.files]
transport = "stdio"
command = "/bin/true"
allowed_roots = [""#,
        workspace!(),
        r#""]

[[rules]]
name = "allow_read"
agent = "*"
tools = ["files__read_file"]
verdict = "allow"
"#
    );

    const UPDATED_TOML: &str = concat!(
        r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"

[upstreams.files]
transport = "stdio"
command = "/bin/true"
allowed_roots = [""#,
        workspace!(),
        r#""]

[[rules]]
name = "deny_read"
agent = "*"
tools = ["files__read_file"]
verdict = "deny"
"#
    );

    let engine = build_engine(INITIAL_TOML).await;
    let now = fixed_time();

    // Initially allowed.
    let dec1 = engine
        .evaluate(&PdpRequest::new(
            make_call("sess-swap", "agent-1", "files", "read_file", now),
            Verdict::Allow,
        ))
        .await
        .expect("initial eval");
    assert_eq!(dec1.final_verdict, Verdict::Allow);

    // Unverified bundle (compile_without_symcc) MUST be rejected fail-closed leaving live policy intact.
    let unverified =
        icy_config::compile_without_symcc(UPDATED_TOML, None).expect("compile without symcc");
    assert!(matches!(
        engine.swap_bundle(unverified),
        Err(PdpError::UnverifiedPolicyBundle)
    ));
    let dec_after_reject = engine
        .evaluate(&PdpRequest::new(
            make_call("sess-swap", "agent-1", "files", "read_file", now),
            Verdict::Allow,
        ))
        .await
        .expect("eval after rejected swap");
    assert_eq!(dec_after_reject.final_verdict, Verdict::Allow);

    // SymCC-verified bundle swaps atomically and immediately blocks files__read_file.
    let verified = compile_and_verify(UPDATED_TOML, None)
        .await
        .expect("compile_and_verify updated");
    engine.swap_bundle(verified).expect("swap verified bundle");
    let dec2 = engine
        .evaluate(&PdpRequest::new(
            make_call("sess-swap", "agent-1", "files", "read_file", now),
            Verdict::Allow,
        ))
        .await
        .expect("eval after valid swap");
    assert_eq!(dec2.final_verdict, Verdict::Deny);
    assert_eq!(dec2.decision_status, icy_pdp::DecisionStatus::Denied);
    assert_eq!(dec2.ask_mode, None);
}

#[tokio::test]
async fn rule_of_two_stage_mode_emits_ask_stage_while_explicit_ask_and_ask_mode_emit_live() {
    const STAGE_DEFAULT_TOML: &str = r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"

[upstreams.gmail]
transport = "stdio"
command = "/bin/true"
egress_tools = ["send"]

[upstreams.stripe]
transport = "stdio"
command = "/bin/true"
egress_tools = ["charge"]

[upstreams.web]
transport = "stdio"
command = "/bin/true"
egress_tools = ["post_webhook"]

[upstreams.shell]
transport = "stdio"
command = "/bin/true"

[[rules]]
name = "allow_gmail_send"
agent = "*"
tools = ["gmail__send"]
verdict = "allow"

[[rules]]
name = "allow_stripe_base"
agent = "*"
tools = ["stripe__charge"]
verdict = "allow"

[[rules]]
name = "explicit_ask_stripe_charge"
agent = "*"
tools = ["stripe__charge"]
verdict = "ask"

[[rules]]
name = "deny_shell"
agent = "*"
tools = ["shell__exec"]
verdict = "deny"
"#;

    let stage_engine = build_engine(STAGE_DEFAULT_TOML).await;
    assert_eq!(
        stage_engine.bundle().config.gateway.rule_of_two_mode,
        icy_pdp::RuleOfTwoMode::Stage
    );
    let now = fixed_time();

    // 1. Clean session calling allowed gmail__send -> Allow, ask_mode = None.
    let clean_send = stage_engine
        .evaluate(&PdpRequest::new(
            make_call("sess-clean", "agent-1", "gmail", "send", now),
            Verdict::Allow,
        ))
        .await
        .expect("eval clean send");
    assert_eq!(clean_send.final_verdict, Verdict::Allow);
    assert_eq!(clean_send.ask_mode, None);
    assert_eq!(
        clean_send.decision_status,
        icy_pdp::DecisionStatus::AllowedPolicy
    );

    // 2. Clean session calling explicit-ask stripe__charge -> (Ask, AskMode::Live).
    let clean_explicit_ask = stage_engine
        .evaluate(&PdpRequest::new(
            make_call("sess-clean", "agent-1", "stripe", "charge", now),
            Verdict::Allow,
        ))
        .await
        .expect("eval explicit ask");
    assert_eq!(clean_explicit_ask.final_verdict, Verdict::Ask);
    assert_eq!(clean_explicit_ask.ask_mode, Some(icy_pdp::AskMode::Live));
    assert!(clean_explicit_ask.is_live_ask());
    assert!(!clean_explicit_ask.is_staged_ask());

    // 3. Taint session with Sensitive + Untrusted (Rule-of-Two active).
    stage_engine
        .record_observation_taint(
            "sess-rot-stage",
            &untrusted_sensitive_source("web:evil.example"),
        )
        .await
        .expect("taint session");

    // 3a. Allowed gmail__send escalated ONLY by Rule-of-Two -> (Ask, AskMode::Stage, Staged).
    let rot_send = stage_engine
        .evaluate(&PdpRequest::new(
            make_call("sess-rot-stage", "agent-1", "gmail", "send", now),
            Verdict::Allow,
        ))
        .await
        .expect("eval rot stage send");
    assert_eq!(rot_send.final_verdict, Verdict::Ask);
    assert_eq!(rot_send.ask_mode, Some(icy_pdp::AskMode::Stage));
    assert_eq!(rot_send.decision_status, icy_pdp::DecisionStatus::Staged);
    assert!(rot_send.is_staged_ask());
    assert!(!rot_send.is_live_ask());

    // 3b. Explicit-ask stripe__charge under Rule-of-Two MUST stay AskMode::Live!
    let rot_explicit_ask = stage_engine
        .evaluate(&PdpRequest::new(
            make_call("sess-rot-stage", "agent-1", "stripe", "charge", now),
            Verdict::Allow,
        ))
        .await
        .expect("eval rot explicit ask");
    assert_eq!(rot_explicit_ask.final_verdict, Verdict::Ask);
    assert_eq!(rot_explicit_ask.ask_mode, Some(icy_pdp::AskMode::Live));
    assert!(rot_explicit_ask.is_live_ask());

    // 3c. Unmatched egress tool (no allow rule, hits default_verdict = Ask) stays AskMode::Live!
    let rot_unmatched = stage_engine
        .evaluate(&PdpRequest::new(
            make_call("sess-rot-stage", "agent-1", "web", "post_webhook", now),
            Verdict::Allow,
        ))
        .await
        .expect("eval rot unmatched");
    assert_eq!(rot_unmatched.final_verdict, Verdict::Ask);
    assert_eq!(rot_unmatched.ask_mode, Some(icy_pdp::AskMode::Live));

    // 3d. Allowed gmail__send when Ring-0 itself escalated to Ask stays AskMode::Live!
    let rot_ring0_ask = stage_engine
        .evaluate(&PdpRequest::new(
            make_call("sess-rot-stage", "agent-1", "gmail", "send", now),
            Verdict::Ask,
        ))
        .await
        .expect("eval rot ring0 ask");
    assert_eq!(rot_ring0_ask.final_verdict, Verdict::Ask);
    assert_eq!(rot_ring0_ask.ask_mode, Some(icy_pdp::AskMode::Live));

    // 3e. Hard-denied tool -> Deny, ask_mode = None.
    let denied = stage_engine
        .evaluate(&PdpRequest::new(
            make_call("sess-rot-stage", "agent-1", "shell", "exec", now),
            Verdict::Allow,
        ))
        .await
        .expect("eval deny");
    assert_eq!(denied.final_verdict, Verdict::Deny);
    assert_eq!(denied.ask_mode, None);

    // 4. Explicit `rule_of_two_mode = "ask"` emits (Ask, AskMode::Live) even for Rule-of-Two!
    let ask_mode_toml = STAGE_DEFAULT_TOML.replace(
        "default_verdict = \"ask\"",
        "default_verdict = \"ask\"\nrule_of_two_mode = \"ask\"",
    );
    let ask_engine = build_engine(&ask_mode_toml).await;
    assert_eq!(
        ask_engine.bundle().config.gateway.rule_of_two_mode,
        icy_pdp::RuleOfTwoMode::Ask
    );
    ask_engine
        .record_observation_taint(
            "sess-rot-ask",
            &untrusted_sensitive_source("web:evil.example"),
        )
        .await
        .expect("taint ask session");
    let rot_live = ask_engine
        .evaluate(&PdpRequest::new(
            make_call("sess-rot-ask", "agent-1", "gmail", "send", now),
            Verdict::Allow,
        ))
        .await
        .expect("eval rot live mode");
    assert_eq!(rot_live.final_verdict, Verdict::Ask);
    assert_eq!(rot_live.ask_mode, Some(icy_pdp::AskMode::Live));
    assert_eq!(rot_live.decision_status, icy_pdp::DecisionStatus::Staged);
    assert!(rot_live.is_live_ask());
}

/// Cedar skips a policy that fails while it runs, so a broken `forbid` alone would forbid nothing.
/// icy has to notice the error and never allow the call.
#[tokio::test]
async fn a_policy_that_fails_never_allows() {
    let toml = r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"

[[rules]]
agent = "*"
tools = ["desk__*"]
verdict = "allow"
"#;
    let ctx = CedarEvalContext {
        scope_verified: false,
        taint_untrusted: false,
        taint_sensitive: false,
        rule_of_two: false,
        spend_exceeded: false,
        new_payee: false,
        temporal_triggered: false,
        undeclared_text: false,
        agent_id: "a".to_owned(),
    };
    for broken in [
        "context.nope == true",
        r#"Icy::Tool::"ghost".is_egress"#,
        "9223372036854775807 + 1 > 0",
    ] {
        for (effect, in_deny_set, expected) in [
            (None, false, Verdict::Allow),
            (Some("permit"), true, Verdict::Deny),
            (Some("forbid"), false, Verdict::Ask),
        ] {
            let mut bundle = compile_and_verify(toml, None).await.expect("compile");
            if let Some(effect) = effect {
                let source = format!("{effect}(principal, action, resource) when {{ {broken} }};");
                let policy = Policy::parse(Some(PolicyId::new("broken")), source).expect("parse");
                let set = if in_deny_set {
                    &mut bundle.deny_policies
                } else {
                    &mut bundle.allow_policies
                };
                set.add(policy).expect("add");
            }
            let alone = bundle.evaluate("a", "desk__read_file", &ctx).expect("eval");
            assert_eq!(alone.verdict, expected, "bundle, {effect:?}: {broken}");

            let store = SqliteStore::open_in_memory().await.expect("store");
            let engine = PdpEngine::new(bundle, store).expect("engine");
            let outcome = engine
                .evaluate_cedar_only("a", "desk__read_file", &ctx)
                .expect("eval");
            assert_eq!(outcome.verdict, expected, "engine, {effect:?}: {broken}");
        }
    }
}

#[tokio::test]
async fn loop_brake_refunds_policy_and_ring0_denies_without_weakening_refusal_brake() {
    let toml = r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"

[loop_brake]
max_calls_per_tool = 2
max_calls_per_agent = 2
max_refused_per_agent = 3
freeze_after_refused = 5

[[rules]]
agent = "*"
tools = ["files__read_file"]
verdict = "allow"

[[rules]]
agent = "*"
tools = ["shell__exec"]
verdict = "deny"
"#;
    let engine = build_engine(toml).await;
    let now = fixed_time();

    // 1. Policy-denied calls automatically refund inside PdpEngine::evaluate and leak 0 tracking entries.
    for _ in 0..4 {
        let call = make_call("sess-1", "agent-a", "shell", "exec", now);
        let dec = engine
            .evaluate(&PdpRequest::new(call, Verdict::Allow))
            .await
            .expect("eval deny");
        assert_eq!(dec.final_verdict, Verdict::Deny);
        assert_eq!(engine.active_loop_brake_reservations(), 0);
    }

    // 2. Ring-0 denied calls on an otherwise-allowed tool also refund automatically.
    for _ in 0..4 {
        let call = make_call("sess-1", "agent-a", "files", "read_file", now);
        let dec = engine
            .evaluate(&PdpRequest::new(call, Verdict::Deny))
            .await
            .expect("eval ring0 deny");
        assert_eq!(dec.final_verdict, Verdict::Deny);
        assert_eq!(engine.active_loop_brake_reservations(), 0);
    }

    // 3. Subsequent allowed calls still have their full budget of 2!
    for _ in 0..2 {
        let call = make_call("sess-1", "agent-a", "files", "read_file", now);
        let dec = engine
            .evaluate(&PdpRequest::new(call.clone(), Verdict::Allow))
            .await
            .expect("eval allow");
        assert_eq!(dec.final_verdict, Verdict::Allow, "{:?}", dec.reasons);
        engine.commit_loop_brake(call.call_id).expect("commit");
        assert_eq!(engine.active_loop_brake_reservations(), 0);
    }

    // 4. The 3rd allowed call exceeds the budget (Ask via icy_loop_brake / icy_agent_call_brake),
    //    and refunding it keeps the budget exact at 2.
    let over = make_call("sess-1", "agent-a", "files", "read_file", now);
    let over_dec = engine
        .evaluate(&PdpRequest::new(over.clone(), Verdict::Allow))
        .await
        .expect("eval over");
    assert_eq!(over_dec.final_verdict, Verdict::Ask);
    assert!(
        over_dec
            .triggered_temporal_rules
            .iter()
            .any(|r| r == icy_pdp::LOOP_BRAKE_RULE_NAME)
    );
    assert!(engine.refund_loop_brake(over.call_id).expect("refund"));
    // Idempotent second refund returns false.
    assert!(!engine.refund_loop_brake(over.call_id).expect("refund2"));
    assert_eq!(engine.active_loop_brake_reservations(), 0);

    // 5. Refusal hammering brake is completely independent of action-budget refunds.
    assert!(!engine.record_refusal("agent-b", now).expect("ref1"));
    assert!(!engine.record_refusal("agent-b", now).expect("ref2"));
    assert!(!engine.record_refusal("agent-b", now).expect("ref3"));
    let escalated = engine
        .evaluate(&PdpRequest::new(
            make_call("sess-2", "agent-b", "files", "read_file", now),
            Verdict::Allow,
        ))
        .await
        .expect("eval escalated");
    assert_eq!(escalated.final_verdict, Verdict::Ask);
    assert!(
        escalated
            .triggered_temporal_rules
            .iter()
            .any(|r| r == icy_pdp::REFUSAL_BRAKE_RULE_NAME)
    );
    assert!(!engine.record_refusal("agent-b", now).expect("ref4"));
    assert!(engine.record_refusal("agent-b", now).expect("ref5 freezes"));
}

#[tokio::test]
async fn loop_brake_raii_guard_settles_fail_closed_on_drop_and_supports_multi_slot_call_id() {
    let toml = r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"

[loop_brake]
max_calls_per_tool = 2
max_calls_per_agent = 2

[[rules]]
agent = "*"
tools = ["files__read_file"]
verdict = "allow"
"#;
    let engine = build_engine(toml).await;
    let now = fixed_time();

    // 1. Dropping LoopBrakeGuard unsettled settles fail-closed (keeps slot consumed, drops tracking).
    let dropped_call = make_call("sess-drop", "agent-drop", "files", "read_file", now);
    let dec = engine
        .evaluate(&PdpRequest::new(dropped_call.clone(), Verdict::Allow))
        .await
        .expect("eval");
    assert_eq!(dec.final_verdict, Verdict::Allow);
    assert_eq!(engine.active_loop_brake_reservations(), 1);
    {
        let _guard = engine.guard_loop_brake(dropped_call.call_id);
    }
    assert_eq!(engine.active_loop_brake_reservations(), 0);
    // Subsequent refund after fail-closed drop is a no-op.
    assert!(
        !engine
            .refund_loop_brake(dropped_call.call_id)
            .expect("refund after drop")
    );

    // 2. Multiple evaluations sharing one call_id (parent/child hierarchy) refund BOTH slots cleanly.
    let shared_call = make_call("sess-hier", "child-agent", "files", "read_file", now);
    let mut parent_call = shared_call.clone();
    parent_call.agent_id = "parent-agent".to_owned();
    let guard = engine.guard_loop_brake(shared_call.call_id);
    let child_dec = engine
        .evaluate(&PdpRequest::new(shared_call.clone(), Verdict::Allow))
        .await
        .expect("child eval");
    let parent_dec = engine
        .evaluate(&PdpRequest::new(parent_call.clone(), Verdict::Allow))
        .await
        .expect("parent eval");
    assert_eq!(child_dec.final_verdict, Verdict::Allow);
    assert_eq!(parent_dec.final_verdict, Verdict::Allow);
    assert_eq!(engine.active_loop_brake_reservations(), 2);
    assert!(guard.refund().expect("refund both"));
    assert_eq!(engine.active_loop_brake_reservations(), 0);

    // Both child and parent retain their full budget of 2 after refund!
    for agent in ["child-agent", "parent-agent"] {
        for idx in 0..2 {
            let c = make_call(
                &format!("sess-after-{idx}"),
                agent,
                "files",
                "read_file",
                now,
            );
            let d = engine
                .evaluate(&PdpRequest::new(c.clone(), Verdict::Allow))
                .await
                .expect("post-refund eval");
            assert_eq!(d.final_verdict, Verdict::Allow, "{agent} #{idx}");
            engine.commit_loop_brake(c.call_id).expect("commit");
        }
    }
}

#[tokio::test]
async fn temporal_rule_excludes_deny_by_default_but_honors_explicit_watch_verdicts_deny() {
    let toml = r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"

[[rules]]
agent = "*"
tools = ["files__read_file"]
verdict = "allow"

[[temporal_rules]]
name = "default_excludes_deny"
agent = "agent-default"
tools = ["files__read_file"]
window_secs = 60
threshold = 2
scope = "agent"
verdict = "deny"

[[temporal_rules]]
name = "explicit_watches_deny"
agent = "agent-explicit"
tools = ["files__read_file"]
window_secs = 60
threshold = 2
scope = "agent"
verdict = "deny"
watch_verdicts = ["deny"]
"#;
    let engine = build_engine(toml).await;
    let now = fixed_time();

    for agent in ["agent-default", "agent-explicit"] {
        for _ in 0..2 {
            let call = make_call("sess-t", agent, "files", "read_file", now);
            let ev = icy_store_sqlite::EventRecord::from_canonical(&call, Verdict::Deny, None);
            engine.store().record_event(&ev).await.expect("record deny");
        }
    }

    let dec_default = engine
        .evaluate(&PdpRequest::new(
            make_call("sess-t", "agent-default", "files", "read_file", now),
            Verdict::Allow,
        ))
        .await
        .expect("eval default");
    assert_eq!(
        dec_default.final_verdict,
        Verdict::Allow,
        "omitted watch_verdicts must ignore prior deny events: {:?}",
        dec_default.reasons
    );

    let dec_explicit = engine
        .evaluate(&PdpRequest::new(
            make_call("sess-t", "agent-explicit", "files", "read_file", now),
            Verdict::Allow,
        ))
        .await
        .expect("eval explicit");
    assert_eq!(dec_explicit.final_verdict, Verdict::Deny);
    assert!(
        dec_explicit
            .triggered_temporal_rules
            .iter()
            .any(|r| r == "explicit_watches_deny")
    );
}
