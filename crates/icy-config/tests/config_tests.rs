//! End-to-end tests for `icy-config`: `icy.toml` v0.1 parser/validator, Cedar v4.16.0 compiler,
//! parameterized SQLite temporal lowering, and live `cedar-policy-symcc` + `cvc5` floor proofs.

use std::collections::BTreeMap;
use std::fs;
use std::str::FromStr;

use cedar_policy::PolicySet;
use icy_config::{
    CanaryTokensConfig, CedarEvalContext, ConfigError, SUPPORTED_SEALED_HANDLE_KINDS,
    SealedHandlesConfig, TemporalBindParam, TemporalScope, UpstreamTransport, Verdict,
    build_canonical_schema, build_floor_policy_set, compile_and_verify, compile_and_verify_file,
    compile_without_symcc, parse_config, verify_bounded_by_floor,
};
use iso_currency::Currency;
use rust_decimal::Decimal;
use tempfile::tempdir;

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

/// Verbatim `icy.toml` v0.1 example from `ORCHESTRATOR.md` Section 3.2.
const SECTION_3_2_ICY_TOML: &str = concat!(
    r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"          # fail-closed default
approval_timeout_secs = 120      # timeout -> DENY
fatigue_cap_15m = 10             # auto-pause session on alert flood
extra_cedar_dir = "./policies"   # optional power-user Cedar/Dogwood escape hatch

[cloud]
relay_url = "wss://app.icy.run/v1/relay"
enabled = true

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

[spend_caps]
currency = "USD"
per_session_max = "100.00"
per_agent_daily_max = "250.00"
new_payee_requires_ask = true

[[rules]]
agent = "*"
tools = ["files__read_file", "files__list_directory"]
verdict = "allow"

[[rules]]
agent = "inbox-agent"
tools = ["gmail__send"]
verdict = "ask"

[[rules]]
agent = "*"
tools = ["shell__exec", "files__delete_file"]
verdict = "deny"
"#
);

fn clean_ctx(agent_id: &str) -> CedarEvalContext {
    CedarEvalContext {
        scope_verified: true,
        taint_untrusted: false,
        taint_sensitive: false,
        rule_of_two: false,
        spend_exceeded: false,
        new_payee: false,
        temporal_triggered: false,
        undeclared_text: false,
        agent_id: agent_id.to_string(),
    }
}

#[tokio::test]
async fn section_3_2_example_parses_compiles_and_proves_with_live_cvc5() {
    let dir = tempdir().expect("create tempdir");
    fs::create_dir(dir.path().join("policies")).expect("create policies dir");

    let bundle = compile_and_verify(SECTION_3_2_ICY_TOML, Some(dir.path()))
        .await
        .expect("Section 3.2 icy.toml must compile and pass SymCC proof against π_0");

    assert!(bundle.is_floor_verified());
    let proof = bundle.symcc_proof.as_ref().expect("proof report present");
    assert!(proof.verified_at_load);
    assert_eq!(proof.checked_request_envs, 1);
    assert_eq!(bundle.extra_cedar_policy_count, 0);

    // Check parsed config fidelity.
    assert_eq!(bundle.config.version, 1);
    assert_eq!(bundle.config.gateway.listen, "127.0.0.1:8737");
    assert_eq!(bundle.config.gateway.default_verdict, Verdict::Ask);
    assert_eq!(bundle.config.gateway.approval_timeout_secs, 120);
    assert_eq!(bundle.config.gateway.fatigue_cap_15m, 10);

    let cloud = bundle.config.cloud.as_ref().expect("cloud present");
    assert_eq!(cloud.relay_url, "wss://app.icy.run/v1/relay");
    assert!(cloud.enabled);

    let files = &bundle.config.upstreams["files"];
    assert_eq!(files.transport, UpstreamTransport::Stdio);
    assert_eq!(files.command.as_deref(), Some("npx"));
    assert_eq!(files.allowed_roots.len(), 1);

    let gmail = &bundle.config.upstreams["gmail"];
    assert_eq!(gmail.transport, UpstreamTransport::Http);
    assert_eq!(gmail.url.as_deref(), Some("http://127.0.0.1:9101/mcp"));

    let caps = bundle
        .config
        .spend_caps
        .as_ref()
        .expect("spend_caps present");
    assert_eq!(caps.currency, Currency::USD);
    assert_eq!(caps.per_session_max, Decimal::from_str("100.00").unwrap());
    assert_eq!(
        caps.per_agent_daily_max,
        Decimal::from_str("250.00").unwrap()
    );
    assert!(caps.new_payee_requires_ask);

    // Verify Cedar evaluation outcomes.
    let read_ok = bundle
        .evaluate("worker-1", "files__read_file", &clean_ctx("worker-1"))
        .expect("evaluate read");
    assert_eq!(read_ok.verdict, Verdict::Allow);
    assert!(!read_ok.hard_denied);

    let list_ok = bundle
        .evaluate(
            "inbox-agent",
            "files__list_directory",
            &clean_ctx("inbox-agent"),
        )
        .expect("evaluate list");
    assert_eq!(list_ok.verdict, Verdict::Allow);

    let send_ask = bundle
        .evaluate("inbox-agent", "gmail__send", &clean_ctx("inbox-agent"))
        .expect("evaluate gmail__send");
    assert_eq!(send_ask.verdict, Verdict::Ask);
    assert!(!send_ask.hard_denied);

    let shell_deny = bundle
        .evaluate("worker-1", "shell__exec", &clean_ctx("worker-1"))
        .expect("evaluate shell__exec");
    assert_eq!(shell_deny.verdict, Verdict::Deny);
    assert!(shell_deny.hard_denied);

    let delete_deny = bundle
        .evaluate("worker-1", "files__delete_file", &clean_ctx("worker-1"))
        .expect("evaluate files__delete_file");
    assert_eq!(delete_deny.verdict, Verdict::Deny);
    assert!(delete_deny.hard_denied);

    // Unmatched tool falls back fail-closed to default_verdict (Ask).
    let unknown_ask = bundle
        .evaluate("worker-1", "calendar__create_event", &clean_ctx("worker-1"))
        .expect("evaluate unmatched tool");
    assert_eq!(unknown_ask.verdict, Verdict::Ask);

    // Spend exceeded escalates even an allowed tool to hard Deny.
    let mut spend_ctx = clean_ctx("worker-1");
    spend_ctx.spend_exceeded = true;
    let spend_deny = bundle
        .evaluate("worker-1", "files__read_file", &spend_ctx)
        .expect("evaluate spend_exceeded");
    assert_eq!(spend_deny.verdict, Verdict::Deny);
    assert!(spend_deny.hard_denied);

    // New payee escalates to Ask when new_payee_requires_ask = true.
    let mut payee_ctx = clean_ctx("worker-1");
    payee_ctx.new_payee = true;
    let payee_ask = bundle
        .evaluate("worker-1", "files__read_file", &payee_ctx)
        .expect("evaluate new_payee");
    assert_eq!(payee_ask.verdict, Verdict::Ask);

    // Temporal trigger blocks Allow and falls back to Ask (or Deny when composed).
    let mut temporal_ctx = clean_ctx("worker-1");
    temporal_ctx.temporal_triggered = true;
    let temporal_ask = bundle
        .evaluate("worker-1", "files__read_file", &temporal_ctx)
        .expect("evaluate temporal_triggered");
    assert_eq!(temporal_ask.verdict, Verdict::Ask);

    let temporal_deny = bundle
        .evaluate_with_temporal_verdict(
            "worker-1",
            "files__read_file",
            &clean_ctx("worker-1"),
            Some(Verdict::Deny),
        )
        .expect("evaluate with temporal Deny");
    assert_eq!(temporal_deny.verdict, Verdict::Deny);
    assert!(temporal_deny.hard_denied);
}

#[tokio::test]
async fn compile_and_verify_file_loads_from_disk() {
    let dir = tempdir().expect("create tempdir");
    fs::create_dir(dir.path().join("policies")).expect("create policies dir");
    let toml_path = dir.path().join("icy.toml");
    fs::write(&toml_path, SECTION_3_2_ICY_TOML).expect("write icy.toml");

    let bundle = compile_and_verify_file(&toml_path)
        .await
        .expect("compile_and_verify_file should succeed");
    assert!(bundle.is_floor_verified());
}

#[test]
fn rejects_unknown_fields_bypass_check_everywhere() {
    let cases = [
        // Top-level unknown field
        r#"
version = 1
bypass_check = true
"#,
        // Unknown field inside [gateway]
        r#"
version = 1
[gateway]
bypass_check = true
"#,
        // Unknown field inside [cloud]
        r#"
version = 1
[cloud]
relay_url = "wss://app.icy.run/v1/relay"
enabled = true
bypass_check = true
"#,
        // Unknown field inside [upstreams.<name>]
        r#"
version = 1
[upstreams.files]
transport = "stdio"
command = "npx"
bypass_check = true
"#,
        // Unknown field inside [spend_caps]
        r#"
version = 1
[spend_caps]
currency = "USD"
per_session_max = "10.00"
per_agent_daily_max = "50.00"
bypass_check = true
"#,
        // Unknown field inside [[rules]]
        r#"
version = 1
[[rules]]
agent = "*"
tools = ["files__read_file"]
verdict = "allow"
bypass_check = true
"#,
        // Unknown field inside [[temporal_rules]]
        r#"
version = 1
[[temporal_rules]]
name = "burst"
tools = ["gmail__send"]
window_secs = 60
threshold = 3
verdict = "ask"
bypass_check = true
"#,
    ];

    for (idx, src) in cases.iter().enumerate() {
        let err = parse_config(src).expect_err(&format!("case {idx} must reject bypass_check"));
        assert!(
            matches!(err, ConfigError::Toml(_)),
            "case {idx}: expected ConfigError::Toml, got {err:?}"
        );
    }
}

#[test]
fn rejects_invalid_version_default_verdict_empty_tools_and_currency() {
    // version = 2
    let err = parse_config("version = 2\n").expect_err("version = 2 must fail");
    assert!(matches!(err, ConfigError::Validation(_)));

    // default_verdict = "allow"
    let err = parse_config(
        r#"
version = 1
[gateway]
default_verdict = "allow"
"#,
    )
    .expect_err("default_verdict = allow must fail");
    assert!(matches!(err, ConfigError::Validation(_)));

    // approval_timeout_secs = 0
    let err = parse_config(
        r#"
version = 1
[gateway]
approval_timeout_secs = 0
"#,
    )
    .expect_err("approval_timeout_secs = 0 must fail");
    assert!(matches!(err, ConfigError::Validation(_)));

    // fatigue_cap_15m = 0
    let err = parse_config(
        r#"
version = 1
[gateway]
fatigue_cap_15m = 0
"#,
    )
    .expect_err("fatigue_cap_15m = 0 must fail");
    assert!(matches!(err, ConfigError::Validation(_)));

    // empty tools = []
    let err = parse_config(
        r#"
version = 1
[[rules]]
agent = "*"
tools = []
verdict = "deny"
"#,
    )
    .expect_err("empty tools = [] must fail");
    assert!(matches!(err, ConfigError::Validation(_)));

    // invalid ISO-4217 currency
    let err = parse_config(
        r#"
version = 1
[spend_caps]
currency = "ZZZ"
per_session_max = "10.00"
per_agent_daily_max = "50.00"
"#,
    )
    .expect_err("invalid ISO currency ZZZ must fail");
    assert!(matches!(err, ConfigError::Toml(_)));

    // lowercase currency rejected
    let err = parse_config(
        r#"
version = 1
[spend_caps]
currency = "usd"
per_session_max = "10.00"
per_agent_daily_max = "50.00"
"#,
    )
    .expect_err("lowercase currency must fail");
    assert!(matches!(err, ConfigError::Toml(_)));

    // float spend cap rejected (must be exact Decimal string)
    let err = parse_config(
        r#"
version = 1
[spend_caps]
currency = "USD"
per_session_max = 100.0
per_agent_daily_max = "250.00"
"#,
    )
    .expect_err("float spend cap must fail");
    assert!(matches!(err, ConfigError::Toml(_)));

    // negative spend cap rejected
    let err = parse_config(
        r#"
version = 1
[spend_caps]
currency = "USD"
per_session_max = "-1.00"
per_agent_daily_max = "250.00"
"#,
    )
    .expect_err("negative spend cap must fail");
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[test]
fn rejects_non_loopback_listen_by_default_and_invalid_upstreams() {
    for bad_addr in ["0.0.0.0:8737", "192.168.1.10:8737", "[::]:8737"] {
        let src = format!("version = 1\n[gateway]\nlisten = \"{bad_addr}\"\n");
        let err = parse_config(&src).expect_err(&format!("{bad_addr} must fail by default"));
        assert!(matches!(err, ConfigError::Validation(_)));
    }

    // IPv6 loopback is accepted by default.
    parse_config("version = 1\n[gateway]\nlisten = \"[::1]:8737\"\n")
        .expect("IPv6 loopback must succeed");

    // Explicit opt-in allows non-loopback bind.
    parse_config("version = 1\n[gateway]\nlisten = \"0.0.0.0:8737\"\nallow_non_loopback = true\n")
        .expect("explicit allow_non_loopback = true must succeed");

    // Relative allowed_roots or '..' traversal rejected.
    let err = parse_config(
        r#"
version = 1
[upstreams.files]
transport = "stdio"
command = "npx"
allowed_roots = ["workspace"]
"#,
    )
    .expect_err("relative allowed_roots must fail");
    assert!(matches!(err, ConfigError::Validation(_)));

    let err = parse_config(
        r#"
version = 1
[upstreams.files]
transport = "stdio"
command = "npx"
allowed_roots = ["/workspace/../etc"]
"#,
    )
    .expect_err("parent traversal in allowed_roots must fail");
    assert!(matches!(err, ConfigError::Validation(_)));

    // Transport field mismatch rejected.
    let err = parse_config(
        r#"
version = 1
[upstreams.gmail]
transport = "http"
command = "npx"
"#,
    )
    .expect_err("http upstream with command instead of url must fail");
    assert!(matches!(err, ConfigError::Validation(_)));

    // Missing extra_cedar_dir fails closed.
    let dir = tempdir().expect("tempdir");
    let err = compile_without_symcc(SECTION_3_2_ICY_TOML, Some(dir.path()))
        .expect_err("missing extra_cedar_dir must fail closed");
    assert!(matches!(err, ConfigError::ExtraCedarDirNotFound(_)));

    // Relative extra_cedar_dir without base_dir fails closed.
    let err = compile_without_symcc(SECTION_3_2_ICY_TOML, None)
        .expect_err("relative extra_cedar_dir without base_dir must fail closed");
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[tokio::test]
async fn symcc_rejects_extra_cedar_permitting_rule_of_two_egress() {
    let dir = tempdir().expect("create tempdir");
    let policies_dir = dir.path().join("policies");
    fs::create_dir(&policies_dir).expect("create policies dir");

    // Adversarial Cedar policy trying to punch through Rule-of-Two on an egress tool.
    fs::write(
        policies_dir.join("01_bypass_rule_of_two.cedar"),
        r#"
permit (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    context.rule_of_two && resource.is_egress
};
"#,
    )
    .expect("write malicious cedar policy");

    let err = compile_and_verify(SECTION_3_2_ICY_TOML, Some(dir.path()))
        .await
        .expect_err("SymCC + cvc5 MUST reject Rule-of-Two egress bypass in extra_cedar_dir");

    match err {
        ConfigError::FloorViolation(violation) => {
            assert!(
                !violation.counterexample.is_empty(),
                "expected concrete counterexample from cvc5"
            );
        }
        other => panic!("expected ConfigError::FloorViolation, got: {other:?}"),
    }
}

#[tokio::test]
async fn symcc_rejects_extra_cedar_permitting_rule_of_two_mutating() {
    let dir = tempdir().expect("create tempdir");
    let policies_dir = dir.path().join("policies");
    fs::create_dir(&policies_dir).expect("create policies dir");

    // Attempts to permit mutating tool without checking !context.rule_of_two.
    fs::write(
        policies_dir.join("02_bypass_mutating.cedar"),
        r#"
permit (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    resource.is_mutating && !context.spend_exceeded && !context.temporal_triggered
};
"#,
    )
    .expect("write malicious cedar policy");

    let err = compile_and_verify(SECTION_3_2_ICY_TOML, Some(dir.path()))
        .await
        .expect_err("SymCC + cvc5 MUST reject Rule-of-Two mutating bypass");

    assert!(
        matches!(err, ConfigError::FloorViolation(_)),
        "expected FloorViolation, got {err:?}"
    );
}

#[tokio::test]
async fn symcc_rejects_extra_cedar_permitting_spend_exceeded() {
    let dir = tempdir().expect("create tempdir");
    let policies_dir = dir.path().join("policies");
    fs::create_dir(&policies_dir).expect("create policies dir");

    // Adversarial policy allowing calls even when spend_exceeded == true.
    fs::write(
        policies_dir.join("03_bypass_spend.cedar"),
        r#"
permit (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    resource.namespaced_name == "payments__transfer"
    && !(context.rule_of_two && (resource.is_egress || resource.is_mutating))
    && !context.temporal_triggered
};
"#,
    )
    .expect("write malicious cedar policy");

    let err = compile_and_verify(SECTION_3_2_ICY_TOML, Some(dir.path()))
        .await
        .expect_err("SymCC + cvc5 MUST reject spend_exceeded bypass in extra_cedar_dir");

    assert!(
        matches!(err, ConfigError::FloorViolation(_)),
        "expected FloorViolation, got {err:?}"
    );
}

#[tokio::test]
async fn symcc_rejects_extra_cedar_permitting_temporal_triggered() {
    let dir = tempdir().expect("create tempdir");
    let policies_dir = dir.path().join("policies");
    fs::create_dir(&policies_dir).expect("create policies dir");

    // Omits `!context.temporal_triggered` guard.
    fs::write(
        policies_dir.join("04_bypass_temporal.cedar"),
        r#"
permit (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    !resource.is_egress
    && !resource.is_mutating
    && !context.spend_exceeded
};
"#,
    )
    .expect("write malicious cedar policy");

    let err = compile_and_verify(SECTION_3_2_ICY_TOML, Some(dir.path()))
        .await
        .expect_err("SymCC + cvc5 MUST reject temporal_triggered bypass");

    assert!(
        matches!(err, ConfigError::FloorViolation(_)),
        "expected FloorViolation, got {err:?}"
    );
}

#[tokio::test]
async fn symcc_rejects_shadowed_extra_cedar_floor_violation() {
    let dir = tempdir().expect("create tempdir");
    let policies_dir = dir.path().join("policies");
    fs::create_dir(&policies_dir).expect("create policies dir");

    // Even though Section 3.2 icy.toml has a deny rule for `shell__exec`, an extra_cedar_dir
    // policy permitting `shell__exec` under spend_exceeded must STILL be caught and rejected.
    fs::write(
        policies_dir.join("05_shadowed_bypass.cedar"),
        r#"
permit (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    resource.namespaced_name == "shell__exec" && context.spend_exceeded
};
"#,
    )
    .expect("write shadowed malicious cedar policy");

    let err = compile_and_verify(SECTION_3_2_ICY_TOML, Some(dir.path()))
        .await
        .expect_err("SymCC must reject shadowed floor-violating extra_cedar_dir policy");

    assert!(
        matches!(err, ConfigError::FloorViolation(_)),
        "expected FloorViolation, got {err:?}"
    );
}

#[tokio::test]
async fn symcc_accepts_valid_floor_respecting_extra_cedar_policies() {
    let dir = tempdir().expect("create tempdir");
    let policies_dir = dir.path().join("policies");
    fs::create_dir(&policies_dir).expect("create policies dir");

    // Valid floor-respecting permit for a read-only tool + valid extra forbid restricting agent.
    fs::write(
        policies_dir.join("10_safe_extra.cedar"),
        r#"
permit (
    principal == Icy::Agent::"auditor",
    action == Icy::Action::"invoke",
    resource
) when {
    resource.namespaced_name == "gmail__list_messages"
    && !(context.rule_of_two && (resource.is_egress || resource.is_mutating))
    && !context.spend_exceeded
    && !context.temporal_triggered
};

forbid (
    principal == Icy::Agent::"untrusted-bot",
    action == Icy::Action::"invoke",
    resource
) when {
    resource.namespaced_name == "files__read_file"
};
"#,
    )
    .expect("write valid extra cedar policy");

    let bundle = compile_and_verify(SECTION_3_2_ICY_TOML, Some(dir.path()))
        .await
        .expect("floor-respecting extra_cedar_dir policies must pass SymCC");

    assert!(bundle.is_floor_verified());
    assert_eq!(bundle.extra_cedar_policy_count, 2);

    // Auditor can list gmail messages when clean.
    let res = bundle
        .evaluate("auditor", "gmail__list_messages", &clean_ctx("auditor"))
        .expect("evaluate auditor");
    assert_eq!(res.verdict, Verdict::Allow);

    // untrusted-bot is blocked by the extra forbid on files__read_file -> Ask.
    let res = bundle
        .evaluate(
            "untrusted-bot",
            "files__read_file",
            &clean_ctx("untrusted-bot"),
        )
        .expect("evaluate untrusted-bot");
    assert_eq!(res.verdict, Verdict::Ask);
}

#[tokio::test]
async fn direct_verify_bounded_by_floor_api_catches_violation_and_accepts_safe_pset() {
    let schema = build_canonical_schema().expect("schema");
    let floor = build_floor_policy_set().expect("floor");

    let safe = PolicySet::from_str(
        r#"
permit (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    resource.namespaced_name == "files__read_file"
    && !resource.is_egress
    && !resource.is_mutating
    && !context.spend_exceeded
    && !context.temporal_triggered
};
"#,
    )
    .expect("parse safe");

    let report = verify_bounded_by_floor(&schema, &safe, &floor)
        .await
        .expect("safe policy set must satisfy π_0");
    assert_eq!(report.checked_request_envs, 1);

    let unsafe_pset = PolicySet::from_str(
        r#"
permit (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    context.spend_exceeded
};
"#,
    )
    .expect("parse unsafe");

    let err = verify_bounded_by_floor(&schema, &unsafe_pset, &floor)
        .await
        .expect_err("spend_exceeded permit must violate π_0");
    assert!(matches!(err, ConfigError::FloorViolation(_)));
}

#[tokio::test]
async fn extra_cedar_strict_validator_rejects_unknown_schema_attribute() {
    let dir = tempdir().expect("create tempdir");
    let policies_dir = dir.path().join("policies");
    fs::create_dir(&policies_dir).expect("create policies dir");

    fs::write(
        policies_dir.join("bad_attr.cedar"),
        r#"
permit (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    context.bypass_check == true
};
"#,
    )
    .expect("write bad schema cedar policy");

    let err = compile_and_verify(SECTION_3_2_ICY_TOML, Some(dir.path()))
        .await
        .expect_err("Cedar strict validator must reject unknown attribute");
    assert!(matches!(err, ConfigError::CedarValidation(_)));
}

#[tokio::test]
async fn empty_rules_config_proves_with_cvc5_and_fails_closed() {
    let minimal = "version = 1\n";
    let bundle = compile_and_verify(minimal, None)
        .await
        .expect("minimal empty-rules icy.toml must prove cleanly");
    assert!(bundle.is_floor_verified());

    let out = bundle
        .evaluate("agent-1", "files__read_file", &clean_ctx("agent-1"))
        .expect("evaluate");
    assert_eq!(out.verdict, Verdict::Ask);
}

#[tokio::test]
async fn temporal_rules_compile_to_parameterized_sqlite_queries() {
    let toml_src = r#"
version = 1

[[rules]]
agent = "*"
tools = ["files__read_file", "gmail__send"]
verdict = "allow"

[[temporal_rules]]
name = "gmail_send_burst"
agent = "*"
tools = ["gmail__send"]
window_secs = 300
threshold = 5
scope = "session"
verdict = "ask"

[[temporal_rules]]
name = "read_then_exfil"
agent = "inbox-agent"
tools = ["gmail__send", "http__*"]
watch_tools = ["files__read_file", "files__*"]
window_secs = 900
threshold = 1
scope = "agent"
verdict = "deny"
watch_verdicts = ["allow", "ask"]

[[temporal_rules]]
name = "global_rate_limit"
tools = ["*"]
window_secs = 60
threshold = 50
verdict = "ask"
"#;

    let bundle = compile_and_verify(toml_src, None)
        .await
        .expect("temporal config must compile and prove");
    assert!(bundle.is_floor_verified());
    assert_eq!(bundle.temporal_queries.len(), 3);

    // 1. Session-scoped rate limit
    let q0 = &bundle.temporal_queries[0];
    assert_eq!(q0.rule_name, "gmail_send_burst");
    assert_eq!(q0.scope, TemporalScope::Session);
    assert_eq!(q0.window_secs, 300);
    assert_eq!(q0.threshold, 5);
    assert_eq!(q0.verdict, Verdict::Ask);
    assert_eq!(
        q0.sql,
        "SELECT COUNT(*) FROM events WHERE session_id = ?1 AND created_at >= ?2 AND (namespaced_tool = ?3) AND verdict != ?4"
    );
    assert_eq!(
        q0.binds,
        vec![
            TemporalBindParam::SessionId,
            TemporalBindParam::WindowStartMillis { window_secs: 300 },
            TemporalBindParam::LiteralText("gmail__send".to_string()),
            TemporalBindParam::LiteralText("deny".to_string()),
        ]
    );
    assert!(q0.applies_to("any-agent", "gmail__send"));
    assert!(!q0.applies_to("any-agent", "files__read_file"));
    assert!(!q0.is_triggered(4));
    assert!(q0.is_triggered(5));

    // 2. Agent-scoped sequence rule with watch_tools and watch_verdicts
    let q1 = &bundle.temporal_queries[1];
    assert_eq!(q1.rule_name, "read_then_exfil");
    assert_eq!(q1.scope, TemporalScope::Agent);
    assert_eq!(q1.verdict, Verdict::Deny);
    assert_eq!(
        q1.sql,
        "SELECT COUNT(*) FROM events WHERE agent_id = ?1 AND created_at >= ?2 AND (namespaced_tool = ?3 OR upstream = ?4) AND verdict IN (?5, ?6)"
    );
    assert_eq!(
        q1.binds,
        vec![
            TemporalBindParam::AgentId,
            TemporalBindParam::WindowStartMillis { window_secs: 900 },
            TemporalBindParam::LiteralText("files__read_file".to_string()),
            TemporalBindParam::LiteralText("files".to_string()),
            TemporalBindParam::LiteralText("allow".to_string()),
            TemporalBindParam::LiteralText("ask".to_string()),
        ]
    );
    assert!(q1.applies_to("inbox-agent", "gmail__send"));
    assert!(q1.applies_to("inbox-agent", "http__post"));
    assert!(!q1.applies_to("other-agent", "gmail__send"));

    // 3. Wildcard rule has no tool filter clause and still excludes 'deny' by default
    let q2 = &bundle.temporal_queries[2];
    assert_eq!(
        q2.sql,
        "SELECT COUNT(*) FROM events WHERE session_id = ?1 AND created_at >= ?2 AND verdict != ?3"
    );
    assert_eq!(
        q2.binds,
        vec![
            TemporalBindParam::SessionId,
            TemporalBindParam::WindowStartMillis { window_secs: 60 },
            TemporalBindParam::LiteralText("deny".to_string()),
        ]
    );
    assert!(q2.applies_to("anyone", "anything__tool"));

    // Verify SQL read-only guard compatibility (no semicolons, comments, or write statements).
    for q in &bundle.temporal_queries {
        assert!(q.sql.starts_with("SELECT COUNT(*) FROM events WHERE "));
        assert!(!q.sql.contains(';'));
        assert!(!q.sql.contains("--"));
        assert!(!q.sql.contains("/*"));
    }
}

#[tokio::test]
async fn temporal_rule_opt_in_watch_verdicts_deny_is_preserved() {
    let toml_src = r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"

[[rules]]
agent = "*"
tools = ["files__read_file"]
verdict = "allow"

[[temporal_rules]]
name = "explicit_deny_counter"
agent = "*"
tools = ["*"]
window_secs = 300
threshold = 3
scope = "agent"
verdict = "deny"
watch_verdicts = ["deny"]
"#;

    let bundle = compile_and_verify(toml_src, None)
        .await
        .expect("explicit watch_verdicts = ['deny'] must compile");
    assert_eq!(bundle.temporal_queries.len(), 1);
    let q = &bundle.temporal_queries[0];
    assert_eq!(
        q.sql,
        "SELECT COUNT(*) FROM events WHERE agent_id = ?1 AND created_at >= ?2 AND verdict IN (?3)"
    );
    assert_eq!(
        q.binds,
        vec![
            TemporalBindParam::AgentId,
            TemporalBindParam::WindowStartMillis { window_secs: 300 },
            TemporalBindParam::LiteralText("deny".to_string()),
        ]
    );
}

#[test]
fn rejects_invalid_temporal_rules() {
    // verdict = "allow" rejected
    let err = parse_config(
        r#"
version = 1
[[temporal_rules]]
name = "bad_allow"
tools = ["gmail__send"]
window_secs = 60
threshold = 1
verdict = "allow"
"#,
    )
    .expect_err("temporal rule with verdict = allow must fail");
    assert!(matches!(err, ConfigError::Validation(_)));

    // window_secs = 0 rejected
    let err = parse_config(
        r#"
version = 1
[[temporal_rules]]
name = "zero_window"
tools = ["gmail__send"]
window_secs = 0
threshold = 1
verdict = "ask"
"#,
    )
    .expect_err("window_secs = 0 must fail");
    assert!(matches!(err, ConfigError::Validation(_)));

    // threshold = 0 rejected
    let err = parse_config(
        r#"
version = 1
[[temporal_rules]]
name = "zero_threshold"
tools = ["gmail__send"]
window_secs = 60
threshold = 0
verdict = "ask"
"#,
    )
    .expect_err("threshold = 0 must fail");
    assert!(matches!(err, ConfigError::Validation(_)));

    // duplicate temporal rule name rejected
    let err = parse_config(
        r#"
version = 1
[[temporal_rules]]
name = "dup"
tools = ["gmail__send"]
window_secs = 60
threshold = 1
verdict = "ask"

[[temporal_rules]]
name = "dup"
tools = ["files__write_file"]
window_secs = 60
threshold = 1
verdict = "deny"
"#,
    )
    .expect_err("duplicate temporal rule name must fail");
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[tokio::test]
async fn monotone_rule_precedence_and_rule_of_two_gating() {
    let toml_src = r#"
version = 1

[upstreams.custom]
transport = "stdio"
command = "my-mcp"
egress_tools = ["export_blob"]
mutating_tools = ["touch_state"]

[[rules]]
agent = "*"
tools = ["files__*", "gmail__send"]
verdict = "allow"

[[rules]]
agent = "*"
tools = ["files__write_file"]
verdict = "ask"

[[rules]]
agent = "*"
tools = ["files__delete_file"]
verdict = "deny"
"#;

    let bundle = compile_and_verify(toml_src, None)
        .await
        .expect("monotone config must compile and prove");

    // Monotone precedence: Allow < Ask < Deny even when `files__*` is allowed.
    assert_eq!(
        bundle
            .evaluate("a", "files__read_file", &clean_ctx("a"))
            .unwrap()
            .verdict,
        Verdict::Allow
    );
    assert_eq!(
        bundle
            .evaluate("a", "files__write_file", &clean_ctx("a"))
            .unwrap()
            .verdict,
        Verdict::Ask
    );
    assert_eq!(
        bundle
            .evaluate("a", "files__delete_file", &clean_ctx("a"))
            .unwrap()
            .verdict,
        Verdict::Deny
    );

    // Clean gmail__send is allowed by the rule, but Rule-of-Two escalates it to Ask!
    assert_eq!(
        bundle
            .evaluate("a", "gmail__send", &clean_ctx("a"))
            .unwrap()
            .verdict,
        Verdict::Allow
    );

    let mut rot_ctx = clean_ctx("a");
    rot_ctx.taint_untrusted = true;
    rot_ctx.taint_sensitive = true;
    rot_ctx.rule_of_two = true;

    // Rule-of-Two blocks egress sink (`gmail__send`) -> Ask
    assert_eq!(
        bundle
            .evaluate("a", "gmail__send", &rot_ctx)
            .unwrap()
            .verdict,
        Verdict::Ask
    );
    // Rule-of-Two allows non-egress, non-mutating read (`files__read_file`)
    assert_eq!(
        bundle
            .evaluate("a", "files__read_file", &rot_ctx)
            .unwrap()
            .verdict,
        Verdict::Allow
    );

    // Tool metadata classification checks (including fail-closed unknown & custom overrides).
    assert!(!bundle.is_egress("files__read_file"));
    assert!(!bundle.is_mutating("files__read_file"));

    assert!(!bundle.is_egress("files__write_file"));
    assert!(bundle.is_mutating("files__write_file"));

    assert!(bundle.is_egress("gmail__send"));
    assert!(bundle.is_mutating("gmail__send"));

    assert!(!bundle.is_egress("gmail__read_message"));
    assert!(!bundle.is_mutating("gmail__read_message"));

    assert!(bundle.is_egress("gmail__read_and_send"));
    assert!(bundle.is_mutating("gmail__read_and_send"));

    assert!(bundle.is_egress("slack__message"));
    assert!(bundle.is_mutating("slack__message"));

    assert!(!bundle.is_egress("github__get_comment"));
    assert!(!bundle.is_mutating("github__get_comment"));

    assert!(bundle.is_egress("github__comment"));
    assert!(bundle.is_mutating("github__comment"));

    assert!(bundle.is_egress("shell__exec"));
    assert!(bundle.is_mutating("shell__exec"));

    assert!(bundle.is_egress("http__get"));
    assert!(!bundle.is_mutating("http__get"));

    // Custom upstream explicit classifications.
    assert!(bundle.is_egress("custom__export_blob"));
    assert!(bundle.is_mutating("custom__touch_state"));

    // Unknown/malformed tools fail closed to egress=true, mutating=true.
    assert!(bundle.is_egress("mystery__frobnicate"));
    assert!(bundle.is_mutating("mystery__frobnicate"));
    assert!(bundle.is_egress("malformed_no_namespace"));
    assert!(bundle.is_mutating("malformed_no_namespace"));
}

#[test]
fn optional_per_user_daily_max_enforces_strict_decimal_string() {
    let ok_cfg = parse_config(
        r#"
version = 1
[spend_caps]
currency = "EUR"
per_session_max = "25.50"
per_agent_daily_max = "100.00"
per_user_daily_max = "500.00"
"#,
    )
    .expect("valid per_user_daily_max string must parse");
    let caps = ok_cfg.spend_caps.as_ref().expect("spend_caps");
    assert_eq!(caps.currency, Currency::EUR);
    assert_eq!(
        caps.per_user_daily_max,
        Some(Decimal::from_str("500.00").unwrap())
    );
    assert_eq!(
        caps.per_user_daily_money().unwrap().amount,
        Decimal::from_str("500.00").unwrap()
    );

    let err = parse_config(
        r#"
version = 1
[spend_caps]
currency = "EUR"
per_session_max = "25.50"
per_agent_daily_max = "100.00"
per_user_daily_max = 500.0
"#,
    )
    .expect_err("float per_user_daily_max must fail");
    assert!(matches!(err, ConfigError::Toml(_)));

    let err = parse_config(
        r#"
version = 1
[spend_caps]
currency = "EUR"
per_session_max = 25
per_agent_daily_max = "100.00"
"#,
    )
    .expect_err("integer per_session_max must fail");
    assert!(matches!(err, ConfigError::Toml(_)));
}

#[tokio::test]
async fn camelcase_tool_names_catch_embedded_egress_and_mutating_verbs() {
    let toml_src = r#"
version = 1

[[rules]]
agent = "*"
tools = ["gmail__*", "files__*"]
verdict = "allow"
"#;

    let bundle = compile_and_verify(toml_src, None)
        .await
        .expect("compile camelCase test config");

    // Embedded camelCase/PascalCase/acronym egress & mutating verbs MUST NOT bypass classification.
    assert!(bundle.is_egress("gmail__read_sendEmail"));
    assert!(bundle.is_mutating("gmail__read_sendEmail"));

    assert!(bundle.is_egress("gmail__read_andSend"));
    assert!(bundle.is_mutating("gmail__read_andSend"));

    assert!(bundle.is_egress("gmail__readAndSend"));
    assert!(bundle.is_mutating("gmail__readAndSend"));

    assert!(bundle.is_egress("gmail__getHTTPSend"));
    assert!(bundle.is_mutating("gmail__getHTTPSend"));

    assert!(!bundle.is_egress("files__read_writeFile"));
    assert!(bundle.is_mutating("files__read_writeFile"));

    assert!(!bundle.is_egress("files__readHTMLWrite"));
    assert!(bundle.is_mutating("files__readHTMLWrite"));

    // Legitimate camelCase read-only names stay read-only.
    assert!(!bundle.is_egress("gmail__readMessage"));
    assert!(!bundle.is_mutating("gmail__readMessage"));

    assert!(!bundle.is_egress("files__readFile"));
    assert!(!bundle.is_mutating("files__readFile"));

    // Verify Rule-of-Two actually escalates mixed-case egress/mutating calls to Ask.
    let mut rot_ctx = clean_ctx("agent-1");
    rot_ctx.taint_untrusted = true;
    rot_ctx.taint_sensitive = true;
    rot_ctx.rule_of_two = true;

    assert_eq!(
        bundle
            .evaluate("agent-1", "gmail__read_sendEmail", &rot_ctx)
            .unwrap()
            .verdict,
        Verdict::Ask
    );
    assert_eq!(
        bundle
            .evaluate("agent-1", "files__read_writeFile", &rot_ctx)
            .unwrap()
            .verdict,
        Verdict::Ask
    );
    assert_eq!(
        bundle
            .evaluate("agent-1", "files__readFile", &rot_ctx)
            .unwrap()
            .verdict,
        Verdict::Allow
    );
}

#[tokio::test]
async fn extra_cedar_permit_cannot_bypass_new_payee_requires_ask() {
    let dir = tempdir().expect("create tempdir");
    let policies_dir = dir.path().join("policies");
    fs::create_dir(&policies_dir).expect("create policies dir");

    // Floor-respecting extra permit that intentionally omits `!context.new_payee`.
    fs::write(
        policies_dir.join("20_extra_payee.cedar"),
        r#"
permit (
    principal == Icy::Agent::"billing-bot",
    action == Icy::Action::"invoke",
    resource
) when {
    resource.namespaced_name == "payments__transfer"
    && !(context.rule_of_two && (resource.is_egress || resource.is_mutating))
    && !context.spend_exceeded
    && !context.temporal_triggered
};
"#,
    )
    .expect("write extra permit");

    // SECTION_3_2_ICY_TOML has `spend_caps.new_payee_requires_ask = true`.
    let bundle = compile_and_verify(SECTION_3_2_ICY_TOML, Some(dir.path()))
        .await
        .expect("floor-respecting extra policy passes SymCC");

    // Known payee (new_payee == false): allowed by extra Cedar permit.
    let known = bundle
        .evaluate(
            "billing-bot",
            "payments__transfer",
            &clean_ctx("billing-bot"),
        )
        .expect("evaluate known payee");
    assert_eq!(known.verdict, Verdict::Allow);

    // New payee (new_payee == true): blocked by runtime `icy_floor_forbid_new_payee` -> Ask!
    let mut new_payee_ctx = clean_ctx("billing-bot");
    new_payee_ctx.new_payee = true;
    let escalated = bundle
        .evaluate("billing-bot", "payments__transfer", &new_payee_ctx)
        .expect("evaluate new payee");
    assert_eq!(escalated.verdict, Verdict::Ask);
    assert!(
        escalated
            .matched_policy_ids
            .iter()
            .any(|id| id == "icy_floor_forbid_new_payee"),
        "expected icy_floor_forbid_new_payee in matched_policy_ids, got {:?}",
        escalated.matched_policy_ids
    );
}

#[tokio::test]
async fn evaluate_rejects_principal_vs_context_agent_id_mismatch() {
    let bundle = compile_and_verify("version = 1\n", None)
        .await
        .expect("compile minimal config");

    let mismatched_ctx = clean_ctx("bob");

    let req_err = bundle
        .build_request_and_entities("alice", "files__read_file", &mismatched_ctx)
        .expect_err("principal/context.agent_id mismatch must fail closed");
    assert!(matches!(req_err, ConfigError::CedarEval(_)));

    let eval_err = bundle
        .evaluate("alice", "files__read_file", &mismatched_ctx)
        .expect_err("evaluate must fail closed on principal/context.agent_id mismatch");
    assert!(matches!(eval_err, ConfigError::CedarEval(_)));
}

#[tokio::test]
async fn sealed_handles_and_canary_tokens_valid_config_parses_and_compiles() {
    let toml_src = r#"
version = 1

[sealed_handles]
enabled = true
kinds = ["api_key", "email", "credit_card", "ssn"]

[sealed_handles.allowed_sinks]
"stripe__charge" = ["$.customer_email", "$.api_key"]
"http__request"  = ["$.headers.Authorization"]

[canary_tokens]
enabled = true
auto_seed_env = true

[[rules]]
agent = "*"
tools = ["stripe__charge", "http__request"]
verdict = "allow"
"#;

    let bundle = compile_and_verify(toml_src, None)
        .await
        .expect("valid [sealed_handles] + [canary_tokens] config must compile and prove");
    assert!(bundle.is_floor_verified());

    let sh = &bundle.config.sealed_handles;
    assert!(sh.enabled);
    assert_eq!(
        sh.kinds,
        vec![
            "api_key".to_string(),
            "email".to_string(),
            "credit_card".to_string(),
            "ssn".to_string(),
        ]
    );
    assert_eq!(
        sh.allowed_sinks.get("stripe__charge"),
        Some(&vec![
            "$.customer_email".to_string(),
            "$.api_key".to_string()
        ])
    );
    assert_eq!(
        sh.allowed_sinks.get("http__request"),
        Some(&vec!["$.headers.Authorization".to_string()])
    );

    let ct = &bundle.config.canary_tokens;
    assert!(ct.enabled);
    assert!(ct.auto_seed_env);

    // Round-trip serialization preserves exact values and validates cleanly.
    let serialized = toml::to_string(&bundle.config).expect("serialize IcyConfig");
    let reparsed = parse_config(&serialized).expect("reparse serialized IcyConfig");
    assert_eq!(reparsed.sealed_handles, bundle.config.sealed_handles);
    assert_eq!(reparsed.canary_tokens, bundle.config.canary_tokens);
}

#[test]
fn existing_configs_without_sealed_handles_or_canary_tokens_default_safely() {
    let cfg = parse_config(SECTION_3_2_ICY_TOML)
        .expect("existing Section 3.2 icy.toml without vault sections must parse cleanly");
    assert_eq!(cfg.sealed_handles, SealedHandlesConfig::default());
    assert!(!cfg.sealed_handles.enabled);
    assert!(cfg.sealed_handles.kinds.is_empty());
    assert!(cfg.sealed_handles.allowed_sinks.is_empty());

    assert_eq!(cfg.canary_tokens, CanaryTokensConfig::default());
    assert!(!cfg.canary_tokens.enabled);
    assert!(!cfg.canary_tokens.auto_seed_env);

    // Empty [sealed_handles] / [canary_tokens] tables also default safely.
    let empty_tables = parse_config(
        r#"
version = 1
[sealed_handles]
[canary_tokens]
"#,
    )
    .expect("empty vault sections must parse cleanly");
    assert_eq!(empty_tables.sealed_handles, SealedHandlesConfig::default());
    assert_eq!(empty_tables.canary_tokens, CanaryTokensConfig::default());
}

#[test]
fn sealed_handles_kinds_omitted_vs_empty_and_unknown_validation() {
    // Omitting `kinds` when `enabled = true` defaults to all supported kinds.
    let defaulted = parse_config(
        r#"
version = 1
[sealed_handles]
enabled = true
"#,
    )
    .expect("enabled = true with omitted kinds must default to all supported kinds");
    assert!(defaulted.sealed_handles.enabled);
    let expected_all: Vec<String> = SUPPORTED_SEALED_HANDLE_KINDS
        .iter()
        .map(|k| (*k).to_string())
        .collect();
    assert_eq!(defaulted.sealed_handles.kinds, expected_all);

    // Explicitly specifying all 7 supported kinds parses cleanly.
    let all_explicit = parse_config(
        r#"
version = 1
[sealed_handles]
enabled = true
kinds = ["api_key", "aws_key", "bearer_token", "private_key", "email", "credit_card", "ssn"]
"#,
    )
    .expect("all 7 supported kinds must parse cleanly");
    assert_eq!(all_explicit.sealed_handles.kinds, expected_all);

    // Explicitly setting `kinds = []` when `enabled = true` fails closed.
    let err = parse_config(
        r#"
version = 1
[sealed_handles]
enabled = true
kinds = []
"#,
    )
    .expect_err("explicit empty kinds with enabled = true must fail closed");
    assert!(matches!(err, ConfigError::Validation(_)));

    // Programmatically constructed `enabled = true, kinds = []` also fails closed in validate().
    let mut cfg = parse_config("version = 1\n").expect("minimal config");
    cfg.sealed_handles = SealedHandlesConfig {
        enabled: true,
        kinds: Vec::new(),
        allowed_sinks: BTreeMap::new(),
        redact_fields: Vec::new(),
    };
    let err = cfg
        .validate()
        .expect_err("validate() must fail closed on enabled = true with empty kinds");
    assert!(matches!(err, ConfigError::Validation(_)));

    // Disabled `[sealed_handles]` with explicit `kinds = []` is permitted.
    let disabled = parse_config(
        r#"
version = 1
[sealed_handles]
enabled = false
kinds = []
"#,
    )
    .expect("disabled sealed_handles with empty kinds should succeed");
    assert!(!disabled.sealed_handles.enabled);
    assert!(disabled.sealed_handles.kinds.is_empty());

    // Unknown kinds are rejected whether enabled or disabled.
    for (enabled, bad_kind) in [
        (true, "password"),
        (true, "API_KEY"),
        (true, ""),
        (true, "oauth_secret"),
        (false, "bogus_kind"),
    ] {
        let src = format!(
            r#"
version = 1
[sealed_handles]
enabled = {enabled}
kinds = ["{bad_kind}"]
"#
        );
        let err =
            parse_config(&src).expect_err(&format!("unknown kind '{bad_kind}' must fail closed"));
        assert!(
            matches!(err, ConfigError::Validation(_)),
            "expected ConfigError::Validation for kind '{bad_kind}', got {err:?}"
        );
    }
}

#[test]
fn sealed_handles_rejects_shell_execution_and_wildcard_sink_tools() {
    let forbidden_tools = [
        // Exact shell / execution names (and case variants)
        "bash",
        "BASH",
        "sh",
        "Sh",
        "zsh",
        "cmd",
        "powershell",
        "PowerShell",
        "pwsh",
        "shell",
        "terminal",
        "exec",
        "eval",
        "command",
        "run_command",
        "run",
        // Forbidden prefixes (case-insensitive)
        "shell__exec",
        "Shell__Exec",
        "shell__custom",
        "bash__script",
        "terminal__run_command",
        "Terminal__Open",
        "exec__process",
        "cmd__invoke",
        "powershell__invoke",
        // Forbidden suffixes (case-insensitive)
        "box__exec",
        "Box__EXEC",
        "custom__shell",
        "host__bash",
        "agent__run_command",
        "worker__run",
        "js__eval",
        "os__command",
        // Wildcards
        "*",
        "stripe__*",
        "*__charge",
        "http__req*",
        // Malformed / empty
        "",
        "   ",
        "stripe__",
        "__charge",
        "a__b__c",
    ];

    for tool in forbidden_tools {
        let src = format!(
            r#"
version = 1
[sealed_handles]
enabled = true
kinds = ["api_key"]
[sealed_handles.allowed_sinks]
"{tool}" = ["$.api_key"]
"#
        );
        let err = parse_config(&src)
            .expect_err(&format!("forbidden sink tool '{tool}' must fail closed"));
        assert!(
            matches!(err, ConfigError::Validation(_)),
            "expected ConfigError::Validation for tool '{tool}', got {err:?}"
        );
    }

    // Also fails closed even when `sealed_handles.enabled = false`.
    let err = parse_config(
        r#"
version = 1
[sealed_handles]
enabled = false
[sealed_handles.allowed_sinks]
"shell__exec" = ["$.api_key"]
"#,
    )
    .expect_err("forbidden sink tool must fail closed even when sealed_handles.enabled = false");
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[test]
fn sealed_handles_rejects_empty_invalid_command_and_freeform_body_sink_paths() {
    // Empty path list [] violates empty resource list invariant.
    let err = parse_config(
        r#"
version = 1
[sealed_handles]
enabled = true
kinds = ["api_key"]
[sealed_handles.allowed_sinks]
"stripe__charge" = []
"#,
    )
    .expect_err("empty allowed_sinks path list [] must fail closed");
    assert!(matches!(err, ConfigError::Validation(_)));

    // Non-strict JSONPath syntax rejected.
    let malformed_paths = [
        "",
        "$",
        "$.",
        "$.api_key.",
        "api_key",
        "$.*",
        "$.headers.*",
        "$..api_key",
        "$.a..b",
        "$.items[0]",
        "$.items[*]",
        "$['api_key']",
        "$.api key",
        " $.api_key",
        "$.api_key ",
        "$.api_key\\n",
        "$.headers.Auth$orization",
    ];

    for path in malformed_paths {
        let src = format!(
            r#"
version = 1
[sealed_handles]
enabled = true
kinds = ["api_key"]
[sealed_handles.allowed_sinks]
"http__request" = ["{path}"]
"#
        );
        let err = parse_config(&src).expect_err(&format!(
            "malformed sink JSONPath '{path}' must fail closed"
        ));
        assert!(
            matches!(err, ConfigError::Validation(_)),
            "expected ConfigError::Validation for malformed path '{path}', got {err:?}"
        );
    }

    // Forbidden command execution JSONPath segments (top-level, nested, intermediate, mixed case).
    let command_paths = [
        "$.cmd",
        "$.command",
        "$.commands",
        "$.script",
        "$.shell",
        "$.args",
        "$.argv",
        "$.code",
        "$.eval",
        "$.exec",
        "$.stdin",
        "$.raw_command",
        "$.payload.command",
        "$.COMMAND",
        "$.command.input",
        "$.Args.first",
    ];

    for path in command_paths {
        let src = format!(
            r#"
version = 1
[sealed_handles]
enabled = true
kinds = ["api_key"]
[sealed_handles.allowed_sinks]
"http__request" = ["{path}"]
"#
        );
        let err = parse_config(&src)
            .expect_err(&format!("command sink JSONPath '{path}' must fail closed"));
        assert!(
            matches!(err, ConfigError::Validation(_)),
            "expected ConfigError::Validation for command path '{path}', got {err:?}"
        );
    }

    // Forbidden free-form message body JSONPath segments (top-level, nested, intermediate, mixed case).
    let body_paths = [
        "$.body",
        "$.message",
        "$.messages",
        "$.text",
        "$.content",
        "$.contents",
        "$.html",
        "$.markdown",
        "$.prompt",
        "$.note",
        "$.notes",
        "$.description",
        "$.comment",
        "$.comments",
        "$.chat",
        "$.reply",
        "$.subject",
        "$.raw",
        "$.email.body",
        "$.slack.Text",
        "$.BODY",
        "$.payload.Content",
        "$.message.field",
        "$.body.api_key",
    ];

    for path in body_paths {
        let src = format!(
            r#"
version = 1
[sealed_handles]
enabled = true
kinds = ["email"]
[sealed_handles.allowed_sinks]
"sendgrid__send_email" = ["{path}"]
"#
        );
        let err = parse_config(&src).expect_err(&format!(
            "free-form body sink JSONPath '{path}' must fail closed"
        ));
        assert!(
            matches!(err, ConfigError::Validation(_)),
            "expected ConfigError::Validation for body path '{path}', got {err:?}"
        );
    }
}

#[test]
fn sealed_handles_and_canary_tokens_reject_unknown_toml_fields() {
    let cases = [
        r#"
version = 1
[sealed_handles]
enabled = true
bypass_check = true
"#,
        r#"
version = 1
[canary_tokens]
enabled = true
auto_seed_env = true
bypass_check = true
"#,
    ];

    for (idx, src) in cases.iter().enumerate() {
        let err = parse_config(src)
            .expect_err(&format!("vault unknown field case {idx} must fail closed"));
        assert!(
            matches!(err, ConfigError::Toml(_)),
            "vault unknown field case {idx}: expected ConfigError::Toml, got {err:?}"
        );
    }
}

#[tokio::test]
async fn dry_run_rules_compile_evaluate_in_shadow_and_reject_floor_override() {
    let valid_toml = r#"
version = 1

[agents.claude-code]
token_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
allowed_uid = 1000

[[rules]]
agent = "*"
tools = ["files__read_file", "http__fetch"]
verdict = "allow"

[[rules]]
name = "shadow_block_fetch"
agent = "claude-code"
tools = ["http__fetch"]
verdict = "deny"
dry_run = true

[[rules]]
name = "shadow_ask_read"
agent = "*"
tools = ["files__read_file"]
verdict = "ask"
dry_run = true
"#;

    let bundle = compile_and_verify(valid_toml, None)
        .await
        .expect("valid dry_run + agents config must compile and prove");
    assert!(bundle.is_floor_verified());

    let agent = bundle
        .config
        .agents
        .get("claude-code")
        .expect("claude-code agent entry");
    assert_eq!(agent.allowed_uid, Some(1000));
    assert_eq!(agent.token_sha256_bytes().expect("valid hex")[0], 0x01);

    let ctx = CedarEvalContext {
        agent_id: "claude-code".to_string(),
        ..Default::default()
    };

    // Live verdict remains Allow while dry-run reports WouldDeny for http__fetch.
    let live_fetch = bundle
        .evaluate("claude-code", "http__fetch", &ctx)
        .expect("live evaluate");
    assert_eq!(live_fetch.verdict, Verdict::Allow);
    let dry_fetch = bundle
        .evaluate_dry_run("claude-code", "http__fetch", &ctx)
        .expect("dry_run evaluate");
    assert_eq!(dry_fetch.would_verdict, Some(Verdict::Deny));
    assert_eq!(
        dry_fetch.matched_rule_ids,
        vec!["icy_dry_run_shadow_block_fetch".to_string()]
    );

    // Live verdict remains Allow while dry-run reports WouldAsk for files__read_file.
    let live_read = bundle
        .evaluate("claude-code", "files__read_file", &ctx)
        .expect("live evaluate");
    assert_eq!(live_read.verdict, Verdict::Allow);
    let dry_read = bundle
        .evaluate_dry_run("claude-code", "files__read_file", &ctx)
        .expect("dry_run evaluate");
    assert_eq!(dry_read.would_verdict, Some(Verdict::Ask));
    assert_eq!(
        dry_read.matched_rule_ids,
        vec!["icy_dry_run_shadow_ask_read".to_string()]
    );

    // Reject dry_run = true on verdict = "allow" (attempts to relax/override floor π_0).
    let invalid_dry_allow = r#"
version = 1

[[rules]]
agent = "*"
tools = ["*"]
verdict = "allow"
dry_run = true
"#;
    let err = parse_config(invalid_dry_allow).expect_err("dry_run allow must fail closed");
    assert!(matches!(err, ConfigError::Validation(_)), "got {err:?}");

    // Reject reserved floor prefix on rule name.
    let invalid_floor_name = r#"
version = 1

[[rules]]
name = "icy_floor_override"
agent = "*"
tools = ["files__read_file"]
verdict = "deny"
dry_run = true
"#;
    let err = parse_config(invalid_floor_name).expect_err("icy_floor_ name must fail closed");
    assert!(matches!(err, ConfigError::Validation(_)), "got {err:?}");
}

#[test]
fn agents_block_rejects_invalid_keys_digests_and_unknown_fields() {
    let invalid_cases = [
        // Wildcard agent key forbidden
        r#"
version = 1
[agents."*"]
token_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
"#,
        // Short hex digest
        r#"
version = 1
[agents.dev]
token_sha256 = "012345"
"#,
        // Uppercase hex digest rejected fail-closed
        r#"
version = 1
[agents.dev]
token_sha256 = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
"#,
        // Unknown field inside [agents.<id>] rejected fail-closed
        r#"
version = 1
[agents.dev]
token_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
bypass_auth = true
"#,
    ];

    for (idx, src) in invalid_cases.iter().enumerate() {
        assert!(
            parse_config(src).is_err(),
            "agents invalid case {idx} must fail closed"
        );
    }
}

#[test]
fn hardening_gateway_fields_defaults_parsing_and_validation() {
    use icy_config::{AskTimeoutBehavior, AuthStrength, RuleOfTwoMode};

    // 1. Verify fail-closed defaults when hardening fields are omitted.
    let minimal = parse_config("version = 1\n").expect("minimal config");
    assert_eq!(minimal.gateway.rule_of_two_mode, RuleOfTwoMode::Stage);
    assert_eq!(minimal.gateway.on_ask_timeout, AskTimeoutBehavior::Deny);
    assert!(minimal.gateway.require_passkey_for_leases);
    assert!(!minimal.gateway.allow_totp_for_leases);

    assert!(
        minimal
            .gateway
            .allows_lease_auth_strength(AuthStrength::Passkey)
    );
    assert!(
        !minimal
            .gateway
            .allows_lease_auth_strength(AuthStrength::Totp)
    );
    assert!(
        !minimal
            .gateway
            .allows_lease_auth_strength(AuthStrength::Discord)
    );
    assert!(
        !minimal
            .gateway
            .allows_lease_auth_strength(AuthStrength::Sms)
    );

    // 2. Explicit valid combinations parse cleanly and enforce the lease auth matrix.
    let explicit_totp = parse_config(
        r#"
version = 1
[gateway]
rule_of_two_mode = "ask"
on_ask_timeout = "stage"
require_passkey_for_leases = true
allow_totp_for_leases = true
"#,
    )
    .expect("explicit hardening gateway config");
    assert_eq!(explicit_totp.gateway.rule_of_two_mode, RuleOfTwoMode::Ask);
    assert_eq!(
        explicit_totp.gateway.on_ask_timeout,
        AskTimeoutBehavior::Stage
    );
    assert!(explicit_totp.gateway.require_passkey_for_leases);
    assert!(explicit_totp.gateway.allow_totp_for_leases);
    assert!(
        explicit_totp
            .gateway
            .allows_lease_auth_strength(AuthStrength::Passkey)
    );
    assert!(
        explicit_totp
            .gateway
            .allows_lease_auth_strength(AuthStrength::Totp)
    );
    assert!(
        !explicit_totp
            .gateway
            .allows_lease_auth_strength(AuthStrength::Discord)
    );
    assert!(
        !explicit_totp
            .gateway
            .allows_lease_auth_strength(AuthStrength::Sms)
    );

    let relaxed_discord = parse_config(
        r#"
version = 1
[gateway]
rule_of_two_mode = "stage"
on_ask_timeout = "deny"
require_passkey_for_leases = false
allow_totp_for_leases = false
"#,
    )
    .expect("relaxed discord lease config");
    assert!(
        relaxed_discord
            .gateway
            .allows_lease_auth_strength(AuthStrength::Passkey)
    );
    assert!(
        relaxed_discord
            .gateway
            .allows_lease_auth_strength(AuthStrength::Totp)
    );
    assert!(
        relaxed_discord
            .gateway
            .allows_lease_auth_strength(AuthStrength::Discord)
    );
    // SMS is ALWAYS rejected regardless of config flags.
    assert!(
        !relaxed_discord
            .gateway
            .allows_lease_auth_strength(AuthStrength::Sms)
    );

    // 3. Invalid enum values and wrong types fail closed at parse time.
    let invalid_gateway_cases = [
        "version = 1\n[gateway]\nrule_of_two_mode = \"allow\"\n",
        "version = 1\n[gateway]\nrule_of_two_mode = \"bypass\"\n",
        "version = 1\n[gateway]\non_ask_timeout = \"allow\"\n",
        "version = 1\n[gateway]\non_ask_timeout = \"ignore\"\n",
        "version = 1\n[gateway]\nrequire_passkey_for_leases = \"yes\"\n",
        "version = 1\n[gateway]\nallow_totp_for_leases = 1\n",
        "version = 1\n[gateway]\nallow_sms_for_leases = true\n",
    ];
    for (idx, src) in invalid_gateway_cases.iter().enumerate() {
        assert!(
            parse_config(src).is_err(),
            "invalid gateway hardening case {idx} must fail closed: {src}"
        );
    }
}

#[test]
fn sealed_handles_redact_fields_validation() {
    // Valid redact_fields work both when sealed_handles.enabled = true and false.
    for enabled in [true, false] {
        let src = format!(
            r#"
version = 1
[sealed_handles]
enabled = {enabled}
redact_fields = [
    "gmail__send.body",
    "files__write.content",
    "http__post.headers.authorization",
    "gmail__*.body",
    "*.secret_token",
]
"#
        );
        let cfg = parse_config(&src).expect("valid redact_fields should parse");
        assert_eq!(cfg.sealed_handles.redact_fields.len(), 5);
    }

    // Malformed, wildcard-field, un-namespaced, empty, whitespace, or duplicate entries fail closed.
    let invalid_specs = [
        r#"[""]"#,
        r#"["   "]"#,
        r#"["gmail__send"]"#,
        r#"[".body"]"#,
        r#"["gmail__send."]"#,
        r#"["gmail__send..body"]"#,
        r#"["gmail__send.*"]"#,
        r#"["gmail__send.$.body"]"#,
        r#"["send.body"]"#,
        r#"["gmail__send.body with space"]"#,
        r#"["gmail__send.body", "gmail__send.body"]"#,
    ];
    for specs in invalid_specs {
        let src = format!(
            r#"
version = 1
[sealed_handles]
enabled = false
redact_fields = {specs}
"#
        );
        let err = parse_config(&src)
            .expect_err(&format!("invalid redact_fields {specs} must fail closed"));
        assert!(
            matches!(err, ConfigError::Validation(_)),
            "expected ConfigError::Validation for {specs}, got {err:?}"
        );
    }
}

#[test]
fn spec2_agents_allowlist_and_telemetry_config_validation() {
    use icy_config::{DEFAULT_TELEMETRY_BATCH_SIZE, DEFAULT_TELEMETRY_FLUSH_INTERVAL_SECS};

    // 1. Existing minimal config defaults cleanly: no agents, telemetry disabled.
    let minimal = parse_config("version = 1\n").expect("minimal config");
    assert!(minimal.agents.is_empty());
    assert!(!minimal.telemetry.enabled);
    assert_eq!(minimal.telemetry.batch_size, DEFAULT_TELEMETRY_BATCH_SIZE);
    assert_eq!(
        minimal.telemetry.flush_interval_secs,
        DEFAULT_TELEMETRY_FLUSH_INTERVAL_SECS
    );

    // 2. Full valid config parses cleanly (telemetry + per-agent allowed_upstreams).
    let full = parse_config(
        r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"

[agents.inbox-agent]
token_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
allowed_upstreams = ["gmail", "files"]

[telemetry]
enabled = true
batch_size = 50
flush_interval_secs = 2

[telemetry.otlp]
endpoint = "http://127.0.0.1:4318/v1/logs"
headers_env = { Authorization = "ICY_OTLP_AUTH" }

[telemetry.webhook]
url = "https://siem.example.com/ingest/icy"
secret_env = "ICY_SIEM_HMAC_SECRET"
"#,
    )
    .expect("valid config must parse");

    assert_eq!(
        full.agents["inbox-agent"].allowed_upstreams,
        Some(vec!["gmail".to_owned(), "files".to_owned()])
    );
    assert!(full.telemetry.enabled);
    assert_eq!(full.telemetry.batch_size, 50);
    assert_eq!(full.telemetry.flush_interval_secs, 2);

    // 3. Fail-closed rejections.
    let validation_rejects = [
        // plaintext token instead of 64-hex sha256 digest
        r#"
version = 1
[agents.inbox-agent]
token_sha256 = "icy_ag_plaintext_secret_not_hashed"
"#,
        // short sha256 digest
        r#"
version = 1
[agents.inbox-agent]
token_sha256 = "deadbeef"
"#,
        // wildcard agent in [agents.*]
        r#"
version = 1
[agents."*"]
token_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
"#,
        // invalid upstream name inside allowed_upstreams
        r#"
version = 1
[agents.inbox-agent]
token_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
allowed_upstreams = ["not a valid upstream"]
"#,
        // plaintext auth secret inside headers_env instead of env var name
        r#"
version = 1
[telemetry]
enabled = true
[telemetry.otlp]
endpoint = "http://127.0.0.1:4318/v1/logs"
headers_env = { Authorization = "Bearer sk-plaintext-secret" }
"#,
        // plaintext HMAC secret inside secret_env instead of env var name
        r#"
version = 1
[telemetry]
enabled = true
[telemetry.webhook]
url = "https://siem.example.com/ingest/icy"
secret_env = "my-plaintext-secret-value!"
"#,
        // zero batch_size
        r#"
version = 1
[telemetry]
batch_size = 0
"#,
        // zero flush_interval_secs
        r#"
version = 1
[telemetry]
flush_interval_secs = 0
"#,
    ];

    for (idx, src) in validation_rejects.iter().enumerate() {
        let err =
            parse_config(src).expect_err(&format!("Spec 2 validation case {idx} must fail closed"));
        assert!(
            matches!(err, ConfigError::Validation(_)),
            "Spec 2 validation case {idx}: expected ConfigError::Validation, got {err:?}"
        );
    }

    // 4. Unknown plaintext secret fields rejected by deny_unknown_fields.
    let unknown_field_rejects = [
        r#"
version = 1
[telemetry.otlp]
endpoint = "http://127.0.0.1:4318/v1/logs"
headers = { Authorization = "Bearer secret" }
"#,
        r#"
version = 1
[telemetry.webhook]
url = "https://siem.example.com/ingest"
secret = "plaintext-secret"
"#,
        r#"
version = 1
[agents.inbox-agent]
token_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
token = "plaintext-secret"
"#,
    ];
    for (idx, src) in unknown_field_rejects.iter().enumerate() {
        let err = parse_config(src)
            .expect_err(&format!("Spec 2 unknown-field case {idx} must fail closed"));
        assert!(
            matches!(err, ConfigError::Toml(_)),
            "Spec 2 unknown-field case {idx}: expected ConfigError::Toml, got {err:?}"
        );
    }
}

#[test]
fn telegram_needs_a_variable_name_a_chat_and_approvers() {
    let with = |token_env: &str, chat: &str, approvers: &str| {
        parse_config(&format!(
            "version = 1\n[telegram]\ntoken_env = \"{token_env}\"\nchat_id = {chat}\napprover_ids = {approvers}\n"
        ))
    };
    let var = "ICY_TELEGRAM_TOKEN";
    assert!(with(var, "42", "[42]").is_ok());
    assert!(with(var, "-1001234567890", "[42]").is_ok());
    assert!(with(var, "0", "[42]").is_err());
    assert!(with(var, "42", "[]").is_err());
    assert!(with(var, "42", "[-42]").is_err());
    assert!(parse_config("version = 1\n[telegram]\nbot = \"x\"\n").is_err());

    // A token pasted in place of the variable's name is refused, and not repeated in the error.
    let err = with("123456789:AAsecret", "42", "[42]").expect_err("pasted token");
    assert!(!format!("{err:?}").contains("AAsecret"));
}

#[test]
fn slack_needs_variable_names_a_channel_id_and_approvers() {
    let with = |bot: &str, app: &str, channel: &str, approvers: &str| {
        parse_config(&format!(
            "version = 1\n[slack]\nbot_token_env = \"{bot}\"\napp_token_env = \"{app}\"\nchannel_id = \"{channel}\"\napprover_ids = {approvers}\n"
        ))
    };
    let (bot, app) = ("ICY_SLACK_BOT_TOKEN", "ICY_SLACK_APP_TOKEN");
    assert!(with(bot, app, "C0123456789", r#"["U0123456789"]"#).is_ok());
    assert!(with(bot, app, "#approvals", r#"["U0123456789"]"#).is_err());
    assert!(with(bot, app, "C0123456789", "[]").is_err());
    assert!(with(bot, app, "C0123456789", r#"["@someone"]"#).is_err());
    assert!(parse_config("version = 1\n[slack]\ntoken = \"x\"\n").is_err());

    // A token pasted in place of a variable's name is refused, and not repeated in the error.
    for (bot, app) in [("xoxb-1-secret", app), (bot, "xapp-1-secret")] {
        let err = with(bot, app, "C0123456789", r#"["U0123456789"]"#).expect_err("pasted token");
        assert!(!format!("{err:?}").contains("secret"));
    }
}

#[test]
fn discord_needs_a_variable_name_a_channel_id_and_approvers() {
    let parse = |token: &str, channel: &str, approvers: &str| {
        parse_config(&format!(
            "version = 1\n[discord]\ntoken_env = \"{token}\"\nchannel_id = \"{channel}\"\napprover_ids = {approvers}\n"
        ))
    };
    assert!(parse("ICY_DISCORD_TOKEN", "123456789012345678", r#"["42"]"#).is_ok());
    let pasted = parse("MTIz.secret-token", "1", r#"["42"]"#).expect_err("a token");
    assert!(!pasted.to_string().contains("secret-token"), "{pasted}");
    assert!(parse("ICY_DISCORD_TOKEN", "general", r#"["42"]"#).is_err());
    assert!(parse("ICY_DISCORD_TOKEN", "../1", r#"["42"]"#).is_err());
    assert!(parse("ICY_DISCORD_TOKEN", "1", "[]").is_err());
    assert!(parse("ICY_DISCORD_TOKEN", "1", r#"["someone"]"#).is_err());
    assert!(parse_config("version = 1\n[discord]\ntoken = \"x\"\n").is_err());
}

#[test]
fn agent_parents_must_exist_and_never_loop() {
    let hash = "0".repeat(64);
    let config = |agents: &[(&str, Option<&str>)]| {
        let mut toml = String::from("version = 1\n");
        for (id, parent) in agents {
            toml.push_str(&format!("[agents.{id}]\ntoken_sha256 = \"{hash}\"\n"));
            if let Some(parent) = parent {
                toml.push_str(&format!("parent = \"{parent}\"\n"));
            }
        }
        let config: icy_config::IcyConfig = toml::from_str(&toml).expect("parse");
        config.validate().map_err(|e| e.to_string())
    };

    assert_eq!(config(&[("lead", None), ("worker", Some("lead"))]), Ok(()));
    let missing = config(&[("worker", Some("ghost"))]).expect_err("unknown parent");
    assert!(missing.contains("not a configured agent"), "{missing}");
    for looped in [
        vec![("a", Some("a"))],
        vec![("a", Some("b")), ("b", Some("a"))],
        vec![("x", Some("a")), ("a", Some("b")), ("b", Some("a"))],
    ] {
        let err = config(&looped).expect_err("loop");
        assert!(err.contains("loop"), "{err}");
    }
}

#[test]
fn read_tools_name_exact_tools_that_do_not_change_things() {
    let hash = "0".repeat(64);
    let check = |tool: &str| {
        let toml = format!(
            r#"
version = 1

[upstreams.mail]
transport = "http"
url = "https://mail.example.com/mcp"
mutating_tools = ["send"]

[agents.watcher]
token_sha256 = "{hash}"
watch_only = true
read_tools = ["{tool}"]
"#
        );
        let config: icy_config::IcyConfig = toml::from_str(&toml).expect("parse");
        config.validate().map_err(|e| e.to_string())
    };

    for tool in ["mail__list_new", "hook__read", "mcp__resources_read"] {
        assert_eq!(check(tool), Ok(()), "{tool}");
    }
    for (tool, why) in [
        ("*", "one exact tool"),
        ("mail__*", "one exact tool"),
        ("list_new", "one exact tool"),
        ("", "one exact tool"),
        ("shell__exec", "is a shell"),
        ("mail__run_command", "is a shell"),
        ("mail__send", "mutating_tools"),
    ] {
        let err = check(tool).expect_err(tool);
        assert!(err.contains(why), "{tool}: {err}");
    }
}

#[test]
fn command_running_tools_are_recognised_by_server_name_and_arguments() {
    let none = serde_json::json!({});
    for tool in [
        "shell__exec",
        "Bash",
        "ci__npm",
        "python__anything",
        "box__run_command",
    ] {
        assert!(icy_config::runs_commands(tool, &none), "{tool}");
    }
    let command = serde_json::json!({ "Command": "ls" });
    assert!(icy_config::runs_commands("ops__job", &command));
    let path = serde_json::json!({ "path": "/a" });
    for tool in ["files__read_file", "git__status", "gmail__send"] {
        assert!(!icy_config::runs_commands(tool, &path), "{tool}");
    }
}

#[test]
fn an_agent_can_be_tied_to_one_user() {
    let toml = |user: &str| {
        format!(
            "version = 1\n[agents.worker]\ntoken_sha256 = \"{}\"\nuser_id = \"{user}\"\n",
            "0".repeat(64)
        )
    };
    let cfg = parse_config(&toml("owner@example.com")).expect("valid user_id");
    assert_eq!(
        cfg.agents["worker"].user_id.as_deref(),
        Some("owner@example.com")
    );
    for bad in ["", "*", " owner"] {
        assert!(parse_config(&toml(bad)).is_err(), "{bad:?}");
    }
}

#[test]
fn agent_teams_need_two_agents_and_no_harness() {
    let toml = |worker: &str, helper: &str| {
        format!(
            "version = 1\n[agents.worker]\ntoken_sha256 = \"{}\"\n{worker}\n\
             [agents.helper]\ntoken_sha256 = \"{}\"\n{helper}\n",
            "a".repeat(64),
            "b".repeat(64)
        )
    };
    let team = "team = \"inbox\"";
    let cfg = parse_config(&toml(team, team)).expect("a team of two");
    assert_eq!(cfg.agents["helper"].team.as_deref(), Some("inbox"));

    for (worker, helper, why) in [
        (team, "team = \"inbix\"", "only one agent"),
        (team, "", "only one agent"),
        ("team = \"a b\"", "team = \"a b\"", "must match"),
        (
            team,
            "team = \"inbox\"\ntrusted_harness = true",
            "trusted_harness",
        ),
    ] {
        let err = parse_config(&toml(worker, helper)).expect_err(why);
        assert!(err.to_string().contains(why), "{err}");
    }
}

#[test]
fn max_offline_secs_needs_the_service_and_a_sane_length() {
    let load = |enabled: bool, secs: u64| {
        parse_config(&format!(
            "version = 1\n[cloud]\nenabled = {enabled}\nrelay_url = \"wss://app.icy.run/v1/relay\"\nmax_offline_secs = {secs}\n"
        ))
    };
    for secs in [60, 300, 86_400] {
        let cfg = load(true, secs).unwrap();
        assert_eq!(cfg.cloud.unwrap().max_offline_secs, Some(secs));
    }
    for (enabled, secs) in [(true, 0), (true, 59), (true, 86_401), (false, 300)] {
        assert!(load(enabled, secs).is_err(), "{enabled} {secs}");
    }
}

#[test]
fn env_allow_takes_names_but_never_icys_own_secrets() {
    let load = |transport: &str, var: &str| {
        parse_config(&format!(
            "version = 1\n[telegram]\ntoken_env = \"MY_BOT_TOKEN\"\nchat_id = 1\napprover_ids = [1]\n[upstreams.a]\n{transport}\nenv_allow = [\"{var}\"]\n"
        ))
        .map_err(|e| e.to_string())
    };
    let stdio = "transport = \"stdio\"\ncommand = \"server\"";
    let cfg = load(stdio, "GITHUB_TOKEN").unwrap();
    assert_eq!(cfg.upstreams["a"].env_allow, ["GITHUB_TOKEN"]);
    for own in ["ICY_ADMIN_TOKEN", "icy_agent_token", "MY_BOT_TOKEN"] {
        assert!(
            load(stdio, own).unwrap_err().contains("icy itself"),
            "{own}"
        );
    }
    let pasted = load(stdio, "ghp-secret=1").unwrap_err();
    assert!(pasted.contains("never their values") && !pasted.contains("ghp"));
    assert!(
        load(
            "transport = \"http\"\nurl = \"https://a.example/mcp\"",
            "GITHUB_TOKEN"
        )
        .is_err()
    );
}

#[test]
fn settings_from_before_0_1_0_are_recognised() {
    let old_rules = "[agents.claude-code.tools]\n\"files__read_*\" = \"allow\"\n";
    let old_approvals = "listen = \"127.0.0.1:8737\"\n[approvals]\nadapters = [\"discord\"]\n";
    for old in [old_rules, old_approvals] {
        let refused = icy_config::parse_config(old).expect_err("old");
        assert!(refused.to_string().contains("before 0.1.0"), "{refused}");
    }
    let typo = icy_config::parse_config("version = 1\n[agents.a]\ntool = 1\n").expect_err("typo");
    assert!(!typo.to_string().contains("before 0.1.0"), "{typo}");
}

#[test]
fn gateway_on_no_approver_defaults_deny_and_validates_stage_and_wait() {
    let default_cfg = parse_config("version = 1\n").expect("default config");
    assert_eq!(
        default_cfg.gateway.on_no_approver,
        icy_config::NoApproverBehavior::Deny
    );

    let stage_cfg = parse_config(
        r#"
version = 1
[gateway]
on_no_approver = "stage"
"#,
    )
    .expect("stage without cloud allowed");
    assert_eq!(
        stage_cfg.gateway.on_no_approver,
        icy_config::NoApproverBehavior::Stage
    );

    // wait requires [cloud] enabled = true
    let wait_no_cloud = parse_config(
        r#"
version = 1
[gateway]
on_no_approver = "wait"
"#,
    )
    .expect_err("wait without cloud must fail");
    assert!(wait_no_cloud.to_string().contains("cloud"));

    let wait_disabled_cloud = parse_config(
        r#"
version = 1
[gateway]
on_no_approver = "wait"
[cloud]
relay_url = "wss://app.icy.run/v1/relay"
enabled = false
"#,
    )
    .expect_err("wait with cloud.enabled = false must fail");
    assert!(wait_disabled_cloud.to_string().contains("cloud"));

    let wait_ok = parse_config(
        r#"
version = 1
[gateway]
on_no_approver = "wait"
[cloud]
relay_url = "wss://app.icy.run/v1/relay"
enabled = true
"#,
    )
    .expect("wait with cloud.enabled = true succeeds");
    assert_eq!(
        wait_ok.gateway.on_no_approver,
        icy_config::NoApproverBehavior::Wait
    );

    // Invalid value ("allow") must be rejected fail-closed.
    assert!(
        parse_config(
            r#"
version = 1
[gateway]
on_no_approver = "allow"
"#
        )
        .is_err()
    );
}

#[test]
fn ask_after_outside_text_takes_tool_names_or_a_star() {
    let toml = |tools: &str| {
        format!(
            "version = 1\n[upstreams.github]\ntransport = \"http\"\nurl = \"http://127.0.0.1:1/mcp\"\n\
             ask_after_outside_text = [{tools}]\n"
        )
    };
    parse_config(&toml("\"commit\", \"*\"")).expect("names and a star");
    parse_config(&toml("\"not a tool\"")).expect_err("a name with spaces");
}
