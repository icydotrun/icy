//! Deterministic compiler from `icy.toml` v0.1 into Cedar v4.16.0 policies,
//! parameterized SQLite temporal queries, and `π_0`-verified [`CompiledPolicyBundle`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::str::FromStr;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName, EntityUid, Policy,
    PolicyId, PolicySet, Request, RestrictedExpression, Schema, ValidationMode, Validator,
};
use icy_types::Verdict;
use serde::{Deserialize, Serialize};

use crate::config::{
    AnswerTrust, IcyConfig, PolicyRule, TemporalRule, TemporalScope, ToolPattern,
    load_extra_cedar_policies, parse_config, validate_tool_pattern,
};
use crate::error::ConfigError;
use crate::symcc::{SymccProofReport, verify_bounded_by_floor_with_context};

/// Cedar namespace containing all `icy` authorization entity types and actions.
pub const CEDAR_NAMESPACE: &str = "Icy";

/// Canonical Cedar principal entity type name.
pub const CEDAR_AGENT_ENTITY_TYPE: &str = "Icy::Agent";

/// Canonical Cedar resource entity type name.
pub const CEDAR_TOOL_ENTITY_TYPE: &str = "Icy::Tool";

/// Canonical Cedar action UID for invoking an MCP tool.
pub const CEDAR_INVOKE_ACTION: &str = r#"Icy::Action::"invoke""#;

/// Canonical Cedar v4.16.0 schema using clean, finite `Bool`/`String` types fully supported by
/// `cedar-policy-symcc = "0.10.0"` and `cvc5`.
pub const CEDAR_SCHEMA_SRC: &str = r#"
namespace Icy {
    entity Agent;

    entity Tool = {
        upstream: String,
        namespaced_name: String,
        is_egress: Bool,
        is_mutating: Bool,
    };

    action "invoke" appliesTo {
        principal: [Agent],
        resource: [Tool],
        context: {
            scope_verified: Bool,
            taint_untrusted: Bool,
            taint_sensitive: Bool,
            rule_of_two: Bool,
            spend_exceeded: Bool,
            new_payee: Bool,
            temporal_triggered: Bool,
            undeclared_text: Bool,
            agent_id: String,
        }
    };
}
"#;

const FLOOR_PERMIT_BASELINE_ID: &str = "icy_floor_permit_baseline";
const FLOOR_FORBID_RULE_OF_TWO_ID: &str = "icy_floor_forbid_rule_of_two";
const FLOOR_FORBID_SPEND_EXCEEDED_ID: &str = "icy_floor_forbid_spend_exceeded";
const FLOOR_FORBID_TEMPORAL_TRIGGERED_ID: &str = "icy_floor_forbid_temporal_triggered";
const FLOOR_FORBID_UNDECLARED_TEXT_ID: &str = "icy_floor_forbid_undeclared_text";
const FLOOR_FORBID_NEW_PAYEE_ID: &str = "icy_floor_forbid_new_payee";
const FLOOR_HARD_DENY_SPEND_EXCEEDED_ID: &str = "icy_floor_hard_deny_spend_exceeded";

const FLOOR_PERMIT_BASELINE_SRC: &str = r#"
permit (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    !(context.rule_of_two && (resource.is_egress || resource.is_mutating))
    && !context.spend_exceeded
    && !context.temporal_triggered
};
"#;

const FLOOR_FORBID_RULE_OF_TWO_SRC: &str = r#"
forbid (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    context.rule_of_two && (resource.is_egress || resource.is_mutating)
};
"#;

const FLOOR_FORBID_SPEND_EXCEEDED_SRC: &str = r#"
forbid (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    context.spend_exceeded
};
"#;

const FLOOR_FORBID_TEMPORAL_TRIGGERED_SRC: &str = r#"
forbid (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    context.temporal_triggered
};
"#;

const FLOOR_FORBID_UNDECLARED_TEXT_SRC: &str = r#"
forbid (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    context.undeclared_text
};
"#;

const FLOOR_FORBID_NEW_PAYEE_SRC: &str = r#"
forbid (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    context.new_payee
};
"#;

const FLOOR_HARD_DENY_SPEND_EXCEEDED_SRC: &str = r#"
permit (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    context.spend_exceeded
};
"#;

/// Static tool classification attributes attached to `Icy::Tool` entities.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolMetadata {
    /// Upstream server name (empty if malformed).
    pub upstream: String,
    /// Unqualified tool name (empty if malformed).
    pub tool: String,
    /// Full namespaced identifier (`upstream__tool`).
    pub namespaced_name: String,
    /// Whether this tool can exfiltrate data to an external sink.
    pub is_egress: bool,
    /// Whether this tool can mutate local or remote state.
    pub is_mutating: bool,
}

/// Strongly typed Cedar `context` payload for `Icy::Action::"invoke"`.
///
/// Field names and types match [`CEDAR_SCHEMA_SRC`] verbatim.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CedarEvalContext {
    pub scope_verified: bool,
    pub taint_untrusted: bool,
    pub taint_sensitive: bool,
    pub rule_of_two: bool,
    pub spend_exceeded: bool,
    pub new_payee: bool,
    pub temporal_triggered: bool,
    /// The call populates an optional unbounded text field the operator did not declare.
    #[serde(default)]
    pub undeclared_text: bool,
    pub agent_id: String,
}

/// Result of evaluating a request against [`CompiledPolicyBundle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CedarEvalOutcome {
    /// Monotone fail-closed verdict (`Allow`, `Ask`, or `Deny`).
    pub verdict: Verdict,
    /// `true` if `deny_policies` matched a hard-deny rule or floor hard-deny.
    pub hard_denied: bool,
    /// Determining Cedar policy IDs (sorted deterministically for audit logs).
    pub matched_policy_ids: Vec<String>,
}

/// Result of evaluating `dry_run = true` rules through the exact same Cedar v4.16.0 authorizer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DryRunEvalOutcome {
    /// Highest dry-run verdict that would have applied (`Some(Verdict::Deny)` or `Some(Verdict::Ask)`),
    /// or `None` if no `dry_run = true` rule matched.
    pub would_verdict: Option<Verdict>,
    /// Deterministic sorted list of matched dry-run rule identifiers.
    pub matched_rule_ids: Vec<String>,
}

/// Typed bind parameter placeholder corresponding to `?1..=?N` in [`LoweredTemporalQuery::sql`].
///
/// Designed to map 1-to-1 onto `icy_store_sqlite::TemporalBind` without string interpolation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TemporalBindParam {
    /// Bind the current call's `session_id` as `TEXT`.
    SessionId,
    /// Bind the current call's `agent_id` as `TEXT`.
    AgentId,
    /// Bind `now - Duration::seconds(window_secs)` as UTC Unix epoch milliseconds (`INTEGER`).
    WindowStartMillis {
        /// Sliding window duration in seconds.
        window_secs: u64,
    },
    /// Bind a static literal `TEXT` value (tool name, upstream name, or verdict string).
    LiteralText(String),
    /// Bind a static literal `INTEGER` value.
    LiteralInt(i64),
}

/// Deterministically lowered sliding-window temporal predicate ready for SQLite execution.
///
/// Contains ZERO runtime MFOTL/Dogwood interpretation: `sql` is a strictly read-only
/// `SELECT COUNT(*) FROM events WHERE ...` query with `?1, ?2, ...` positional placeholders.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoweredTemporalQuery {
    /// Unique temporal rule name from `icy.toml`.
    pub rule_name: String,
    /// Target agent pattern (`"*"` or concrete `agent_id`).
    pub target_agent: String,
    /// Target tool patterns gated by this temporal rule.
    pub target_tools: Vec<String>,
    /// Sliding window duration in seconds.
    pub window_secs: u64,
    /// Rule triggers when query count `>= threshold`.
    pub threshold: i64,
    /// Escalation verdict when triggered (`Ask` or `Deny`).
    pub verdict: Verdict,
    /// Partitioning scope (`Session` or `Agent`).
    pub scope: TemporalScope,
    /// Read-only parameterized SQLite query (`SELECT COUNT(*) FROM events WHERE ...`),
    /// containing no semicolons, comments, or DDL/DML keywords.
    pub sql: String,
    /// Ordered bind parameters matching `?1..=?N` in `sql`.
    pub binds: Vec<TemporalBindParam>,
}

impl LoweredTemporalQuery {
    /// Returns `true` if this temporal rule gates invocations of `(agent_id, namespaced_tool)`.
    pub fn applies_to(&self, agent_id: &str, namespaced_tool: &str) -> bool {
        if self.target_agent != "*" && self.target_agent != agent_id {
            return false;
        }
        self.target_tools
            .iter()
            .any(|pattern| tool_pattern_matches(pattern, namespaced_tool))
    }

    /// Returns `true` if the observed SQLite event count satisfies this rule's trigger threshold.
    #[inline]
    pub const fn is_triggered(&self, observed_count: i64) -> bool {
        observed_count >= self.threshold
    }
}

/// Compiled, validated policy bundle produced from `icy.toml` (and optional `extra_cedar_dir`).
#[derive(Clone, Debug)]
pub struct CompiledPolicyBundle {
    /// Canonical Cedar v4.16.0 schema.
    pub schema: Schema,
    /// Strict-validated Cedar policy set deciding whether a call is explicitly `Allow`ed.
    ///
    /// Permits `verdict = "allow"` rules (guarded by floor preconditions) and forbids
    /// `verdict = "ask"` rules, `verdict = "deny"` rules, and offline floor `π_0` forbids.
    pub allow_policies: PolicySet,
    /// Strict-validated Cedar policy set encoding hard-`Deny` rules and floor hard-denies
    /// (`spend_exceeded`). A `Decision::Allow` from `deny_policies` means the call is hard-denied.
    pub deny_policies: PolicySet,
    /// Strict-validated Cedar policy set encoding `dry_run = true, verdict = "ask"` rules.
    pub dry_run_ask_policies: PolicySet,
    /// Strict-validated Cedar policy set encoding `dry_run = true, verdict = "deny"` rules.
    pub dry_run_deny_policies: PolicySet,
    /// Offline safety floor policy set `π_0` against which `allow_policies` was proved.
    pub floor_policies: PolicySet,
    /// Deterministically lowered parameterized SQLite temporal queries from `[[temporal_rules]]`.
    pub temporal_queries: Vec<LoweredTemporalQuery>,
    /// Validated `icy.toml` configuration.
    pub config: IcyConfig,
    /// Number of policies loaded from `gateway.extra_cedar_dir`.
    pub extra_cedar_policy_count: usize,
    /// Load-time `cedar-policy-symcc` floor containment proof report (`Some` iff proven via
    /// [`compile_and_verify`] or [`compile_and_verify_file`]).
    pub symcc_proof: Option<SymccProofReport>,
}

impl CompiledPolicyBundle {
    /// Returns `true` if this bundle passed load-time `cedar-policy-symcc` containment proof.
    #[inline]
    pub const fn is_floor_verified(&self) -> bool {
        self.symcc_proof.is_some()
    }

    /// Classifies a namespaced MCP tool (`upstream__tool`) conservatively (fail-closed).
    pub fn tool_metadata(&self, namespaced_tool: &str) -> ToolMetadata {
        classify_tool(&self.config, namespaced_tool)
    }

    /// Returns `true` only if the owner marked `upstream`'s answers as trusted. A server that
    /// isn't in the config is untrusted.
    #[must_use]
    pub fn trusts_answers_from(&self, upstream: &str) -> bool {
        self.config
            .upstreams
            .get(upstream)
            .is_some_and(|u| u.answers == AnswerTrust::Trusted)
    }

    /// Operator-declared optional text fields of `namespaced_tool` (`field path -> data scopes`).
    pub fn declared_text_fields(&self, namespaced_tool: &str) -> BTreeMap<String, Vec<String>> {
        let Some((upstream, tool)) = namespaced_tool.split_once("__") else {
            return BTreeMap::new();
        };
        let Some(cfg) = self.config.upstreams.get(upstream) else {
            return BTreeMap::new();
        };
        cfg.declared_text_fields
            .iter()
            .filter_map(|(key, scopes)| {
                let (t, field) = key.split_once('.')?;
                (t == tool).then(|| (field.to_owned(), scopes.clone()))
            })
            .collect()
    }

    /// Returns `true` if the owner listed `namespaced_tool` under its upstream's `private_tools`.
    #[must_use]
    pub fn returns_private_content(&self, namespaced_tool: &str) -> bool {
        let Some((upstream, tool)) = namespaced_tool.split_once("__") else {
            return false;
        };
        self.config.upstreams.get(upstream).is_some_and(|u| {
            u.private_tools
                .iter()
                .any(|t| t == "*" || t == tool || t == namespaced_tool)
        })
    }

    /// Returns `true` if the owner listed `namespaced_tool` under its upstream's
    /// `ask_after_outside_text`.
    #[must_use]
    pub fn asks_after_outside_text(&self, namespaced_tool: &str) -> bool {
        let Some((upstream, tool)) = namespaced_tool.split_once("__") else {
            return false;
        };
        self.config.upstreams.get(upstream).is_some_and(|u| {
            u.ask_after_outside_text
                .iter()
                .any(|t| t == "*" || t == tool || t == namespaced_tool)
        })
    }

    /// Returns `true` if the operator listed `namespaced_tool` in `trusted_output_tools`.
    pub fn has_trusted_output(&self, namespaced_tool: &str) -> bool {
        namespaced_tool
            .split_once("__")
            .and_then(|(upstream, tool)| {
                let cfg = self.config.upstreams.get(upstream)?;
                Some(cfg.trusted_output_tools.iter().any(|t| t == tool))
            })
            .unwrap_or(false)
    }

    /// Returns `true` if `namespaced_tool` is classified as an external egress sink.
    pub fn is_egress(&self, namespaced_tool: &str) -> bool {
        self.tool_metadata(namespaced_tool).is_egress
    }

    /// Returns `true` if `namespaced_tool` is classified as a state-mutating sink.
    pub fn is_mutating(&self, namespaced_tool: &str) -> bool {
        self.tool_metadata(namespaced_tool).is_mutating
    }

    /// Returns `true` if `namespaced_tool`'s name says that it moves money, as in `create_refund`.
    /// A name that starts with a reading word, as in `list_payments`, doesn't count.
    #[must_use]
    pub fn moves_money(&self, namespaced_tool: &str) -> bool {
        moves_money(namespaced_tool)
    }

    /// Builds a schema-validated Cedar `(Request, Entities)` pair for `(agent_id, namespaced_tool, ctx)`.
    pub fn build_request_and_entities(
        &self,
        agent_id: &str,
        namespaced_tool: &str,
        ctx: &CedarEvalContext,
    ) -> Result<(Request, Entities), ConfigError> {
        if ctx.agent_id != agent_id {
            return Err(ConfigError::CedarEval(format!(
                "principal agent_id '{}' does not match context.agent_id '{}'",
                agent_id, ctx.agent_id
            )));
        }

        let agent_type = EntityTypeName::from_str(CEDAR_AGENT_ENTITY_TYPE)
            .map_err(|e| ConfigError::CedarEval(format!("invalid agent entity type: {e}")))?;
        let tool_type = EntityTypeName::from_str(CEDAR_TOOL_ENTITY_TYPE)
            .map_err(|e| ConfigError::CedarEval(format!("invalid tool entity type: {e}")))?;
        let action_uid = EntityUid::from_str(CEDAR_INVOKE_ACTION)
            .map_err(|e| ConfigError::CedarEval(format!("invalid invoke action UID: {e}")))?;

        let principal_uid = EntityUid::from_type_name_and_id(agent_type, EntityId::new(agent_id));
        let resource_uid =
            EntityUid::from_type_name_and_id(tool_type, EntityId::new(namespaced_tool));

        let ctx_json = serde_json::to_value(ctx).map_err(|e| {
            ConfigError::CedarEval(format!("failed to serialize Cedar context: {e}"))
        })?;
        let context = Context::from_json_value(ctx_json, Some((&self.schema, &action_uid)))
            .map_err(|e| ConfigError::CedarEval(format!("invalid Cedar context: {e}")))?;

        let meta = self.tool_metadata(namespaced_tool);
        let agent_entity = Entity::with_uid(principal_uid.clone());
        let tool_attrs = HashMap::from([
            (
                "upstream".to_string(),
                RestrictedExpression::new_string(meta.upstream),
            ),
            (
                "namespaced_name".to_string(),
                RestrictedExpression::new_string(meta.namespaced_name),
            ),
            (
                "is_egress".to_string(),
                RestrictedExpression::new_bool(meta.is_egress),
            ),
            (
                "is_mutating".to_string(),
                RestrictedExpression::new_bool(meta.is_mutating),
            ),
        ]);
        let tool_entity = Entity::new(resource_uid.clone(), tool_attrs, HashSet::new())
            .map_err(|e| ConfigError::CedarEval(format!("failed to construct Tool entity: {e}")))?;

        let entities = Entities::from_entities([agent_entity, tool_entity], Some(&self.schema))
            .map_err(|e| ConfigError::CedarEval(format!("invalid Cedar entity store: {e}")))?;

        let request = Request::new(
            principal_uid,
            action_uid,
            resource_uid,
            context,
            Some(&self.schema),
        )
        .map_err(|e| ConfigError::CedarEval(format!("invalid Cedar request: {e}")))?;

        Ok((request, entities))
    }

    /// Evaluates `deny_policies` then `allow_policies` using Cedar v4.16.0 and maps the result
    /// onto `Verdict::{Allow, Ask, Deny}` with fail-closed fallback to `config.gateway.default_verdict`.
    pub fn evaluate(
        &self,
        agent_id: &str,
        namespaced_tool: &str,
        ctx: &CedarEvalContext,
    ) -> Result<CedarEvalOutcome, ConfigError> {
        let (request, entities) =
            self.build_request_and_entities(agent_id, namespaced_tool, ctx)?;
        let authorizer = Authorizer::new();

        // 1. Check hard-deny policies first (monotone: Deny overrides Ask and Allow).
        let deny_resp = authorizer.is_authorized(&request, &self.deny_policies, &entities);
        if deny_resp.diagnostics().errors().next().is_some() {
            return Ok(CedarEvalOutcome {
                verdict: Verdict::Deny,
                hard_denied: true,
                matched_policy_ids: vec!["icy_internal_eval_error_fail_closed".to_string()],
            });
        }
        if deny_resp.decision() == Decision::Allow {
            let mut matched: Vec<String> = deny_resp
                .diagnostics()
                .reason()
                .map(ToString::to_string)
                .collect();
            matched.sort();
            return Ok(CedarEvalOutcome {
                verdict: Verdict::Deny,
                hard_denied: true,
                matched_policy_ids: matched,
            });
        }

        // 2. Check allow policies (forbid overrides permit; default-deny falls back to default_verdict).
        let allow_resp = authorizer.is_authorized(&request, &self.allow_policies, &entities);
        let mut matched: Vec<String> = allow_resp
            .diagnostics()
            .reason()
            .map(ToString::to_string)
            .collect();
        matched.sort();

        if allow_resp.diagnostics().errors().next().is_some() {
            return Ok(CedarEvalOutcome {
                verdict: self.config.gateway.default_verdict.compose(Verdict::Ask),
                hard_denied: false,
                matched_policy_ids: matched,
            });
        }

        let verdict = match allow_resp.decision() {
            Decision::Allow => Verdict::Allow,
            Decision::Deny => self.config.gateway.default_verdict.compose(Verdict::Ask),
        };

        Ok(CedarEvalOutcome {
            verdict,
            hard_denied: false,
            matched_policy_ids: matched,
        })
    }

    /// Evaluates `dry_run = true` rules through the exact same Cedar v4.16.0 authorizer
    /// without affecting live enforcement verdicts.
    pub fn evaluate_dry_run(
        &self,
        agent_id: &str,
        namespaced_tool: &str,
        ctx: &CedarEvalContext,
    ) -> Result<DryRunEvalOutcome, ConfigError> {
        if self.dry_run_deny_policies.is_empty() && self.dry_run_ask_policies.is_empty() {
            return Ok(DryRunEvalOutcome::default());
        }

        let (request, entities) =
            self.build_request_and_entities(agent_id, namespaced_tool, ctx)?;
        let authorizer = Authorizer::new();

        let mut matched: Vec<String> = Vec::new();
        let mut would_verdict: Option<Verdict> = None;

        if !self.dry_run_deny_policies.is_empty() {
            let deny_resp =
                authorizer.is_authorized(&request, &self.dry_run_deny_policies, &entities);
            if deny_resp.diagnostics().errors().next().is_none()
                && deny_resp.decision() == Decision::Allow
            {
                would_verdict = Some(Verdict::Deny);
                matched.extend(deny_resp.diagnostics().reason().map(ToString::to_string));
            }
        }

        if !self.dry_run_ask_policies.is_empty() {
            let ask_resp =
                authorizer.is_authorized(&request, &self.dry_run_ask_policies, &entities);
            if ask_resp.diagnostics().errors().next().is_none()
                && ask_resp.decision() == Decision::Allow
            {
                would_verdict = Some(match would_verdict {
                    Some(existing) => existing.compose(Verdict::Ask),
                    None => Verdict::Ask,
                });
                matched.extend(ask_resp.diagnostics().reason().map(ToString::to_string));
            }
        }

        matched.sort();
        matched.dedup();
        Ok(DryRunEvalOutcome {
            would_verdict,
            matched_rule_ids: matched,
        })
    }

    /// Evaluates Cedar policies and composes any triggered temporal-rule verdict monotonically.
    pub fn evaluate_with_temporal_verdict(
        &self,
        agent_id: &str,
        namespaced_tool: &str,
        ctx: &CedarEvalContext,
        temporal_verdict: Option<Verdict>,
    ) -> Result<CedarEvalOutcome, ConfigError> {
        let mut effective_ctx = ctx.clone();
        if temporal_verdict.is_some() {
            effective_ctx.temporal_triggered = true;
        }
        let mut outcome = self.evaluate(agent_id, namespaced_tool, &effective_ctx)?;
        if let Some(tv) = temporal_verdict {
            outcome.verdict = outcome.verdict.compose(tv);
            if outcome.verdict == Verdict::Deny {
                outcome.hard_denied = true;
            }
        }
        Ok(outcome)
    }
}

/// Builds and parses the canonical Cedar v4.16.0 schema for `icy`.
pub fn build_canonical_schema() -> Result<Schema, ConfigError> {
    let (schema, warnings) = Schema::from_cedarschema_str(CEDAR_SCHEMA_SRC).map_err(Box::new)?;
    for warning in warnings {
        tracing::warn!(%warning, "Cedar schema warning");
    }
    Ok(schema)
}

/// Builds and strict-validates the offline safety floor policy set `π_0`.
///
/// `π_0` permits only non-violating invocations and explicitly forbids:
/// - `context.rule_of_two && (resource.is_egress || resource.is_mutating)`
/// - `context.spend_exceeded`
/// - `context.temporal_triggered`
pub fn build_floor_policy_set() -> Result<PolicySet, ConfigError> {
    let schema = build_canonical_schema()?;
    let mut pset = PolicySet::new();
    add_named_policy(
        &mut pset,
        FLOOR_PERMIT_BASELINE_ID,
        FLOOR_PERMIT_BASELINE_SRC,
    )?;
    add_named_policy(
        &mut pset,
        FLOOR_FORBID_RULE_OF_TWO_ID,
        FLOOR_FORBID_RULE_OF_TWO_SRC,
    )?;
    add_named_policy(
        &mut pset,
        FLOOR_FORBID_SPEND_EXCEEDED_ID,
        FLOOR_FORBID_SPEND_EXCEEDED_SRC,
    )?;
    add_named_policy(
        &mut pset,
        FLOOR_FORBID_TEMPORAL_TRIGGERED_ID,
        FLOOR_FORBID_TEMPORAL_TRIGGERED_SRC,
    )?;
    validate_strict(&schema, &pset, "floor policy set π_0")?;
    Ok(pset)
}

struct UnverifiedCompilation {
    bundle: CompiledPolicyBundle,
    unmasked_candidate_allow: PolicySet,
    extra_cedar_pset: Option<PolicySet>,
}

/// Primary load-time entry point: parses `icy.toml`, validates all fail-closed invariants,
/// compiles Cedar v4.16.0 policies and parameterized SQLite temporal queries, strict-validates
/// all policies against the canonical schema, and formally proves `A(candidate) ⊆ A(π_0)` using
/// `cedar-policy-symcc = "0.10.0"` + live `cvc5`.
pub async fn compile_and_verify(
    toml_str: &str,
    base_dir: Option<&Path>,
) -> Result<CompiledPolicyBundle, ConfigError> {
    let mut compiled = compile_internal(toml_str, base_dir)?;

    // 1. If extra_cedar_dir loaded any policies, verify them standalone against π_0 so even a
    //    floor-violating permit shadowed by an icy.toml deny rule is caught and rejected.
    if let Some(extra_pset) = &compiled.extra_cedar_pset {
        verify_bounded_by_floor_with_context(
            &compiled.bundle.schema,
            extra_pset,
            &compiled.bundle.floor_policies,
            "extra_cedar_dir policy attempts to relax offline floor π_0",
        )
        .await?;
    }

    // 2. Prove that the unmasked candidate allow set (icy.toml rules + extra_cedar_dir,
    //    WITHOUT defense-in-depth floor forbids masking permits) is strictly contained in π_0.
    let report = verify_bounded_by_floor_with_context(
        &compiled.bundle.schema,
        &compiled.unmasked_candidate_allow,
        &compiled.bundle.floor_policies,
        "compiled allow policy set attempts to relax offline floor π_0",
    )
    .await?;

    compiled.bundle.symcc_proof = Some(report);
    Ok(compiled.bundle)
}

/// Reads an `icy.toml` file from disk and runs [`compile_and_verify`] resolving relative
/// `extra_cedar_dir` paths against `path.parent()`.
pub async fn compile_and_verify_file(path: &Path) -> Result<CompiledPolicyBundle, ConfigError> {
    let toml_str = tokio::fs::read_to_string(path)
        .await
        .map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    compile_and_verify(&toml_str, path.parent()).await
}

/// Internal/offline inspection compiler that skips `cedar-policy-symcc` SMT verification.
///
/// **Security notice:** Do NOT use this function to load production gateway policies; always use
/// [`compile_and_verify`] or [`compile_and_verify_file`] so floor containment `A(P) ⊆ A(π_0)` is
/// formally proved at load time. Bundles returned here have `symcc_proof == None`.
pub fn compile_without_symcc(
    toml_str: &str,
    base_dir: Option<&Path>,
) -> Result<CompiledPolicyBundle, ConfigError> {
    Ok(compile_internal(toml_str, base_dir)?.bundle)
}

fn compile_internal(
    toml_str: &str,
    base_dir: Option<&Path>,
) -> Result<UnverifiedCompilation, ConfigError> {
    let config = parse_config(toml_str)?;
    let schema = build_canonical_schema()?;
    let floor_policies = build_floor_policy_set()?;

    let mut unmasked_candidate_allow = PolicySet::new();
    let mut deny_policies = PolicySet::new();
    let mut dry_run_ask_policies = PolicySet::new();
    let mut dry_run_deny_policies = PolicySet::new();

    // Floor hard-deny for spend_exceeded in deny_policies.
    add_named_policy(
        &mut deny_policies,
        FLOOR_HARD_DENY_SPEND_EXCEEDED_ID,
        FLOOR_HARD_DENY_SPEND_EXCEEDED_SRC,
    )?;

    let enforce_new_payee = config.new_payee_requires_ask();

    for (idx, rule) in config.rules.iter().enumerate() {
        if rule.dry_run {
            compile_dry_run_rule(
                idx,
                rule,
                &mut dry_run_ask_policies,
                &mut dry_run_deny_policies,
            )?;
        } else {
            compile_rule(
                idx,
                rule,
                enforce_new_payee,
                &mut unmasked_candidate_allow,
                &mut deny_policies,
            )?;
        }
    }

    // Load optional extra_cedar_dir policies fail-closed.
    let (extra_cedar_pset, extra_cedar_policy_count) =
        if let Some(extra_dir) = config.resolve_extra_cedar_dir(base_dir)? {
            let (extra_pset, count) = load_extra_cedar_policies(&extra_dir)?;
            if count > 0 {
                validate_strict(&schema, &extra_pset, "extra_cedar_dir policies")?;
                let mut sorted: Vec<Policy> = extra_pset.policies().cloned().collect();
                sorted.sort_by_key(|a| a.id().to_string());
                for policy in sorted {
                    unmasked_candidate_allow.add(policy).map_err(Box::new)?;
                }
                (Some(extra_pset), count)
            } else {
                (None, 0)
            }
        } else {
            (None, 0)
        };

    // Strict-validate live and dry-run policy sets before any SMT call.
    validate_strict(
        &schema,
        &unmasked_candidate_allow,
        "unmasked candidate allow policies",
    )?;
    validate_strict(&schema, &deny_policies, "deny policies")?;
    validate_strict(&schema, &dry_run_ask_policies, "dry_run ask policies")?;
    validate_strict(&schema, &dry_run_deny_policies, "dry_run deny policies")?;

    // Build defense-in-depth runtime allow_policies by appending explicit floor forbids
    // (proven equivalent to unmasked_candidate_allow once SymCC proves containment in π_0).
    let mut allow_policies = unmasked_candidate_allow.clone();
    add_named_policy(
        &mut allow_policies,
        FLOOR_FORBID_RULE_OF_TWO_ID,
        FLOOR_FORBID_RULE_OF_TWO_SRC,
    )?;
    add_named_policy(
        &mut allow_policies,
        FLOOR_FORBID_SPEND_EXCEEDED_ID,
        FLOOR_FORBID_SPEND_EXCEEDED_SRC,
    )?;
    add_named_policy(
        &mut allow_policies,
        FLOOR_FORBID_TEMPORAL_TRIGGERED_ID,
        FLOOR_FORBID_TEMPORAL_TRIGGERED_SRC,
    )?;
    add_named_policy(
        &mut allow_policies,
        FLOOR_FORBID_UNDECLARED_TEXT_ID,
        FLOOR_FORBID_UNDECLARED_TEXT_SRC,
    )?;
    if enforce_new_payee {
        add_named_policy(
            &mut allow_policies,
            FLOOR_FORBID_NEW_PAYEE_ID,
            FLOOR_FORBID_NEW_PAYEE_SRC,
        )?;
    }
    validate_strict(&schema, &allow_policies, "final allow policies")?;

    // Lower [[temporal_rules]] deterministically into parameterized SQLite queries.
    let temporal_queries: Vec<LoweredTemporalQuery> = config
        .temporal_rules
        .iter()
        .map(lower_temporal_rule)
        .collect::<Result<Vec<_>, _>>()?;

    let bundle = CompiledPolicyBundle {
        schema,
        allow_policies,
        deny_policies,
        dry_run_ask_policies,
        dry_run_deny_policies,
        floor_policies,
        temporal_queries,
        config,
        extra_cedar_policy_count,
        symcc_proof: None,
    };

    Ok(UnverifiedCompilation {
        bundle,
        unmasked_candidate_allow,
        extra_cedar_pset,
    })
}

fn compile_dry_run_rule(
    idx: usize,
    rule: &PolicyRule,
    dry_run_ask_pset: &mut PolicySet,
    dry_run_deny_pset: &mut PolicySet,
) -> Result<(), ConfigError> {
    let principal_clause = if rule.agent == "*" {
        "principal".to_string()
    } else {
        format!(
            "principal == {}::{}",
            CEDAR_AGENT_ENTITY_TYPE,
            cedar_string_literal(&rule.agent)
        )
    };

    let tool_predicate = build_cedar_tool_predicate(&rule.tools)?;
    let policy_id = match &rule.name {
        Some(name) => format!("icy_dry_run_{name}"),
        None => format!("icy_dry_run_rule_{idx}"),
    };
    let match_src = format!(
        "permit (\n    {principal_clause},\n    action == {CEDAR_INVOKE_ACTION},\n    resource\n) when {{\n    {tool_predicate}\n}};"
    );

    match rule.verdict {
        Verdict::Allow => Err(ConfigError::Validation(format!(
            "rules[{idx}]: dry_run = true is forbidden on verdict = 'allow' (cannot override offline floor π_0)"
        ))),
        Verdict::Ask => add_named_policy(dry_run_ask_pset, &policy_id, &match_src),
        Verdict::Deny => add_named_policy(dry_run_deny_pset, &policy_id, &match_src),
    }
}

fn compile_rule(
    idx: usize,
    rule: &PolicyRule,
    enforce_new_payee: bool,
    allow_pset: &mut PolicySet,
    deny_pset: &mut PolicySet,
) -> Result<(), ConfigError> {
    let principal_clause = if rule.agent == "*" {
        "principal".to_string()
    } else {
        format!(
            "principal == {}::{}",
            CEDAR_AGENT_ENTITY_TYPE,
            cedar_string_literal(&rule.agent)
        )
    };

    let tool_predicate = build_cedar_tool_predicate(&rule.tools)?;

    match rule.verdict {
        Verdict::Allow => {
            let mut guards = vec![
                tool_predicate,
                "!(context.rule_of_two && (resource.is_egress || resource.is_mutating))"
                    .to_string(),
                "!((context.taint_untrusted && context.taint_sensitive) && (resource.is_egress || resource.is_mutating))"
                    .to_string(),
                "!context.spend_exceeded".to_string(),
                "!context.temporal_triggered".to_string(),
                "!context.undeclared_text".to_string(),
            ];
            if enforce_new_payee {
                guards.push("!context.new_payee".to_string());
            }

            let src = format!(
                "permit (\n    {principal_clause},\n    action == {CEDAR_INVOKE_ACTION},\n    resource\n) when {{\n    {}\n}};",
                guards.join("\n    && ")
            );
            add_named_policy(allow_pset, &format!("icy_rule_{idx}_allow"), &src)?;
        }
        Verdict::Ask => {
            // Forbid in allow_pset so Ask monotonically overrides any Allow rule (Allow < Ask).
            let src = format!(
                "forbid (\n    {principal_clause},\n    action == {CEDAR_INVOKE_ACTION},\n    resource\n) when {{\n    {tool_predicate}\n}};"
            );
            add_named_policy(allow_pset, &format!("icy_rule_{idx}_ask"), &src)?;
        }
        Verdict::Deny => {
            // Forbid in allow_pset AND permit in deny_pset so Deny monotonically overrides Allow & Ask.
            let forbid_src = format!(
                "forbid (\n    {principal_clause},\n    action == {CEDAR_INVOKE_ACTION},\n    resource\n) when {{\n    {tool_predicate}\n}};"
            );
            add_named_policy(allow_pset, &format!("icy_rule_{idx}_deny"), &forbid_src)?;

            let hard_deny_src = format!(
                "permit (\n    {principal_clause},\n    action == {CEDAR_INVOKE_ACTION},\n    resource\n) when {{\n    {tool_predicate}\n}};"
            );
            add_named_policy(
                deny_pset,
                &format!("icy_rule_{idx}_hard_deny"),
                &hard_deny_src,
            )?;
        }
    }

    Ok(())
}

fn build_cedar_tool_predicate(tools: &[String]) -> Result<String, ConfigError> {
    let mut terms = Vec::with_capacity(tools.len());
    for raw in tools {
        match validate_tool_pattern(raw).map_err(ConfigError::Validation)? {
            ToolPattern::Any => return Ok("true".to_string()),
            ToolPattern::UpstreamWildcard(upstream) => {
                terms.push(format!(
                    "resource.upstream == {}",
                    cedar_string_literal(upstream)
                ));
            }
            ToolPattern::Exact { namespaced, .. } => {
                terms.push(format!(
                    "resource.namespaced_name == {}",
                    cedar_string_literal(namespaced)
                ));
            }
        }
    }
    if terms.is_empty() {
        return Err(ConfigError::Validation(
            "cannot build Cedar predicate for empty tools list".to_string(),
        ));
    }
    Ok(format!("({})", terms.join(" || ")))
}

fn lower_temporal_rule(rule: &TemporalRule) -> Result<LoweredTemporalQuery, ConfigError> {
    let threshold = i64::try_from(rule.threshold).map_err(|_| {
        ConfigError::Validation(format!(
            "temporal_rules[{}].threshold exceeds i64::MAX",
            rule.name
        ))
    })?;

    let mut binds: Vec<TemporalBindParam> = Vec::new();
    let mut clauses: Vec<String> = Vec::new();

    // 1. Scope predicate (?1).
    match rule.scope {
        TemporalScope::Session => {
            binds.push(TemporalBindParam::SessionId);
            clauses.push(format!("session_id = ?{}", binds.len()));
        }
        TemporalScope::Agent => {
            binds.push(TemporalBindParam::AgentId);
            clauses.push(format!("agent_id = ?{}", binds.len()));
        }
    }

    // 2. Sliding-window timestamp cutoff (?2) against `events.created_at` (epoch millis INTEGER).
    binds.push(TemporalBindParam::WindowStartMillis {
        window_secs: rule.window_secs,
    });
    clauses.push(format!("created_at >= ?{}", binds.len()));

    // 3. Historical watched tool filter (defaults to `rule.tools` when `watch_tools` is omitted).
    let watched = rule.watch_tools.as_deref().unwrap_or(&rule.tools);
    let mut tool_clauses: Vec<String> = Vec::new();
    let mut watch_all_tools = false;
    for pattern in watched {
        match validate_tool_pattern(pattern).map_err(ConfigError::Validation)? {
            ToolPattern::Any => {
                watch_all_tools = true;
                break;
            }
            ToolPattern::UpstreamWildcard(upstream) => {
                binds.push(TemporalBindParam::LiteralText(upstream.to_string()));
                tool_clauses.push(format!("upstream = ?{}", binds.len()));
            }
            ToolPattern::Exact { namespaced, .. } => {
                binds.push(TemporalBindParam::LiteralText(namespaced.to_string()));
                tool_clauses.push(format!("namespaced_tool = ?{}", binds.len()));
            }
        }
    }
    if !watch_all_tools && !tool_clauses.is_empty() {
        clauses.push(format!("({})", tool_clauses.join(" OR ")));
    }

    // 4. Historical verdict filter.
    // When `watch_verdicts` is omitted, exclude `'deny'` events by default so refused calls
    // (policy denials, Ring-0 denials, owner-denied/timed-out asks) do not exhaust rate-limit
    // budgets and lock out subsequent allowed calls. Owners can still opt in to counting denials
    // by specifying `watch_verdicts = ["deny"]` (or `["allow", "ask", "deny"]`).
    if let Some(verdicts) = &rule.watch_verdicts {
        let mut placeholders = Vec::with_capacity(verdicts.len());
        for verdict in verdicts {
            let v_str = match verdict {
                Verdict::Allow => "allow",
                Verdict::Ask => "ask",
                Verdict::Deny => "deny",
            };
            binds.push(TemporalBindParam::LiteralText(v_str.to_string()));
            placeholders.push(format!("?{}", binds.len()));
        }
        clauses.push(format!("verdict IN ({})", placeholders.join(", ")));
    } else {
        binds.push(TemporalBindParam::LiteralText("deny".to_string()));
        clauses.push(format!("verdict != ?{}", binds.len()));
    }

    let sql = format!(
        "SELECT COUNT(*) FROM events WHERE {}",
        clauses.join(" AND ")
    );

    Ok(LoweredTemporalQuery {
        rule_name: rule.name.clone(),
        target_agent: rule.agent.clone(),
        target_tools: rule.tools.clone(),
        window_secs: rule.window_secs,
        threshold,
        verdict: rule.verdict,
        scope: rule.scope,
        sql,
        binds,
    })
}

fn add_named_policy(pset: &mut PolicySet, id: &str, src: &str) -> Result<(), ConfigError> {
    let policy = Policy::parse(Some(PolicyId::new(id)), src).map_err(Box::new)?;
    pset.add(policy).map_err(Box::new)?;
    Ok(())
}

fn validate_strict(schema: &Schema, pset: &PolicySet, label: &str) -> Result<(), ConfigError> {
    let validator = Validator::new(schema.clone());
    let result = validator.validate(pset, ValidationMode::Strict);
    if !result.validation_passed() {
        let errors: Vec<String> = result
            .validation_errors()
            .map(|err| format!("{}: {err}", err.policy_id()))
            .collect();
        return Err(ConfigError::CedarValidation(format!(
            "{label} failed strict Cedar validation: {}",
            errors.join("; ")
        )));
    }
    Ok(())
}

fn cedar_string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn tool_pattern_matches(pattern: &str, namespaced_tool: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(upstream_prefix) = pattern.strip_suffix("__*") {
        return namespaced_tool
            .split_once("__")
            .is_some_and(|(upstream, _)| upstream == upstream_prefix);
    }
    pattern == namespaced_tool
}

/// Conservatively classifies an MCP tool into `{is_egress, is_mutating}` metadata.
///
/// Fails closed: malformed or unrecognized tools default to `is_egress = true, is_mutating = true`
/// so the Rule-of-Two gate never misses an external egress or state-mutating sink.
pub fn classify_tool(config: &IcyConfig, namespaced_tool: &str) -> ToolMetadata {
    const SHELL_UPSTREAMS: &[&str] = &[
        "shell",
        "sh",
        "bash",
        "zsh",
        "cmd",
        "powershell",
        "exec",
        "terminal",
        "process",
        "code",
        "python",
        "node",
    ];

    const NETWORK_UPSTREAMS: &[&str] = &[
        "http", "https", "fetch", "web", "curl", "net", "network", "browser", "webhook", "dns",
        "socket", "ssh", "scp", "sftp", "ftp",
    ];

    const PAYMENT_UPSTREAMS: &[&str] = &[
        "pay", "payment", "payments", "stripe", "bank", "banking", "wallet", "billing", "crypto",
        "treasury",
    ];

    // Unconditional egress action verbs (trigger egress even if combined with a read verb,
    // e.g. `read_and_send`).
    const EGRESS_ACTION_VERBS: &[&str] = &[
        "send",
        "post",
        "upload",
        "publish",
        "push",
        "export",
        "share",
        "forward",
        "reply",
        "notify",
        "alert",
        "broadcast",
        "fetch",
        "curl",
        "wget",
        "request",
        "connect",
        "dial",
        "pay",
        "wire",
        "remit",
        "invite",
        "sync",
        "exfil",
        "submit",
        "charge",
        "refund",
    ];

    // Tokens that indicate egress when used as the primary action verb (e.g. `slack__message`,
    // `gmail__email`, `bank__transfer`, `github__comment`), but may appear as a passive noun
    // object after a pure read-only verb (e.g. `gmail__read_message`, `github__get_comment`).
    const EGRESS_NOUN_OR_VERBS: &[&str] = &[
        "email", "mail", "message", "dm", "tweet", "webhook", "http", "transfer", "comment",
    ];

    // Unconditional mutating action verbs.
    const MUTATING_ACTION_VERBS: &[&str] = &[
        "write",
        "create",
        "edit",
        "update",
        "modify",
        "patch",
        "put",
        "post",
        "delete",
        "remove",
        "rm",
        "unlink",
        "rmdir",
        "truncate",
        "append",
        "mkdir",
        "mv",
        "move",
        "rename",
        "copy",
        "cp",
        "chmod",
        "chown",
        "set",
        "insert",
        "upsert",
        "drop",
        "alter",
        "exec",
        "execute",
        "run",
        "spawn",
        "kill",
        "stop",
        "start",
        "restart",
        "deploy",
        "install",
        "uninstall",
        "commit",
        "merge",
        "rebase",
        "reset",
        "checkout",
        "push",
        "tag",
        "send",
        "reply",
        "forward",
        "publish",
        "pay",
        "wire",
        "remit",
        "charge",
        "refund",
        "approve",
        "revoke",
        "grant",
        "add",
        "clear",
        "purge",
        "wipe",
        "format",
        "archive",
        "trash",
        "mark",
        "label",
        "upload",
        "submit",
        "invite",
        "share",
    ];

    const READ_ONLY_VERBS: &[&str] = &[
        "read",
        "list",
        "get",
        "stat",
        "ls",
        "dir",
        "search",
        "find",
        "grep",
        "cat",
        "head",
        "tail",
        "info",
        "inspect",
        "describe",
        "show",
        "view",
        "count",
        "check",
        "exists",
        "tree",
        "pwd",
        "status",
        "diff",
        "log",
        "version",
        "help",
        "schema",
        "capabilities",
        "ping",
        "select",
        "query",
        "lookup",
        "whoami",
        "balance",
    ];

    let Some((upstream, tool)) = namespaced_tool.split_once("__") else {
        return ToolMetadata {
            upstream: String::new(),
            tool: String::new(),
            namespaced_name: namespaced_tool.to_string(),
            is_egress: true,
            is_mutating: true,
        };
    };

    if upstream.is_empty() || tool.is_empty() {
        return ToolMetadata {
            upstream: upstream.to_string(),
            tool: tool.to_string(),
            namespaced_name: namespaced_tool.to_string(),
            is_egress: true,
            is_mutating: true,
        };
    }

    let (explicit_egress, explicit_mutating) = config
        .upstreams
        .get(upstream)
        .map(|u| {
            let eg = u
                .egress_tools
                .iter()
                .any(|t| t == "*" || t == tool || t == namespaced_tool);
            let mt = u
                .mutating_tools
                .iter()
                .any(|t| t == "*" || t == tool || t == namespaced_tool);
            (eg, mt)
        })
        .unwrap_or((false, false));

    let upstream_lc = upstream.to_ascii_lowercase();
    let is_shell_upstream = SHELL_UPSTREAMS.contains(&upstream_lc.as_str());
    let is_network_upstream = NETWORK_UPSTREAMS.contains(&upstream_lc.as_str());
    let is_payment_upstream = PAYMENT_UPSTREAMS.contains(&upstream_lc.as_str());

    let tokens = tokenize_tool_name(tool);

    let (is_egress, is_mutating) = if is_shell_upstream {
        (true, true)
    } else {
        let leading_read_only = tokens
            .first()
            .is_some_and(|first| READ_ONLY_VERBS.contains(&first.as_str()));
        let has_egress_action = tokens
            .iter()
            .any(|t| EGRESS_ACTION_VERBS.contains(&t.as_str()));
        let has_mutating_action = tokens
            .iter()
            .any(|t| MUTATING_ACTION_VERBS.contains(&t.as_str()));
        let has_noun_or_verb_egress = tokens
            .iter()
            .any(|t| EGRESS_NOUN_OR_VERBS.contains(&t.as_str()));

        let is_recognized_read_only =
            leading_read_only && !has_egress_action && !has_mutating_action;

        let is_egress = explicit_egress
            || is_network_upstream
            || has_egress_action
            || (!is_recognized_read_only && has_noun_or_verb_egress)
            || (is_payment_upstream && !is_recognized_read_only)
            || (!is_recognized_read_only && !has_mutating_action);

        let is_mutating = explicit_mutating || has_mutating_action || !is_recognized_read_only;

        (is_egress, is_mutating)
    };

    ToolMetadata {
        upstream: upstream.to_string(),
        tool: tool.to_string(),
        namespaced_name: namespaced_tool.to_string(),
        is_egress,
        is_mutating,
    }
}

fn moves_money(namespaced_tool: &str) -> bool {
    const MONEY_VERBS: &[&str] = &[
        "pay",
        "pays",
        "payment",
        "payments",
        "payout",
        "payouts",
        "refund",
        "refunds",
        "charge",
        "charges",
        "remit",
        "transfer",
        "transfers",
        "withdraw",
        "withdrawal",
        "purchase",
        "purchases",
        "buy",
        "reimburse",
        "disburse",
        "donate",
        "tip",
        "topup",
    ];
    const READING_WORDS: &[&str] = &[
        "read", "list", "get", "search", "find", "show", "view", "describe", "count", "check",
        "query", "lookup", "fetch", "retrieve", "estimate", "preview",
    ];
    let tool = namespaced_tool
        .split_once("__")
        .map_or(namespaced_tool, |(_, tool)| tool);
    let words = tokenize_tool_name(tool);
    let reads = words
        .first()
        .is_some_and(|w| READING_WORDS.contains(&w.as_str()));
    !reads && words.iter().any(|w| MONEY_VERBS.contains(&w.as_str()))
}

/// Splits a tool identifier into lowercase words across separators (`_`, `-`, `.`) and
/// camelCase/PascalCase/acronym boundaries before lowercasing.
fn tokenize_tool_name(tool: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for segment in tool.split(['_', '-', '.']) {
        if segment.is_empty() {
            continue;
        }
        let chars: Vec<char> = segment.chars().collect();
        let mut current = String::new();
        for i in 0..chars.len() {
            let ch = chars[i];
            let starts_new_word = if i == 0 {
                false
            } else {
                let prev = chars[i - 1];
                let next = chars.get(i + 1).copied();
                let camel_boundary =
                    (prev.is_lowercase() || prev.is_ascii_digit()) && ch.is_uppercase();
                let acronym_boundary = prev.is_uppercase()
                    && ch.is_uppercase()
                    && next.is_some_and(char::is_lowercase);
                camel_boundary || acronym_boundary
            };
            if starts_new_word && !current.is_empty() {
                tokens.push(current.to_ascii_lowercase());
                current.clear();
            }
            current.push(ch);
        }
        if !current.is_empty() {
            tokens.push(current.to_ascii_lowercase());
        }
    }
    tokens
}
