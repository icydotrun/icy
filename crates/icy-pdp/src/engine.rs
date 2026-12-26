//! Deterministic Policy Decision Point engine (`PdpEngine`).
//!
//! Combines:
//! 1. Load-time `cedar-policy-symcc` floor-verification gating (zero hot-path SMT),
//! 2. Dogwood-lowered parameterized SQLite temporal query evaluation,
//! 3. 2-axis taint lattice resolution & persistent file/memory taint propagation,
//! 4. Exact `rust_decimal::Decimal` sliding-window spend quota & new-payee evaluation,
//! 5. Reused `cedar-policy = "4.16.0"` hot-path evaluation (target < 50 µs),
//! 6. Rule-of-Two hard gate & strictly monotone verdict composition (`Verdict::compose`).

use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName, EntityUid, PolicyId,
    Request, RestrictedExpression,
};
use chrono::{DateTime, Duration, Utc};
use icy_config::{
    CEDAR_AGENT_ENTITY_TYPE, CEDAR_INVOKE_ACTION, CEDAR_TOOL_ENTITY_TYPE, CedarEvalContext,
    CedarEvalOutcome, CompiledPolicyBundle, DryRunEvalOutcome, SpendCapsConfig,
};
use icy_store_sqlite::{ArtifactKind, SqliteStore, StoreError, validate_readonly_temporal_sql};
use icy_types::{
    AskMode, CanonicalCall, DecisionStatus, MoneyAmount, ProvenanceEntry, RuleOfTwoMode,
    SensitivityLevel, TaintState, TrustLevel, Verdict,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::PdpError;
use crate::loop_brake::{LoopBrake, LoopBrakeGuard, ReservationToken};
use crate::taint::{
    persist_post_verdict_taint, propagate_session_taint_to_artifact, resolve_call_taint,
    rule_of_two_floor_verdict, rule_of_two_triggers,
};
use crate::temporal::evaluate_temporal_queries;

/// Rolling daily window duration (24 hours) used for per-agent and per-user spend caps.
const DAILY_SPEND_WINDOW_SECS: i64 = 86_400;

/// Input request supplied to [`PdpEngine::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PdpRequest {
    /// Canonicalized MCP tool call produced by `icy-canon`.
    pub call: CanonicalCall,
    /// Ring-0 verdict produced by `icy-canon`. PDP strictly composes monotonically via
    /// `Verdict::compose(ring0_verdict, pdp_verdict)` and NEVER downgrades `ring0_verdict`.
    pub ring0_verdict: Verdict,
    /// Optional authenticated owner/user identifier (used for per-user daily spend caps and
    /// known-payee verification).
    #[serde(default)]
    pub user_id: Option<String>,
    /// Optional canonicalized payee identifier for monetary calls.
    #[serde(default)]
    pub payee: Option<String>,
    /// Persistent agent memory keys read or referenced by this call (`ArtifactKind::Memory`).
    #[serde(default)]
    pub memory_keys_read: Vec<String>,
    /// Optional taint observation directly attached to this call's inputs.
    #[serde(default)]
    pub incoming_taint: Option<TaintState>,
    /// Optional unbounded text fields this call populates without an operator declaration,
    /// computed by `icy-canon` from the pinned schema (never by a model or tool result).
    #[serde(default)]
    pub undeclared_text_fields: Vec<String>,
}

impl PdpRequest {
    /// Creates a minimal [`PdpRequest`] for `call` and `ring0_verdict`.
    #[must_use]
    pub fn new(call: CanonicalCall, ring0_verdict: Verdict) -> Self {
        Self {
            call,
            ring0_verdict,
            user_id: None,
            payee: None,
            memory_keys_read: Vec::new(),
            incoming_taint: None,
            undeclared_text_fields: Vec::new(),
        }
    }

    /// Attaches an authenticated `user_id` for spend quota and known-payee checks.
    #[must_use]
    pub fn with_user_id(mut self, user_id: impl Into<String>) -> Self {
        self.user_id = Some(user_id.into());
        self
    }

    /// Attaches a canonicalized `payee` identifier for monetary calls.
    #[must_use]
    pub fn with_payee(mut self, payee: impl Into<String>) -> Self {
        self.payee = Some(payee.into());
        self
    }

    /// Attaches persistent agent memory keys read by this call.
    #[must_use]
    pub fn with_memory_keys_read<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.memory_keys_read = keys.into_iter().map(Into::into).collect();
        self
    }

    /// Attaches the undeclared optional text fields this call populates.
    #[must_use]
    pub fn with_undeclared_text_fields(mut self, fields: Vec<String>) -> Self {
        self.undeclared_text_fields = fields;
        self
    }

    /// Attaches an incoming taint observation for this call.
    #[must_use]
    pub fn with_incoming_taint(mut self, taint: TaintState) -> Self {
        self.incoming_taint = Some(taint);
        self
    }
}

/// Deterministic decision returned by [`PdpEngine::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdpDecision {
    /// Ring-0 verdict supplied by `icy-canon`.
    pub ring0_verdict: Verdict,
    /// Deterministic verdict produced by `icy-pdp`.
    pub pdp_verdict: Verdict,
    /// Monotone composed verdict (`Verdict::compose(ring0_verdict, pdp_verdict)`).
    pub final_verdict: Verdict,
    /// Delivery mode when `final_verdict == Verdict::Ask` (`AskMode::Stage` for Rule-of-Two
    /// escalations under `rule_of_two_mode = "stage"`, `AskMode::Live` for explicit live `ask`
    /// rules, non-Rule-of-Two escalations, or `rule_of_two_mode = "ask"`; `None` for Allow/Deny).
    #[serde(default)]
    pub ask_mode: Option<AskMode>,
    /// Explicit evaluation outcome status distinguishing live enforcement and shadow `dry_run` hits.
    #[serde(default)]
    pub decision_status: DecisionStatus,
    /// Deterministic sorted list of matched `dry_run = true` rule IDs (empty when none matched).
    #[serde(default)]
    pub dry_run_matched_rules: Vec<String>,
    /// Effective 2-axis taint state after joining session, persistent artifact, and incoming taint.
    pub taint_state: TaintState,
    /// Raw ASPI-safe provenance ledger entries (never agent-written prose).
    pub provenance: Vec<ProvenanceEntry>,
    /// Deterministic machine-readable audit reasons (policy IDs, Rule-of-Two, spend, temporal).
    pub reasons: Vec<String>,
    /// Names of Dogwood-lowered temporal rules triggered during evaluation.
    pub triggered_temporal_rules: Vec<String>,
    /// `true` if a monetary spend cap, currency check, or Decimal arithmetic check failed closed.
    pub spend_exceeded: bool,
    /// `true` if a monetary call targeted an unseen (or unverifiable) payee while
    /// `new_payee_requires_ask` is enabled.
    pub new_payee: bool,
    /// End-to-end PDP evaluation latency in microseconds.
    pub latency_us: u64,
}

impl PdpDecision {
    /// Returns `true` iff this decision escalated to `Verdict::Ask` with `AskMode::Stage`
    /// (Morning Outbox queueing).
    #[inline]
    #[must_use]
    pub const fn is_staged_ask(&self) -> bool {
        matches!(
            (self.final_verdict, self.ask_mode),
            (Verdict::Ask, Some(AskMode::Stage))
        )
    }

    /// Returns `true` iff this decision escalated to `Verdict::Ask` with `AskMode::Live`
    /// (synchronous live approval).
    #[inline]
    #[must_use]
    pub const fn is_live_ask(&self) -> bool {
        matches!(
            (self.final_verdict, self.ask_mode),
            (Verdict::Ask, Some(AskMode::Live))
        )
    }
}

#[derive(Clone, Debug, Default)]
struct SpendEvalOutcome {
    spend_exceeded: bool,
    new_payee: bool,
    reasons: Vec<String>,
}

/// Validates fail-closed invariants required for any [`CompiledPolicyBundle`] installed in [`PdpEngine`].
fn validate_policy_bundle(bundle: &CompiledPolicyBundle) -> Result<(), PdpError> {
    let proof_valid = bundle.is_floor_verified()
        && bundle
            .symcc_proof
            .as_ref()
            .is_some_and(|proof| proof.verified_at_load && proof.checked_request_envs > 0);
    if !proof_valid {
        tracing::error!("rejecting unverified policy bundle in PdpEngine");
        return Err(PdpError::UnverifiedPolicyBundle);
    }

    if bundle.config.gateway.default_verdict == Verdict::Allow {
        return Err(PdpError::InvalidPolicyBundle(
            "gateway.default_verdict must be fail-closed ('ask' or 'deny'), never 'allow'"
                .to_owned(),
        ));
    }

    for query in &bundle.temporal_queries {
        validate_readonly_temporal_sql(&query.sql)?;
    }

    Ok(())
}

/// RAII guard inside [`PdpEngine::evaluate`] ensuring early `Err` returns or cancelled futures
/// never leak entries in `LoopBrake::active_reservations` (settling fail-closed on drop).
struct EvalReservationGuard<'a> {
    loop_brake: &'a LoopBrake,
    token: Option<ReservationToken>,
    armed: bool,
}

impl<'a> EvalReservationGuard<'a> {
    fn new(loop_brake: &'a LoopBrake, token: Option<ReservationToken>) -> Self {
        Self {
            loop_brake,
            token,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn refund(&mut self) -> Result<(), PdpError> {
        self.armed = false;
        if let Some(token) = &self.token {
            self.loop_brake.refund_token(token)?;
        }
        Ok(())
    }
}

impl Drop for EvalReservationGuard<'_> {
    fn drop(&mut self) {
        if self.armed
            && let Some(token) = &self.token
        {
            let _ = self.loop_brake.commit_token(token);
        }
    }
}

/// Deterministic Policy Decision Point backed by a SymCC-verified [`CompiledPolicyBundle`],
/// embedded [`SqliteStore`], and reused `cedar-policy` v4.16.0 [`Authorizer`].
///
/// Supports atomic lock-safe hot swapping of verified bundles via [`Self::swap_bundle`].
/// Performs ZERO runtime Dogwood interpretation and ZERO hot-path SMT calls.
#[derive(Debug)]
pub struct PdpEngine {
    bundle: RwLock<Arc<CompiledPolicyBundle>>,
    store: SqliteStore,
    authorizer: Authorizer,
    agent_entity_type: EntityTypeName,
    tool_entity_type: EntityTypeName,
    invoke_action_uid: EntityUid,
    loop_brake: Arc<LoopBrake>,
}

impl PdpEngine {
    /// Constructs a new [`PdpEngine`] fail-closed.
    ///
    /// Rejects any [`CompiledPolicyBundle`] that has not passed load-time `cedar-policy-symcc`
    /// floor verification (`!bundle.is_floor_verified()`), any bundle with a non-fail-closed
    /// `default_verdict`, or any lowered temporal query failing read-only SQL validation.
    pub fn new(bundle: CompiledPolicyBundle, store: SqliteStore) -> Result<Self, PdpError> {
        validate_policy_bundle(&bundle)?;

        let agent_entity_type = EntityTypeName::from_str(CEDAR_AGENT_ENTITY_TYPE)
            .map_err(|e| PdpError::CedarEval(format!("invalid agent entity type: {e}")))?;
        let tool_entity_type = EntityTypeName::from_str(CEDAR_TOOL_ENTITY_TYPE)
            .map_err(|e| PdpError::CedarEval(format!("invalid tool entity type: {e}")))?;
        let invoke_action_uid = EntityUid::from_str(CEDAR_INVOKE_ACTION)
            .map_err(|e| PdpError::CedarEval(format!("invalid invoke action UID: {e}")))?;

        Ok(Self {
            bundle: RwLock::new(Arc::new(bundle)),
            store,
            authorizer: Authorizer::new(),
            agent_entity_type,
            tool_entity_type,
            invoke_action_uid,
            loop_brake: Arc::new(LoopBrake::default()),
        })
    }

    /// Atomically replaces the active [`CompiledPolicyBundle`] after enforcing all fail-closed
    /// invariants (`is_floor_verified()`, non-`Allow` `default_verdict`, read-only temporal SQL).
    ///
    /// If validation fails, returns `Err` and leaves the existing live policy bundle untouched.
    pub fn swap_bundle(&self, new_bundle: CompiledPolicyBundle) -> Result<(), PdpError> {
        validate_policy_bundle(&new_bundle)?;
        let mut guard = self
            .bundle
            .write()
            .map_err(|_| PdpError::LockPoisoned("PdpEngine::swap_bundle"))?;
        *guard = Arc::new(new_bundle);
        Ok(())
    }

    /// Returns a reference to the backing [`SqliteStore`].
    #[must_use]
    pub fn store(&self) -> &SqliteStore {
        &self.store
    }

    /// Returns a snapshot [`Arc`] handle to the currently active verified [`CompiledPolicyBundle`].
    #[must_use]
    pub fn bundle(&self) -> Arc<CompiledPolicyBundle> {
        self.bundle
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Returns a snapshot [`Arc`] handle to the currently active bundle, failing closed if the
    /// internal `RwLock` is poisoned.
    pub fn try_bundle(&self) -> Result<Arc<CompiledPolicyBundle>, PdpError> {
        self.bundle
            .read()
            .map(|guard| Arc::clone(&guard))
            .map_err(|_| PdpError::LockPoisoned("PdpEngine::try_bundle"))
    }

    /// Looks up the shadow `would_verdict` (`Verdict::Deny` or `Verdict::Ask`) for a matched
    /// `dry_run = true` Cedar rule ID against the currently active bundle.
    #[must_use]
    pub fn dry_run_rule_verdict(&self, rule_id: &str) -> Option<Verdict> {
        let bundle = self.bundle();
        let pid = PolicyId::new(rule_id);
        if bundle.dry_run_deny_policies.policy(&pid).is_some() {
            Some(Verdict::Deny)
        } else if bundle.dry_run_ask_policies.policy(&pid).is_some() {
            Some(Verdict::Ask)
        } else {
            None
        }
    }

    /// Records an incoming taint observation monotonically into `session_id`'s persisted
    /// `taint_ledger` entry and returns the resulting [`TaintState`].
    pub async fn record_observation_taint(
        &self,
        session_id: &str,
        incoming_taint: &TaintState,
    ) -> Result<TaintState, PdpError> {
        Ok(self
            .store
            .merge_session_taint(session_id, incoming_taint)
            .await?)
    }

    /// Persists `session_id`'s current taint monotonically onto `(artifact_key, kind)` in
    /// `artifact_taint` so future sessions reading that file or memory entry inherit its taint.
    pub async fn propagate_write_taint(
        &self,
        session_id: &str,
        artifact_key: &str,
        kind: ArtifactKind,
    ) -> Result<TaintState, PdpError> {
        propagate_session_taint_to_artifact(&self.store, session_id, artifact_key, kind).await
    }

    /// Counts a refused attempt against `agent_id`. Returns `true` when the agent has reached
    /// `freeze_after_refused` and must be frozen.
    pub fn record_refusal(&self, agent_id: &str, now: DateTime<Utc>) -> Result<bool, PdpError> {
        let bundle = self.try_bundle()?;
        self.loop_brake
            .record_refusal(agent_id, now, &bundle.config.loop_brake)
    }

    /// Atomically and idempotently refunds the action-budget slot (`(session_id, tool)` and
    /// `agent_id`) previously reserved for `call_id` when the call is refused or does not execute
    /// upstream. Returns `true` if a slot was refunded and `false` if already refunded, committed,
    /// or unknown. Never touches or weakens the refusal-hammering counter (`record_refusal`).
    pub fn refund_loop_brake(&self, call_id: Uuid) -> Result<bool, PdpError> {
        self.loop_brake.refund(call_id)
    }

    /// Marks `call_id`'s action-budget reservation as committed (executed) so a subsequent refund
    /// call is a no-op and tracking state is reclaimed promptly.
    pub fn commit_loop_brake(&self, call_id: Uuid) -> Result<(), PdpError> {
        self.loop_brake.commit(call_id)
    }

    /// Returns an RAII [`LoopBrakeGuard`] bound to `call_id` so downstream async pipelines
    /// (`Gateway::handle_tool_call`, `handle_check`, `NonToolMcpGate::handle_resources_read`)
    /// never leak `active_reservations` on client disconnect, cancellation, or panic.
    #[must_use]
    pub fn guard_loop_brake(&self, call_id: Uuid) -> LoopBrakeGuard {
        LoopBrakeGuard::new(Arc::clone(&self.loop_brake), call_id)
    }

    /// Returns the number of currently tracked refundable reservations (diagnostics & testing).
    #[must_use]
    pub fn active_loop_brake_reservations(&self) -> usize {
        self.loop_brake.active_reservation_count()
    }

    /// Charges a tool result to `agent_id`'s export budget. Returns `false` once the window total
    /// is over a ceiling: the result must then be withheld unless the owner approved this call.
    pub fn charge_export(
        &self,
        agent_id: &str,
        now: DateTime<Utc>,
        bytes: u64,
        rows: u64,
    ) -> Result<bool, PdpError> {
        let bundle = self.try_bundle()?;
        self.loop_brake
            .charge_export(agent_id, now, bytes, rows, &bundle.config.loop_brake)
    }

    /// Returns the persisted taint state for `session_id` (clean if unseen).
    pub async fn get_session_taint(&self, session_id: &str) -> Result<TaintState, PdpError> {
        Ok(self.store.get_session_taint(session_id).await?)
    }

    /// Returns the persisted taint state for `(artifact_key, kind)` (clean if unseen).
    pub async fn get_artifact_taint(
        &self,
        artifact_key: &str,
        kind: ArtifactKind,
    ) -> Result<TaintState, PdpError> {
        Ok(self.store.get_artifact_taint(artifact_key, kind).await?)
    }

    /// Evaluates pure `cedar-policy` v4.16.0 authorization (`deny_policies` then `allow_policies`)
    /// using the engine's reused [`Authorizer`] and pre-parsed Cedar entity types without SQLite
    /// I/O or SMT calls.
    ///
    /// Intended both for the hot path inside [`Self::evaluate`] and for microbenchmarking pure
    /// Cedar evaluation latency (< 50 µs).
    pub fn evaluate_cedar_only(
        &self,
        agent_id: &str,
        namespaced_tool: &str,
        ctx: &CedarEvalContext,
    ) -> Result<CedarEvalOutcome, PdpError> {
        validate_cedar_inputs(agent_id, namespaced_tool, ctx)?;
        let bundle = self.try_bundle()?;
        let tool_meta = bundle.tool_metadata(namespaced_tool);
        let (request, entities) =
            self.build_fast_request_and_entities(&bundle, agent_id, &tool_meta, ctx)?;
        Ok(self.evaluate_cedar_request(&bundle, &request, &entities))
    }

    /// Evaluates `dry_run = true` rules through the exact same reused Cedar v4.16.0 [`Authorizer`]
    /// without affecting live enforcement verdicts.
    pub fn evaluate_dry_run_only(
        &self,
        agent_id: &str,
        namespaced_tool: &str,
        ctx: &CedarEvalContext,
    ) -> Result<DryRunEvalOutcome, PdpError> {
        validate_cedar_inputs(agent_id, namespaced_tool, ctx)?;
        let bundle = self.try_bundle()?;
        if bundle.dry_run_deny_policies.is_empty() && bundle.dry_run_ask_policies.is_empty() {
            return Ok(DryRunEvalOutcome::default());
        }
        let tool_meta = bundle.tool_metadata(namespaced_tool);
        let (request, entities) =
            self.build_fast_request_and_entities(&bundle, agent_id, &tool_meta, ctx)?;
        Ok(self.evaluate_dry_run_request(&bundle, &request, &entities))
    }

    fn evaluate_cedar_request(
        &self,
        bundle: &CompiledPolicyBundle,
        request: &Request,
        entities: &Entities,
    ) -> CedarEvalOutcome {
        // 1. Evaluate hard-deny policies first (monotone: Deny overrides Ask and Allow).
        let deny_resp = self
            .authorizer
            .is_authorized(request, &bundle.deny_policies, entities);
        if deny_resp.diagnostics().errors().next().is_some() {
            return CedarEvalOutcome {
                verdict: Verdict::Deny,
                hard_denied: true,
                matched_policy_ids: vec!["icy_internal_eval_error_fail_closed".to_owned()],
            };
        }
        if deny_resp.decision() == Decision::Allow {
            let mut matched: Vec<String> = deny_resp
                .diagnostics()
                .reason()
                .map(ToString::to_string)
                .collect();
            matched.sort();
            return CedarEvalOutcome {
                verdict: Verdict::Deny,
                hard_denied: true,
                matched_policy_ids: matched,
            };
        }

        // 2. Evaluate allow policies (default-deny, forbid overrides permit).
        let allow_resp = self
            .authorizer
            .is_authorized(request, &bundle.allow_policies, entities);
        let mut matched: Vec<String> = allow_resp
            .diagnostics()
            .reason()
            .map(ToString::to_string)
            .collect();
        matched.sort();

        if allow_resp.diagnostics().errors().next().is_some() {
            return CedarEvalOutcome {
                verdict: bundle.config.gateway.default_verdict.compose(Verdict::Ask),
                hard_denied: false,
                matched_policy_ids: matched,
            };
        }

        let verdict = match allow_resp.decision() {
            Decision::Allow => Verdict::Allow,
            Decision::Deny => bundle.config.gateway.default_verdict.compose(Verdict::Ask),
        };

        CedarEvalOutcome {
            verdict,
            hard_denied: false,
            matched_policy_ids: matched,
        }
    }

    fn evaluate_dry_run_request(
        &self,
        bundle: &CompiledPolicyBundle,
        request: &Request,
        entities: &Entities,
    ) -> DryRunEvalOutcome {
        if bundle.dry_run_deny_policies.is_empty() && bundle.dry_run_ask_policies.is_empty() {
            return DryRunEvalOutcome::default();
        }

        let mut matched: Vec<String> = Vec::new();
        let mut would_verdict: Option<Verdict> = None;

        if !bundle.dry_run_deny_policies.is_empty() {
            let deny_resp =
                self.authorizer
                    .is_authorized(request, &bundle.dry_run_deny_policies, entities);
            if deny_resp.diagnostics().errors().next().is_none()
                && deny_resp.decision() == Decision::Allow
            {
                would_verdict = Some(Verdict::Deny);
                matched.extend(deny_resp.diagnostics().reason().map(ToString::to_string));
            }
        }

        if !bundle.dry_run_ask_policies.is_empty() {
            let ask_resp =
                self.authorizer
                    .is_authorized(request, &bundle.dry_run_ask_policies, entities);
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
        DryRunEvalOutcome {
            would_verdict,
            matched_rule_ids: matched,
        }
    }

    /// Evaluates a canonicalized tool call end-to-end through the deterministic PDP pipeline:
    /// 1. Request structural validation & consistent policy bundle snapshot,
    /// 2. 2-axis taint lattice resolution across session, persistent file/memory artifacts, and input,
    /// 3. Dogwood-lowered SQLite temporal query evaluation,
    /// 4. Exact `Decimal` sliding-window spend quota & new-payee evaluation,
    /// 5. Cedar v4.16.0 hot-path authorization + shadow `dry_run = true` rule evaluation,
    /// 6. Explicit Rust defense-in-depth floors (Rule-of-Two, spend, new-payee, temporal, path),
    /// 7. Monotone composition `Verdict::compose(req.ring0_verdict, pdp_verdict)` and
    ///    [`DecisionStatus`] derivation (dry-run rules NEVER block execution or downgrade live verdicts),
    /// 8. Post-verdict monotonic session taint persistence (never absorbing unread artifacts from
    ///    a hard-denied call).
    pub async fn evaluate(&self, req: &PdpRequest) -> Result<PdpDecision, PdpError> {
        let start = Instant::now();
        let call = &req.call;

        validate_request(call)?;
        let bundle = self.try_bundle()?;

        let mut reasons = Vec::new();
        let mut pdp_verdict = Verdict::Allow;

        // Defense-in-depth: any canonical path not verified beneath an allowed root fails closed.
        for path in &call.resolved_paths {
            if !path.verified_beneath_root {
                pdp_verdict = pdp_verdict.compose(Verdict::Deny);
                reasons.push(format!(
                    "unverified_path_escape: `{}` is not verified beneath `{}`",
                    path.canonical, path.root
                ));
            }
        }

        // Reserve this attempt before any await, so parallel calls cannot share one budget slot
        // and a failed event write cannot hide a call from the count. The RAII guard ensures
        // early `Err` returns or cancelled futures never leak `active_reservations` (settling
        // fail-closed on drop). If `final_verdict == Verdict::Deny`, the slot is refunded
        // atomically without weakening the separate refusal-hammering brake.
        let reserve = self.loop_brake.reserve(call, &bundle.config.loop_brake)?;
        let mut eval_guard = EvalReservationGuard::new(&self.loop_brake, reserve.reservation);

        // 1–3. Run independent read-only SQLite phases (taint lookup, temporal queries, spend
        //      quotas) concurrently; deterministic reason ordering is preserved below.
        let (resolved_taint, mut temporal, spend) = tokio::try_join!(
            resolve_call_taint(
                &self.store,
                call,
                &req.memory_keys_read,
                req.incoming_taint.as_ref(),
            ),
            evaluate_temporal_queries(
                &self.store,
                &bundle.temporal_queries,
                &call.session_id,
                &call.agent_id,
                &call.namespaced_tool,
                call.received_at,
            ),
            self.evaluate_spend_quotas(&bundle, req),
        )?;

        for rule in reserve.triggered {
            temporal.trigger(rule);
        }

        let triggered_temporal_rules: Vec<String> = temporal
            .triggered_rules
            .iter()
            .map(|r| r.rule_name.clone())
            .collect();
        for rule in &temporal.triggered_rules {
            reasons.push(format!(
                "temporal_rule_triggered: {} (count={} >= threshold={} in {}s, verdict={:?})",
                rule.rule_name, rule.observed_count, rule.threshold, rule.window_secs, rule.verdict
            ));
        }

        reasons.extend(spend.reasons);

        // 4. Classify tool once & populate Cedar v4.16.0 context (incorporating Dogwood temporal checks).
        let tool_meta = bundle.tool_metadata(&call.namespaced_tool);
        let taint_untrusted = resolved_taint.effective_taint.trust == TrustLevel::Untrusted;
        let taint_sensitive = resolved_taint.effective_taint.sens == SensitivityLevel::Sensitive;
        let rule_of_two = resolved_taint.effective_taint.violates_rule_of_two();

        let cedar_ctx = CedarEvalContext {
            scope_verified: call.scope_verified,
            taint_untrusted,
            taint_sensitive,
            rule_of_two,
            spend_exceeded: spend.spend_exceeded,
            new_payee: spend.new_payee,
            temporal_triggered: temporal.triggered,
            undeclared_text: !req.undeclared_text_fields.is_empty(),
            agent_id: call.agent_id.clone(),
        };

        let (request, entities) =
            self.build_fast_request_and_entities(&bundle, &call.agent_id, &tool_meta, &cedar_ctx)?;

        let cedar_outcome = self.evaluate_cedar_request(&bundle, &request, &entities);
        pdp_verdict = pdp_verdict.compose(cedar_outcome.verdict);
        for policy_id in &cedar_outcome.matched_policy_ids {
            reasons.push(format!("cedar_policy:{policy_id}"));
        }

        // Evaluate `dry_run = true` rules through the exact same Cedar v4.16.0 authorizer and
        // temporal-enriched context; shadow matches NEVER alter `pdp_verdict` or `final_verdict`.
        let dry_run_outcome = self.evaluate_dry_run_request(&bundle, &request, &entities);
        for rule_id in &dry_run_outcome.matched_rule_ids {
            reasons.push(format!("dry_run_matched:{rule_id}"));
        }

        // 5. Monotone composition with triggered temporal rule verdict.
        if let Some(temporal_verdict) = temporal.verdict {
            pdp_verdict = pdp_verdict.compose(temporal_verdict);
        }

        // 6. Explicit Rust defense-in-depth Rule-of-Two hard gate.
        let rule_of_two_triggered = rule_of_two_triggers(
            &resolved_taint.effective_taint,
            tool_meta.is_egress,
            tool_meta.is_mutating,
        );
        if rule_of_two_triggered {
            let floor = rule_of_two_floor_verdict(bundle.config.gateway.default_verdict);
            pdp_verdict = pdp_verdict.compose(floor);
            let sink_kind = match (tool_meta.is_egress, tool_meta.is_mutating) {
                (true, true) => "egress+mutating",
                (true, false) => "egress",
                (false, true) => "mutating",
                (false, false) => "sink",
            };
            reasons.push(format!(
                "rule_of_two_hard_gate: session holds Sensitive+Untrusted taint calling {sink_kind} tool `{}`",
                call.namespaced_tool
            ));
        }

        // 7. Explicit Rust defense-in-depth floors for spend_exceeded and new_payee.
        let new_payee_triggered = spend.new_payee && bundle.config.new_payee_requires_ask();
        if spend.spend_exceeded {
            pdp_verdict = pdp_verdict.compose(Verdict::Deny);
        }
        if new_payee_triggered {
            let floor = bundle.config.gateway.default_verdict.compose(Verdict::Ask);
            pdp_verdict = pdp_verdict.compose(floor);
        }

        if !req.undeclared_text_fields.is_empty() {
            let floor = bundle.config.gateway.default_verdict.compose(Verdict::Ask);
            pdp_verdict = pdp_verdict.compose(floor);
            reasons.push(format!(
                "undeclared_optional_text: {}",
                req.undeclared_text_fields.join(", ")
            ));
        }

        let outside_text_triggered =
            taint_untrusted && bundle.asks_after_outside_text(&call.namespaced_tool);
        if outside_text_triggered {
            let floor = bundle.config.gateway.default_verdict.compose(Verdict::Ask);
            pdp_verdict = pdp_verdict.compose(floor);
            reasons.push(format!(
                "asks_after_outside_text: `{}`",
                call.namespaced_tool
            ));
        }

        // 8. Strictly monotone composition with Ring-0 verdict: NEVER downgrade ring0_verdict.
        let final_verdict = Verdict::compose(req.ring0_verdict, pdp_verdict);

        let ask_mode = self.derive_ask_mode(
            &bundle,
            &call.agent_id,
            &tool_meta,
            &cedar_ctx,
            req.ring0_verdict,
            final_verdict,
            rule_of_two_triggered,
            &cedar_outcome,
            temporal.verdict,
            new_payee_triggered || outside_text_triggered,
        )?;

        // Derive explicit DecisionStatus: dry-run rules only annotate Allow verdicts and can
        // never relax a live Deny, live Ask, offline floor π_0, or Ring-0 restriction.
        let decision_status = match final_verdict {
            Verdict::Deny => DecisionStatus::Denied,
            Verdict::Ask => DecisionStatus::Staged,
            Verdict::Allow => match dry_run_outcome.would_verdict {
                Some(Verdict::Deny) => DecisionStatus::DryRunWouldDeny,
                Some(Verdict::Ask) => DecisionStatus::DryRunWouldAsk,
                Some(Verdict::Allow) | None => DecisionStatus::AllowedPolicy,
            },
        };

        // 9. Persist monotonically absorbed taint to `taint_ledger` (only unread artifacts from
        //    non-denied calls are merged into persisted session state).
        let taint_state = persist_post_verdict_taint(
            &self.store,
            &call.session_id,
            &resolved_taint,
            final_verdict,
        )
        .await?;

        // 10. Refund the action-budget slot if the call was refused at PDP/Ring-0, so refusals
        //     never lock out subsequent allowed calls. Refusal hammering is counted separately via
        //     `record_refusal`. For non-Deny verdicts, disarm so the caller's `LoopBrakeGuard`
        //     commits or refunds once execution resolves.
        if final_verdict == Verdict::Deny {
            eval_guard.refund()?;
        } else {
            eval_guard.disarm();
        }

        let latency_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);

        tracing::debug!(
            call_id = %call.call_id,
            session_id = %call.session_id,
            agent_id = %call.agent_id,
            tool = %call.namespaced_tool,
            ring0 = ?req.ring0_verdict,
            pdp = ?pdp_verdict,
            final_verdict = ?final_verdict,
            ask_mode = ?ask_mode,
            decision_status = %decision_status,
            dry_run_matches = dry_run_outcome.matched_rule_ids.len(),
            rule_of_two,
            spend_exceeded = spend.spend_exceeded,
            new_payee = spend.new_payee,
            temporal_triggered = temporal.triggered,
            latency_us,
            "PDP evaluation complete"
        );

        Ok(PdpDecision {
            ring0_verdict: req.ring0_verdict,
            pdp_verdict,
            final_verdict,
            ask_mode,
            decision_status,
            dry_run_matched_rules: dry_run_outcome.matched_rule_ids,
            taint_state,
            provenance: resolved_taint.provenance,
            reasons,
            triggered_temporal_rules,
            spend_exceeded: spend.spend_exceeded,
            new_payee: spend.new_payee,
            latency_us,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn derive_ask_mode(
        &self,
        bundle: &CompiledPolicyBundle,
        agent_id: &str,
        tool_meta: &icy_config::ToolMetadata,
        cedar_ctx: &CedarEvalContext,
        ring0_verdict: Verdict,
        final_verdict: Verdict,
        rule_of_two_triggered: bool,
        cedar_outcome: &CedarEvalOutcome,
        temporal_verdict: Option<Verdict>,
        other_ask: bool,
    ) -> Result<Option<AskMode>, PdpError> {
        if final_verdict != Verdict::Ask {
            return Ok(None);
        }

        if !rule_of_two_triggered || bundle.config.gateway.rule_of_two_mode == RuleOfTwoMode::Ask {
            return Ok(Some(AskMode::Live));
        }

        // Independent non-Rule-of-Two escalations preserve synchronous AskMode::Live.
        if ring0_verdict == Verdict::Ask || temporal_verdict.is_some() || other_ask {
            return Ok(Some(AskMode::Live));
        }

        // Any explicit live `ask` forbid or other non-Rule-of-Two Cedar policy preserves AskMode::Live.
        if cedar_outcome
            .matched_policy_ids
            .iter()
            .any(|id| id != "icy_floor_forbid_rule_of_two")
        {
            return Ok(Some(AskMode::Live));
        }

        // Counterfactual check: emit AskMode::Stage ONLY when the call would have been Permitted
        // (`Verdict::Allow`) absent the Rule-of-Two Sensitive+Untrusted conjunction.
        let mut ctx_without_untrusted = cedar_ctx.clone();
        ctx_without_untrusted.rule_of_two = false;
        ctx_without_untrusted.taint_untrusted = false;
        let (req_a, ent_a) = self.build_fast_request_and_entities(
            bundle,
            agent_id,
            tool_meta,
            &ctx_without_untrusted,
        )?;
        let out_a = self.evaluate_cedar_request(bundle, &req_a, &ent_a);

        let mut ctx_without_sensitive = cedar_ctx.clone();
        ctx_without_sensitive.rule_of_two = false;
        ctx_without_sensitive.taint_sensitive = false;
        let (req_b, ent_b) = self.build_fast_request_and_entities(
            bundle,
            agent_id,
            tool_meta,
            &ctx_without_sensitive,
        )?;
        let out_b = self.evaluate_cedar_request(bundle, &req_b, &ent_b);

        if out_a.verdict == Verdict::Allow && out_b.verdict == Verdict::Allow {
            Ok(Some(AskMode::Stage))
        } else {
            Ok(Some(AskMode::Live))
        }
    }

    fn build_fast_request_and_entities(
        &self,
        bundle: &CompiledPolicyBundle,
        agent_id: &str,
        meta: &icy_config::ToolMetadata,
        ctx: &CedarEvalContext,
    ) -> Result<(Request, Entities), PdpError> {
        let principal_uid = EntityUid::from_type_name_and_id(
            self.agent_entity_type.clone(),
            EntityId::new(agent_id),
        );
        let resource_uid = EntityUid::from_type_name_and_id(
            self.tool_entity_type.clone(),
            EntityId::new(&meta.namespaced_name),
        );

        // Construct typed Cedar context directly (zero serde_json round-trip).
        let context = Context::from_pairs([
            (
                "scope_verified".to_owned(),
                RestrictedExpression::new_bool(ctx.scope_verified),
            ),
            (
                "taint_untrusted".to_owned(),
                RestrictedExpression::new_bool(ctx.taint_untrusted),
            ),
            (
                "taint_sensitive".to_owned(),
                RestrictedExpression::new_bool(ctx.taint_sensitive),
            ),
            (
                "rule_of_two".to_owned(),
                RestrictedExpression::new_bool(ctx.rule_of_two),
            ),
            (
                "spend_exceeded".to_owned(),
                RestrictedExpression::new_bool(ctx.spend_exceeded),
            ),
            (
                "new_payee".to_owned(),
                RestrictedExpression::new_bool(ctx.new_payee),
            ),
            (
                "temporal_triggered".to_owned(),
                RestrictedExpression::new_bool(ctx.temporal_triggered),
            ),
            (
                "undeclared_text".to_owned(),
                RestrictedExpression::new_bool(ctx.undeclared_text),
            ),
            (
                "agent_id".to_owned(),
                RestrictedExpression::new_string(ctx.agent_id.clone()),
            ),
        ])
        .map_err(|e| PdpError::CedarEval(format!("invalid Cedar context: {e}")))?;

        let agent_entity = Entity::with_uid(principal_uid.clone());
        let mut tool_attrs = HashMap::with_capacity(4);
        tool_attrs.insert(
            "upstream".to_owned(),
            RestrictedExpression::new_string(meta.upstream.clone()),
        );
        tool_attrs.insert(
            "namespaced_name".to_owned(),
            RestrictedExpression::new_string(meta.namespaced_name.clone()),
        );
        tool_attrs.insert(
            "is_egress".to_owned(),
            RestrictedExpression::new_bool(meta.is_egress),
        );
        tool_attrs.insert(
            "is_mutating".to_owned(),
            RestrictedExpression::new_bool(meta.is_mutating),
        );
        let tool_entity = Entity::new(resource_uid.clone(), tool_attrs, HashSet::new())
            .map_err(|e| PdpError::CedarEval(format!("failed to construct Tool entity: {e}")))?;

        let entities =
            Entities::from_entities([agent_entity, tool_entity], Some(&bundle.schema))
                .map_err(|e| PdpError::CedarEval(format!("invalid Cedar entity store: {e}")))?;

        let request = Request::new(
            principal_uid,
            self.invoke_action_uid.clone(),
            resource_uid,
            context,
            Some(&bundle.schema),
        )
        .map_err(|e| PdpError::CedarEval(format!("invalid Cedar request: {e}")))?;

        Ok((request, entities))
    }

    async fn evaluate_spend_quotas(
        &self,
        bundle: &CompiledPolicyBundle,
        req: &PdpRequest,
    ) -> Result<SpendEvalOutcome, PdpError> {
        let Some(money) = &req.call.money else {
            return Ok(SpendEvalOutcome::default());
        };

        // Fail closed on negative spend even if spend_caps is not configured.
        if money.amount.is_sign_negative() {
            return Ok(SpendEvalOutcome {
                spend_exceeded: true,
                new_payee: false,
                reasons: vec![format!(
                    "spend_negative_amount: {} {}",
                    money.amount,
                    money.currency.code()
                )],
            });
        }

        let Some(caps) = &bundle.config.spend_caps else {
            return Ok(SpendEvalOutcome::default());
        };

        self.evaluate_spend_against_caps(req, money, caps).await
    }

    async fn evaluate_spend_against_caps(
        &self,
        req: &PdpRequest,
        money: &MoneyAmount,
        caps: &SpendCapsConfig,
    ) -> Result<SpendEvalOutcome, PdpError> {
        let mut outcome = SpendEvalOutcome::default();

        // Fail closed on currency mismatch (never implicitly convert FX).
        if money.currency != caps.currency {
            outcome.spend_exceeded = true;
            outcome.reasons.push(format!(
                "spend_currency_mismatch: call currency {} != cap currency {}",
                money.currency.code(),
                caps.currency.code()
            ));
            return Ok(outcome);
        }

        let daily_window = Duration::seconds(DAILY_SPEND_WINDOW_SECS);
        let Some(daily_since) = req.call.received_at.checked_sub_signed(daily_window) else {
            outcome.spend_exceeded = true;
            outcome
                .reasons
                .push("spend_window_underflow: cannot compute 24h cutoff".to_owned());
            return Ok(outcome);
        };

        // 1. Per-session cumulative spend check (exact Decimal).
        match self
            .store
            .sum_spend_session(&req.call.session_id, caps.currency)
            .await
        {
            Ok(prior_session) => match prior_session.checked_add(money.amount) {
                Some(projected) if projected > caps.per_session_max => {
                    outcome.spend_exceeded = true;
                    outcome.reasons.push(format!(
                        "spend_session_cap_exceeded: projected {projected} {} > max {} {}",
                        caps.currency.code(),
                        caps.per_session_max,
                        caps.currency.code()
                    ));
                }
                None => {
                    outcome.spend_exceeded = true;
                    outcome
                        .reasons
                        .push("spend_session_decimal_overflow".to_owned());
                }
                Some(_) => {}
            },
            Err(StoreError::ArithmeticOverflow(msg)) => {
                outcome.spend_exceeded = true;
                outcome
                    .reasons
                    .push(format!("spend_session_decimal_overflow: {msg}"));
            }
            Err(err) => return Err(err.into()),
        }

        // 2. Per-agent rolling 24h cumulative spend check (exact Decimal).
        match self
            .store
            .sum_spend_agent_since(&req.call.agent_id, caps.currency, daily_since)
            .await
        {
            Ok(prior_agent) => match prior_agent.checked_add(money.amount) {
                Some(projected) if projected > caps.per_agent_daily_max => {
                    outcome.spend_exceeded = true;
                    outcome.reasons.push(format!(
                        "spend_agent_daily_cap_exceeded: projected {projected} {} > max {} {}",
                        caps.currency.code(),
                        caps.per_agent_daily_max,
                        caps.currency.code()
                    ));
                }
                None => {
                    outcome.spend_exceeded = true;
                    outcome
                        .reasons
                        .push("spend_agent_decimal_overflow".to_owned());
                }
                Some(_) => {}
            },
            Err(StoreError::ArithmeticOverflow(msg)) => {
                outcome.spend_exceeded = true;
                outcome
                    .reasons
                    .push(format!("spend_agent_decimal_overflow: {msg}"));
            }
            Err(err) => return Err(err.into()),
        }

        // 3. Optional per-user rolling 24h cumulative spend check (exact Decimal, fail-closed if user_id missing).
        if let Some(user_max) = caps.per_user_daily_max {
            match req
                .user_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(user_id) => match self
                    .store
                    .sum_spend_user_since(user_id, caps.currency, daily_since)
                    .await
                {
                    Ok(prior_user) => match prior_user.checked_add(money.amount) {
                        Some(projected) if projected > user_max => {
                            outcome.spend_exceeded = true;
                            outcome.reasons.push(format!(
                                "spend_user_daily_cap_exceeded: projected {projected} {} > max {} {}",
                                caps.currency.code(),
                                user_max,
                                caps.currency.code()
                            ));
                        }
                        None => {
                            outcome.spend_exceeded = true;
                            outcome
                                .reasons
                                .push("spend_user_decimal_overflow".to_owned());
                        }
                        Some(_) => {}
                    },
                    Err(StoreError::ArithmeticOverflow(msg)) => {
                        outcome.spend_exceeded = true;
                        outcome
                            .reasons
                            .push(format!("spend_user_decimal_overflow: {msg}"));
                    }
                    Err(err) => return Err(err.into()),
                },
                None => {
                    outcome.spend_exceeded = true;
                    outcome.reasons.push(
                        "spend_user_id_missing: per_user_daily_max configured without user_id"
                            .to_owned(),
                    );
                }
            }
        }

        // 4. New-payee verification (fail-closed if user_id or payee missing).
        if caps.new_payee_requires_ask {
            let user_id = req
                .user_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let payee = req
                .payee
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            match (user_id, payee) {
                (Some(uid), Some(p)) => {
                    let known = self.store.is_known_payee(uid, p).await?;
                    if !known {
                        outcome.new_payee = true;
                        outcome.reasons.push(format!(
                            "spend_new_payee: unseen payee `{p}` for user `{uid}`"
                        ));
                    }
                }
                _ => {
                    outcome.new_payee = true;
                    outcome
                        .reasons
                        .push("spend_new_payee_unverifiable: missing user_id or payee".to_owned());
                }
            }
        }

        Ok(outcome)
    }
}

fn validate_cedar_inputs(
    agent_id: &str,
    namespaced_tool: &str,
    ctx: &CedarEvalContext,
) -> Result<(), PdpError> {
    if agent_id.trim().is_empty() {
        return Err(PdpError::InvalidRequest(
            "agent_id must not be empty".to_owned(),
        ));
    }
    if namespaced_tool.trim().is_empty() {
        return Err(PdpError::InvalidRequest(
            "namespaced_tool must not be empty".to_owned(),
        ));
    }
    if ctx.agent_id != agent_id {
        return Err(PdpError::InvalidRequest(format!(
            "CedarEvalContext.agent_id (`{}`) must equal principal agent_id (`{agent_id}`)",
            ctx.agent_id
        )));
    }
    if ctx.taint_untrusted && ctx.taint_sensitive && !ctx.rule_of_two {
        return Err(PdpError::InvalidRequest(
            "inconsistent CedarEvalContext: taint_untrusted && taint_sensitive requires rule_of_two = true"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_request(call: &CanonicalCall) -> Result<(), PdpError> {
    if call.session_id.trim().is_empty() {
        return Err(PdpError::InvalidRequest(
            "call.session_id must not be empty".to_owned(),
        ));
    }
    if call.agent_id.trim().is_empty() {
        return Err(PdpError::InvalidRequest(
            "call.agent_id must not be empty".to_owned(),
        ));
    }
    if call.upstream.trim().is_empty() {
        return Err(PdpError::InvalidRequest(
            "call.upstream must not be empty".to_owned(),
        ));
    }
    if call.tool.trim().is_empty() {
        return Err(PdpError::InvalidRequest(
            "call.tool must not be empty".to_owned(),
        ));
    }
    if call.namespaced_tool.trim().is_empty() {
        return Err(PdpError::InvalidRequest(
            "call.namespaced_tool must not be empty".to_owned(),
        ));
    }
    let expected = format!("{}__{}", call.upstream, call.tool);
    if call.namespaced_tool != expected {
        return Err(PdpError::InvalidRequest(format!(
            "call.namespaced_tool (`{}`) does not match upstream__tool (`{expected}`)",
            call.namespaced_tool
        )));
    }
    Ok(())
}
