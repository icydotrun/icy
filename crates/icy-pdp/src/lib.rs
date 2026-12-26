#![forbid(unsafe_code)]

//! Deterministic Policy Decision Point (PDP) for `icy`.
//!
//! Evaluates Dogwood-lowered SQLite temporal predicates, resolves and persists the 2-axis taint
//! lattice (`TrustLevel × SensitivityLevel`) across sessions/files/memory, evaluates exact
//! `Decimal` sliding-window spend quotas, enforces the Rule-of-Two hard gate, and executes
//! `cedar-policy` v4.16.0 authorization (default-deny, forbid overrides permit) with ZERO
//! runtime Dogwood interpretation and ZERO hot-path SMT calls.

pub mod engine;
pub mod error;
pub mod loop_brake;
pub mod taint;
pub mod temporal;

pub use engine::{PdpDecision, PdpEngine, PdpRequest};
pub use error::PdpError;
pub use icy_config::{CedarEvalContext, CedarEvalOutcome, CompiledPolicyBundle, DryRunEvalOutcome};
pub use icy_store_sqlite::{ArtifactKind, SqliteStore};
pub use icy_types::{
    AskMode, CanonicalCall, DecisionStatus, ProvenanceEntry, RuleOfTwoMode, SensitivityLevel,
    TaintState, TrustLevel, Verdict,
};
pub use loop_brake::{
    AGENT_BRAKE_RULE_NAME, EXPORT_BRAKE_RULE_NAME, LOOP_BRAKE_RULE_NAME, LoopBrakeGuard,
    MAX_ACTIVE_RESERVATIONS, REFUSAL_BRAKE_RULE_NAME,
};
pub use taint::{
    ResolvedTaint, is_clean, rule_of_two_floor_verdict, rule_of_two_triggers, sensitive_source,
    taint_observation, untrusted_sensitive_source, untrusted_source,
};
pub use temporal::{
    TemporalEvalOutcome, TriggeredTemporalRule, evaluate_temporal_queries, resolve_temporal_binds,
};
