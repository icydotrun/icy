//! Fail-closed timeout → `Deny` approval state machine with monotone decision floor.
//!
//! Security invariants:
//! - Monotone floor: an approval may resolve `Ask` to `Allow` ONLY when an authentic owner decision
//!   with a valid strict Ed25519 signature (`VerifyingKey::verify_strict`), matching `body_sha256`,
//!   and `now <= expires_at` (`decided_at <= expires_at`) arrives before single-use consumption.
//!   Every other path (owner deny, tamper, signature failure, `body_sha256` mismatch, replay,
//!   TTL expiry, timeout, WSS disconnect, `FREEZE`, fatigue cap, or decider storm) resolves
//!   strictly to `Verdict::Deny`.
//! - Once a `call_id` resolves to `Verdict::Deny`, it can NEVER be downgraded to `Allow` or `Ask`.
//! - Every `call_id` is single-use: duplicate registrations and replayed decisions are rejected.
//! - Internal mutex is never held across `.await` points.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Utc};
use ed25519_dalek::VerifyingKey;
use icy_types::{
    ApprovalEvent, ApprovalGrant, AuthStrength, CanonicalCall, CloudToDevice, DeviceToCloud,
    FreezeScope, ProvenanceEntry, TaintState, Verdict,
};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use uuid::Uuid;

use crate::ApproveError;
use crate::crypto::{
    LeaseAuthPolicy, cloud_frame_kind, ct_eq_32, verify_approval_decision_with_policy,
    verify_freeze_command_frame,
};
use crate::fatigue::{FatigueOutcome, FatigueTracker};
use crate::render::{
    build_approval_event, canonical_json_sha256, compute_approval_body_sha256,
    verify_approval_event_integrity,
};

const DEFAULT_MAX_RESOLVED_HISTORY: usize = 16_384;

/// Explains why an approval call reached its terminal [`Verdict`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResolutionReason {
    /// Owner explicitly approved with a valid Ed25519 signature and matching `body_sha256`.
    OwnerApproved,
    /// Owner explicitly denied with a valid Ed25519 signature and matching `body_sha256`.
    OwnerDenied,
    /// Async waiter timed out before a valid signed decision arrived.
    TimedOut,
    /// Pending approval exceeded its `expires_at` TTL.
    Expired,
    /// Cancelled immediately by a `FREEZE` command covering this call.
    Frozen { scope: FreezeScope },
    /// Cancelled immediately because a recipient referenced by this approval was erased.
    RecipientErased,
    /// Outbound cloud relay disconnected while approval was pending.
    RelayDisconnected,
    /// Incoming decision failed signature, `body_sha256`, or validity verification.
    TamperRejected { detail: String },
    /// Session was auto-paused by the 15-minute fatigue cap or a decider storm.
    FatiguePaused { summary: String },
    /// `call_id` was not registered in the controller.
    UnknownCallId,
    /// Prior pipeline stage already issued a terminal `Deny` (monotone floor).
    PriorDenyFloor,
    /// Internal fail-closed fallback (e.g. poisoned lock or dropped waiter).
    InternalFailClosed { detail: String },
}

/// Terminal resolution of an approval request (`Verdict::Allow` or `Verdict::Deny`, never `Ask`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalResolution {
    pub call_id: Uuid,
    pub verdict: Verdict,
    pub approved_by: Option<String>,
    pub decided_at: DateTime<Utc>,
    pub reason: ResolutionReason,
    #[serde(default)]
    pub auth_strength: Option<AuthStrength>,
    #[serde(default)]
    pub grant: Option<ApprovalGrant>,
}

impl ApprovalResolution {
    /// Constructs a terminal fail-closed `Verdict::Deny` resolution.
    #[must_use]
    pub fn denied(call_id: Uuid, reason: ResolutionReason, decided_at: DateTime<Utc>) -> Self {
        Self {
            call_id,
            verdict: Verdict::Deny,
            approved_by: None,
            decided_at,
            reason,
            auth_strength: None,
            grant: None,
        }
    }

    /// Returns `true` only when the call was explicitly and validly approved (`Verdict::Allow`).
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        self.verdict == Verdict::Allow
    }
}

/// Enforces the monotone verdict floor when combining a prior deterministic/decider stage
/// verdict with an [`ApprovalResolution`]: a prior `Verdict::Deny` can NEVER be downgraded to
/// `Allow` or `Ask`.
#[must_use]
pub fn enforce_monotone_floor(
    prior_verdict: Verdict,
    resolution: ApprovalResolution,
) -> ApprovalResolution {
    if prior_verdict == Verdict::Deny {
        ApprovalResolution {
            call_id: resolution.call_id,
            verdict: Verdict::Deny,
            approved_by: None,
            decided_at: resolution.decided_at,
            reason: if resolution.verdict == Verdict::Deny {
                resolution.reason
            } else {
                ResolutionReason::PriorDenyFloor
            },
            auth_strength: resolution.auth_strength,
            grant: None,
        }
    } else if resolution.verdict == Verdict::Ask {
        // Fail closed: an approval resolution may never leave a call in Ask.
        ApprovalResolution::denied(
            resolution.call_id,
            ResolutionReason::InternalFailClosed {
                detail: "approval resolution cannot emit Verdict::Ask".to_owned(),
            },
            resolution.decided_at,
        )
    } else {
        resolution
    }
}

/// Deterministic identity key for in-flight `Ask` approval coalescing.
///
/// Identical concurrent retries sharing every component —
/// `(session_id, agent_id, namespaced_tool, canonical_args_sha256, task_id)` — attach to the
/// single in-flight pending approval rather than creating duplicate approval cards or
/// double-counting against `fatigue_cap_15m`.
///
/// Calls differing in session, agent, tool, canonical args, or task never coalesce.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CoalesceKey {
    pub session_id: String,
    pub agent_id: String,
    pub namespaced_tool: String,
    pub canonical_args_sha256: [u8; 32],
    pub task_id: Option<String>,
}

impl CoalesceKey {
    /// Builds a deterministic [`CoalesceKey`] directly from a [`CanonicalCall`].
    #[must_use]
    pub fn from_canonical_call(call: &CanonicalCall) -> Self {
        Self {
            session_id: call.session_id.clone(),
            agent_id: call.agent_id.clone(),
            namespaced_tool: call.namespaced_tool.clone(),
            canonical_args_sha256: call.canonical_args_sha256,
            task_id: call.task_id.clone(),
        }
    }

    /// Builds a deterministic [`CoalesceKey`] from an [`ApprovalEvent`] and caller metadata.
    pub fn from_event(
        session_id: impl Into<String>,
        agent_id: impl Into<String>,
        event: &ApprovalEvent,
        task_id: Option<String>,
    ) -> Result<Self, ApproveError> {
        let canonical_args_sha256 = canonical_json_sha256(&event.canonical_diff.canonical_args)?;
        Ok(Self {
            session_id: session_id.into(),
            agent_id: agent_id.into(),
            namespaced_tool: event.canonical_diff.namespaced_tool.clone(),
            canonical_args_sha256,
            task_id,
        })
    }
}

/// Outcome returned by [`ApprovalController::register_pending`],
/// [`ApprovalController::register_pending_with_key`], and [`ApprovalController::register_for_call`].
#[derive(Clone, Debug, PartialEq)]
pub enum RegisterOutcome {
    /// Event passed integrity and fatigue checks and is now awaiting a signed decision.
    /// The caller is the canonical leader and should emit `DeviceToCloud::ApprovalRequest(event)`.
    Pending {
        event: ApprovalEvent,
        count_15m: u32,
    },
    /// Identical concurrent `Ask` retry attached to an existing in-flight approval.
    ///
    /// The caller MUST NOT emit a duplicate `DeviceToCloud::ApprovalRequest` frame or count
    /// this retry against `fatigue_cap_15m`; instead it awaits `canonical_call_id` via
    /// [`ApprovalController::await_decision`].
    Coalesced {
        /// Canonical in-flight `call_id` that this retry coalesced onto.
        canonical_call_id: Uuid,
        /// The retrying caller's own `call_id`.
        call_id: Uuid,
        /// The canonical in-flight [`ApprovalEvent`].
        event: ApprovalEvent,
        /// Unchanged rolling 15-minute escalation count for the session.
        count_15m: u32,
    },
    /// Session exceeded `fatigue_cap_15m` or was already paused; fails closed to `Verdict::Deny`.
    PauseSession {
        call_id: Uuid,
        verdict: Verdict,
        count_15m: u32,
        summary: String,
        /// `true` when this call caused the session to transition into paused state (emit a
        /// single consolidated `DeviceToCloud::SessionPaused` frame).
        newly_paused: bool,
        session_paused_frame: DeviceToCloud,
    },
}

/// Read-only snapshot of a pending approval entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingApprovalInfo {
    pub call_id: Uuid,
    pub session_id: String,
    pub agent_id: String,
    pub event: ApprovalEvent,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Digest used to recognise a retry of the same approval: the approval body without provenance
/// observation times, which differ on every attempt in a tainted session. Never used to verify a
/// decision; signatures stay bound to `body_sha256`.
fn coalesce_digest(event: &ApprovalEvent) -> Result<[u8; 32], ApproveError> {
    let mut provenance = event.provenance.clone();
    for entry in &mut provenance {
        entry.observed_at = DateTime::<Utc>::UNIX_EPOCH;
    }
    compute_approval_body_sha256(&event.canonical_diff, &provenance, &event.taint_state)
}

struct PendingApproval {
    session_id: String,
    agent_id: String,
    coalesce_key: CoalesceKey,
    /// [`coalesce_digest`] of `event`.
    coalesce_digest: [u8; 32],
    event: ApprovalEvent,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    resolution_tx: watch::Sender<Option<ApprovalResolution>>,
}

struct ControllerState {
    device_id: Option<String>,
    lease_auth_policy: LeaseAuthPolicy,
    fatigue: FatigueTracker,
    pending: HashMap<Uuid, PendingApproval>,
    in_flight_by_key: HashMap<(CoalesceKey, [u8; 32]), Uuid>,
    resolved: HashMap<Uuid, ApprovalResolution>,
    resolved_order: VecDeque<Uuid>,
    max_resolved_history: usize,
}

impl ControllerState {
    fn record_resolved(&mut self, resolution: ApprovalResolution) {
        let call_id = resolution.call_id;
        if let Some(existing) = self.resolved.get(&call_id)
            && existing.verdict == Verdict::Deny
        {
            // Monotone floor: never overwrite a terminal Deny with anything else.
            return;
        }
        let is_new = !self.resolved.contains_key(&call_id);
        self.resolved.insert(call_id, resolution);
        if is_new {
            self.resolved_order.push_back(call_id);
            while self.resolved_order.len() > self.max_resolved_history {
                if let Some(oldest) = self.resolved_order.pop_front() {
                    self.resolved.remove(&oldest);
                }
            }
        }
    }

    fn resolve_pending(
        &mut self,
        call_id: Uuid,
        resolution: ApprovalResolution,
    ) -> Option<ApprovalResolution> {
        let entry = self.pending.remove(&call_id)?;
        let lookup_key = (entry.coalesce_key, entry.coalesce_digest);
        if self.in_flight_by_key.get(&lookup_key) == Some(&call_id) {
            self.in_flight_by_key.remove(&lookup_key);
        }
        self.record_resolved(resolution.clone());
        let _ = entry.resolution_tx.send(Some(resolution.clone()));
        Some(resolution)
    }

    fn matches_freeze_scope(&self, entry: &PendingApproval, scope: &FreezeScope) -> bool {
        match scope {
            FreezeScope::Global => true,
            FreezeScope::Device { device_id } => {
                // Fail-closed: if no local device_id is configured, apply Device freeze to all.
                self.device_id.as_deref().is_none_or(|d| d == device_id)
            }
            FreezeScope::Agent { agent_id } => entry.agent_id == *agent_id,
            FreezeScope::Session { session_id } => entry.session_id == *session_id,
        }
    }
}

/// Thread-safe (`Send + Sync`) fail-closed approval controller managing pending approvals,
/// in-flight `Ask` retry coalescing, 15-minute fatigue caps, signed decision verification, TTL
/// expiry, and `FREEZE` cancellation.
pub struct ApprovalController {
    state: Mutex<ControllerState>,
}

impl std::fmt::Debug for ApprovalController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let pending_count = self.state.lock().map(|s| s.pending.len()).unwrap_or(0);
        let policy = self
            .state
            .lock()
            .map(|s| s.lease_auth_policy)
            .unwrap_or_default();
        f.debug_struct("ApprovalController")
            .field("pending_count", &pending_count)
            .field("lease_auth_policy", &policy)
            .finish()
    }
}

impl ApprovalController {
    /// Creates a new [`ApprovalController`] with the configured 15-minute escalation fatigue cap
    /// and the strict default [`LeaseAuthPolicy`] (Passkey only).
    #[must_use]
    pub fn new(fatigue_cap_15m: u32) -> Self {
        Self {
            state: Mutex::new(ControllerState {
                device_id: None,
                lease_auth_policy: LeaseAuthPolicy::default(),
                fatigue: FatigueTracker::new(fatigue_cap_15m),
                pending: HashMap::new(),
                in_flight_by_key: HashMap::new(),
                resolved: HashMap::new(),
                resolved_order: VecDeque::new(),
                max_resolved_history: DEFAULT_MAX_RESOLVED_HISTORY,
            }),
        }
    }

    /// Creates a new [`ApprovalController`] bound to a specific local `device_id` (used when
    /// filtering [`FreezeScope::Device`] commands).
    #[must_use]
    pub fn with_device_id(fatigue_cap_15m: u32, device_id: impl Into<String>) -> Self {
        let controller = Self::new(fatigue_cap_15m);
        if let Ok(mut guard) = controller.state.lock() {
            guard.device_id = Some(device_id.into());
        }
        controller
    }

    /// Configures the [`LeaseAuthPolicy`] enforced when verifying incoming signed
    /// [`CloudToDevice::ApprovalDecision`] frames carrying an [`ApprovalGrant`].
    #[must_use]
    pub fn with_lease_auth_policy(self, policy: LeaseAuthPolicy) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard.lease_auth_policy = policy;
        }
        self
    }

    /// Returns the active [`LeaseAuthPolicy`] enforced by this controller.
    #[must_use]
    pub fn lease_auth_policy(&self) -> LeaseAuthPolicy {
        self.state
            .lock()
            .map(|s| s.lease_auth_policy)
            .unwrap_or_default()
    }

    /// Returns the number of currently pending approvals.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.state.lock().map(|s| s.pending.len()).unwrap_or(0)
    }

    /// Returns the number of active in-flight coalescing keys currently tracked.
    #[must_use]
    pub fn in_flight_coalesce_count(&self) -> usize {
        self.state
            .lock()
            .map(|s| s.in_flight_by_key.len())
            .unwrap_or(0)
    }

    /// Returns the current rolling 15-minute escalation count for `session_id` at `now`.
    pub fn fatigue_count_15m(
        &self,
        session_id: &str,
        now: DateTime<Utc>,
    ) -> Result<u32, ApproveError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ApproveError::LockPoisoned("fatigue_count_15m"))?;
        Ok(guard.fatigue.count_15m(session_id, now))
    }

    /// Returns a snapshot of a pending approval, if still awaiting a decision.
    #[must_use]
    pub fn get_pending(&self, call_id: Uuid) -> Option<PendingApprovalInfo> {
        let guard = self.state.lock().ok()?;
        let entry = guard.pending.get(&call_id)?;
        Some(PendingApprovalInfo {
            call_id,
            session_id: entry.session_id.clone(),
            agent_id: entry.agent_id.clone(),
            event: entry.event.clone(),
            created_at: entry.created_at,
            expires_at: entry.expires_at,
        })
    }

    /// Returns the terminal [`ApprovalResolution`] recorded for `call_id`, if already resolved.
    #[must_use]
    pub fn get_resolution(&self, call_id: Uuid) -> Option<ApprovalResolution> {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.resolved.get(&call_id).cloned())
    }

    /// Records a pre-existing terminal `Verdict::Deny` for `call_id` so no later approval
    /// registration or signed `Allow` decision can ever downgrade it (monotone floor).
    pub fn record_terminal_deny(
        &self,
        call_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<ApprovalResolution, ApproveError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ApproveError::LockPoisoned("record_terminal_deny"))?;
        let resolution = ApprovalResolution::denied(call_id, ResolutionReason::PriorDenyFloor, now);
        if guard.pending.contains_key(&call_id) {
            guard.resolve_pending(call_id, resolution.clone());
        } else {
            guard.record_resolved(resolution.clone());
        }
        Ok(resolution)
    }

    /// Registers a pre-built [`ApprovalEvent`] for `session_id` / `agent_id` at `now` with an
    /// explicit deterministic [`CoalesceKey`].
    ///
    /// Enforces:
    /// - Non-empty `session_id` and `agent_id`
    /// - Canonical `body_sha256` integrity check on `event`
    /// - `event.expires_at > now`
    /// - No duplicate `call_id` (pending or already resolved)
    /// - In-flight `Ask` retry coalescing: if an active, non-expired pending approval already
    ///   exists for `coalesce_key` (and `session_id` is not paused), attaches to that canonical
    ///   approval and returns [`RegisterOutcome::Coalesced`] without incrementing `fatigue_cap_15m`
    ///   or creating a duplicate pending entry.
    /// - Rolling 15-minute fatigue cap (returns [`RegisterOutcome::PauseSession`] with
    ///   `Verdict::Deny` and a consolidated `DeviceToCloud::SessionPaused` frame when
    ///   `ℓ > fatigue_cap_15m` or session is already paused)
    pub fn register_pending_with_key(
        &self,
        session_id: impl Into<String>,
        agent_id: impl Into<String>,
        event: ApprovalEvent,
        coalesce_key: CoalesceKey,
        now: DateTime<Utc>,
    ) -> Result<RegisterOutcome, ApproveError> {
        let session_id = session_id.into();
        let agent_id = agent_id.into();
        if session_id.trim().is_empty() {
            return Err(ApproveError::InvalidInput(
                "register_pending 'session_id' must be non-empty".to_owned(),
            ));
        }
        if agent_id.trim().is_empty() {
            return Err(ApproveError::InvalidInput(
                "register_pending 'agent_id' must be non-empty".to_owned(),
            ));
        }

        verify_approval_event_integrity(&event)?;
        let digest = coalesce_digest(&event)?;

        if now >= event.expires_at {
            return Err(ApproveError::Expired {
                call_id: event.call_id,
                now,
                expires_at: event.expires_at,
            });
        }

        let mut guard = self
            .state
            .lock()
            .map_err(|_| ApproveError::LockPoisoned("register_pending"))?;

        let call_id = event.call_id;
        if guard.pending.contains_key(&call_id) || guard.resolved.contains_key(&call_id) {
            return Err(ApproveError::DuplicateCallId(call_id));
        }

        // Check for an active in-flight approval matching BOTH `coalesce_key` and the approval
        // body, ignoring only observation times (preventing taint escalation or resolved path/URL
        // drift from riding on a stale card).
        let lookup_key = (coalesce_key.clone(), digest);
        if let Some(&existing_call_id) = guard.in_flight_by_key.get(&lookup_key) {
            let existing_expired = guard
                .pending
                .get(&existing_call_id)
                .is_none_or(|entry| now >= entry.expires_at);
            if existing_expired {
                let _ = guard.resolve_pending(
                    existing_call_id,
                    ApprovalResolution::denied(existing_call_id, ResolutionReason::Expired, now),
                );
                guard.in_flight_by_key.remove(&lookup_key);
            } else if !guard.fatigue.is_session_paused(&session_id) {
                let existing_event = guard
                    .pending
                    .get(&existing_call_id)
                    .expect("in-flight pending entry verified present")
                    .event
                    .clone();
                if ct_eq_32(&coalesce_digest(&existing_event)?, &digest) {
                    let count_15m = guard.fatigue.count_15m(&session_id, now);
                    tracing::debug!(
                        %call_id,
                        canonical_call_id = %existing_call_id,
                        tool = %coalesce_key.namespaced_tool,
                        count_15m,
                        "coalesced identical in-flight ASK retry onto existing pending approval"
                    );
                    return Ok(RegisterOutcome::Coalesced {
                        canonical_call_id: existing_call_id,
                        call_id,
                        event: existing_event,
                        count_15m,
                    });
                }
            }
        }

        let was_paused = guard.fatigue.is_session_paused(&session_id);
        let outcome = guard.fatigue.record_escalation(&session_id, now);
        match outcome {
            FatigueOutcome::WithinCap { count_15m } => {
                let expires_at = event.expires_at;
                let (resolution_tx, _rx) = watch::channel(None);
                guard.in_flight_by_key.insert(lookup_key, call_id);
                guard.pending.insert(
                    call_id,
                    PendingApproval {
                        session_id,
                        agent_id,
                        coalesce_key,
                        coalesce_digest: digest,
                        event: event.clone(),
                        created_at: now,
                        expires_at,
                        resolution_tx,
                    },
                );
                Ok(RegisterOutcome::Pending { event, count_15m })
            }
            FatigueOutcome::CapExceeded {
                count_15m,
                ref summary,
            } => {
                let frame = outcome
                    .to_session_paused_frame(session_id.clone())
                    .unwrap_or_else(|| DeviceToCloud::SessionPaused {
                        session_id: session_id.clone(),
                        reason: summary.clone(),
                    });
                let summary_owned = summary.clone();
                guard.record_resolved(ApprovalResolution::denied(
                    call_id,
                    ResolutionReason::FatiguePaused {
                        summary: summary_owned.clone(),
                    },
                    now,
                ));
                Ok(RegisterOutcome::PauseSession {
                    call_id,
                    verdict: Verdict::Deny,
                    count_15m,
                    summary: summary_owned,
                    newly_paused: !was_paused,
                    session_paused_frame: frame,
                })
            }
            FatigueOutcome::StormPaused { ref summary } => {
                let count_15m = guard.fatigue.count_15m(&session_id, now);
                let frame = outcome
                    .to_session_paused_frame(session_id.clone())
                    .unwrap_or_else(|| DeviceToCloud::SessionPaused {
                        session_id: session_id.clone(),
                        reason: summary.clone(),
                    });
                let summary_owned = summary.clone();
                guard.record_resolved(ApprovalResolution::denied(
                    call_id,
                    ResolutionReason::FatiguePaused {
                        summary: summary_owned.clone(),
                    },
                    now,
                ));
                Ok(RegisterOutcome::PauseSession {
                    call_id,
                    verdict: Verdict::Deny,
                    count_15m,
                    summary: summary_owned,
                    newly_paused: !was_paused,
                    session_paused_frame: frame,
                })
            }
        }
    }

    /// Registers a pre-built [`ApprovalEvent`] for `session_id` / `agent_id` at `now`, deriving
    /// a deterministic [`CoalesceKey`] with `task_id = None`.
    pub fn register_pending(
        &self,
        session_id: impl Into<String>,
        agent_id: impl Into<String>,
        event: ApprovalEvent,
        now: DateTime<Utc>,
    ) -> Result<RegisterOutcome, ApproveError> {
        let session_id = session_id.into();
        let agent_id = agent_id.into();
        let key = CoalesceKey::from_event(&session_id, &agent_id, &event, None)?;
        self.register_pending_with_key(session_id, agent_id, event, key, now)
    }

    /// Convenience helper combining [`build_approval_event`] and [`Self::register_pending_with_key`]
    /// for a [`CanonicalCall`], keyed deterministically on
    /// `(session_id, agent_id, namespaced_tool, canonical_args_sha256, task_id)`.
    pub fn register_for_call(
        &self,
        call: &CanonicalCall,
        provenance: Vec<ProvenanceEntry>,
        taint_state: TaintState,
        ttl_secs: u64,
        now: DateTime<Utc>,
    ) -> Result<RegisterOutcome, ApproveError> {
        let event = build_approval_event(call, provenance, taint_state, ttl_secs, now)?;
        let key = CoalesceKey::from_canonical_call(call);
        self.register_pending_with_key(
            call.session_id.clone(),
            call.agent_id.clone(),
            event,
            key,
            now,
        )
    }

    /// Verifies and applies an incoming signed [`CloudToDevice::ApprovalDecision`] frame.
    ///
    /// Enforces:
    /// - Strict Ed25519 signature verification (`VerifyingKey::verify_strict`)
    /// - Constant-time `body_sha256` match against the pending [`ApprovalEvent`]
    /// - Valid terminal verdict (`Verdict::Allow` or `Verdict::Deny`; rejects `Verdict::Ask`)
    /// - TTL validity (`now <= expires_at` and `decided_at <= expires_at`)
    /// - Single-use consumption and monotone floor (never downgrades a prior `Deny`)
    ///
    /// On tamper, bad signature, mismatched `body_sha256`, invalid verdict, or expired TTL for an
    /// active pending `call_id`, this method immediately consumes the pending entry, resolves its
    /// waiter to `Verdict::Deny`, and returns `Err(...)`.
    pub fn submit_signed_decision(
        &self,
        cloud_verifying_key: &VerifyingKey,
        decision_frame: &CloudToDevice,
        now: DateTime<Utc>,
    ) -> Result<ApprovalResolution, ApproveError> {
        let (
            call_id,
            verdict,
            body_sha256,
            auth_strength,
            decided_by,
            decided_at,
            grant,
            cloud_sig,
        ) = match decision_frame {
            CloudToDevice::ApprovalDecision {
                call_id,
                verdict,
                body_sha256,
                auth_strength,
                decided_by,
                decided_at,
                grant,
                cloud_sig,
            } => (
                *call_id,
                *verdict,
                *body_sha256,
                *auth_strength,
                decided_by.as_str(),
                *decided_at,
                grant.as_ref(),
                *cloud_sig,
            ),
            other => {
                return Err(ApproveError::UnexpectedFrame {
                    expected: "approval_decision",
                    actual: cloud_frame_kind(other),
                });
            }
        };

        let mut guard = self
            .state
            .lock()
            .map_err(|_| ApproveError::LockPoisoned("submit_signed_decision"))?;

        let (expected_body_sha256, expires_at) = match guard.pending.get(&call_id) {
            Some(entry) => (entry.event.body_sha256, entry.expires_at),
            None => {
                if let Some(prior) = guard.resolved.get(&call_id)
                    && prior.verdict == Verdict::Deny
                    && verdict == Verdict::Allow
                {
                    return Err(ApproveError::MonotoneViolation(call_id));
                }
                return Err(ApproveError::UnknownOrResolvedCallId(call_id));
            }
        };

        // 1. Check TTL expiry first (fail closed to Deny if expired).
        if now > expires_at {
            guard.resolve_pending(
                call_id,
                ApprovalResolution::denied(call_id, ResolutionReason::Expired, now),
            );
            return Err(ApproveError::Expired {
                call_id,
                now,
                expires_at,
            });
        }

        // 2. Verify strict Ed25519 signature (binding auth_strength + grant), constant-time
        //    body_sha256 match, frame-vs-grant auth_strength equality, and LeaseAuthPolicy.
        let lease_auth_policy = guard.lease_auth_policy;
        if let Err(err) = verify_approval_decision_with_policy(
            cloud_verifying_key,
            call_id,
            &expected_body_sha256,
            verdict,
            &body_sha256,
            auth_strength,
            decided_by,
            decided_at,
            grant,
            &cloud_sig,
            lease_auth_policy,
        ) {
            let detail = err.to_string();
            tracing::warn!(%call_id, error = %detail, "signed approval decision failed verification; failing closed to Deny");
            guard.resolve_pending(
                call_id,
                ApprovalResolution::denied(
                    call_id,
                    ResolutionReason::TamperRejected { detail },
                    now,
                ),
            );
            return Err(err);
        }

        // 3. Reject non-terminal Ask verdict (fail closed to Deny).
        if verdict == Verdict::Ask {
            let err = ApproveError::InvalidDecisionVerdict { verdict };
            guard.resolve_pending(
                call_id,
                ApprovalResolution::denied(
                    call_id,
                    ResolutionReason::TamperRejected {
                        detail: err.to_string(),
                    },
                    now,
                ),
            );
            return Err(err);
        }

        // 4. Reject decisions stamped after the approval's expiry.
        if decided_at > expires_at {
            guard.resolve_pending(
                call_id,
                ApprovalResolution::denied(call_id, ResolutionReason::Expired, now),
            );
            return Err(ApproveError::Expired {
                call_id,
                now: decided_at,
                expires_at,
            });
        }

        // 5. Consume pending approval (single-use) and wake waiter.
        let reason = match verdict {
            Verdict::Allow => ResolutionReason::OwnerApproved,
            Verdict::Deny => ResolutionReason::OwnerDenied,
            Verdict::Ask => unreachable!("Verdict::Ask already rejected above"),
        };
        let resolution = ApprovalResolution {
            call_id,
            verdict,
            approved_by: (verdict == Verdict::Allow).then(|| decided_by.to_owned()),
            decided_at,
            reason,
            auth_strength: Some(auth_strength),
            grant: (verdict == Verdict::Allow)
                .then(|| grant.cloned())
                .flatten(),
        };
        guard.resolve_pending(call_id, resolution.clone());
        Ok(resolution)
    }

    /// Awaits a terminal decision for `call_id` up to `timeout`.
    ///
    /// Supports multiple concurrent coalesced waiters subscribing to the same canonical
    /// `call_id` so every waiter receives the exact same terminal [`ApprovalResolution`].
    ///
    /// Strictly fail-closed: if `timeout` elapses, the waiter channel closes, or `call_id` is
    /// unknown, transitions the pending approval to `Verdict::Deny` (waking all coalesced
    /// waiters) and returns an [`ApprovalResolution`] with `verdict == Verdict::Deny`.
    pub async fn await_decision(&self, call_id: Uuid, timeout: StdDuration) -> ApprovalResolution {
        let mut rx = {
            let Ok(guard) = self.state.lock() else {
                return ApprovalResolution::denied(
                    call_id,
                    ResolutionReason::InternalFailClosed {
                        detail: "approval controller lock poisoned".to_owned(),
                    },
                    Utc::now(),
                );
            };

            if let Some(entry) = guard.pending.get(&call_id) {
                entry.resolution_tx.subscribe()
            } else if let Some(resolved) = guard.resolved.get(&call_id) {
                return resolved.clone();
            } else {
                return ApprovalResolution::denied(
                    call_id,
                    ResolutionReason::UnknownCallId,
                    Utc::now(),
                );
            }
        };

        let wait_fut = async {
            loop {
                if let Some(resolution) = rx.borrow_and_update().clone() {
                    return Ok(resolution);
                }
                if rx.changed().await.is_err() {
                    if let Some(resolution) = rx.borrow_and_update().clone() {
                        return Ok(resolution);
                    }
                    return Err(());
                }
            }
        };

        match tokio::time::timeout(timeout, wait_fut).await {
            Ok(Ok(resolution)) => resolution,
            Ok(Err(())) => {
                let now = Utc::now();
                let Ok(mut guard) = self.state.lock() else {
                    return ApprovalResolution::denied(
                        call_id,
                        ResolutionReason::InternalFailClosed {
                            detail: "approval controller lock poisoned after channel close"
                                .to_owned(),
                        },
                        now,
                    );
                };
                if let Some(resolved) = guard.resolved.get(&call_id) {
                    return resolved.clone();
                }
                let denied = ApprovalResolution::denied(
                    call_id,
                    ResolutionReason::InternalFailClosed {
                        detail: "approval waiter channel closed without resolution".to_owned(),
                    },
                    now,
                );
                guard.resolve_pending(call_id, denied.clone());
                denied
            }
            Err(_elapsed) => {
                let now = Utc::now();
                let timed_out =
                    ApprovalResolution::denied(call_id, ResolutionReason::TimedOut, now);
                if let Ok(mut guard) = self.state.lock() {
                    if guard.pending.contains_key(&call_id) {
                        guard.resolve_pending(call_id, timed_out.clone());
                    } else if let Some(existing) = guard.resolved.get(&call_id) {
                        if existing.verdict == Verdict::Deny {
                            return existing.clone();
                        }
                        // Monotone fail-closed: caller timed out before observing any Allow,
                        // so ensure the recorded verdict is at least Deny.
                        guard.record_resolved(timed_out.clone());
                    } else {
                        guard.record_resolved(timed_out.clone());
                    }
                }
                tracing::warn!(%call_id, timeout_ms = timeout.as_millis(), "approval timed out; failing closed to Deny");
                timed_out
            }
        }
    }

    /// Transitions every pending approval with `now > expires_at` strictly to `Verdict::Deny`
    /// and immediately wakes any awaiting callers.
    pub fn expire_stale(&self, now: DateTime<Utc>) -> Vec<ApprovalResolution> {
        let Ok(mut guard) = self.state.lock() else {
            return Vec::new();
        };
        let expired_ids: Vec<Uuid> = guard
            .pending
            .iter()
            .filter_map(|(&id, entry)| (now > entry.expires_at).then_some(id))
            .collect();

        let mut resolutions = Vec::with_capacity(expired_ids.len());
        for call_id in expired_ids {
            let resolution = ApprovalResolution::denied(call_id, ResolutionReason::Expired, now);
            if let Some(res) = guard.resolve_pending(call_id, resolution) {
                resolutions.push(res);
            }
        }
        resolutions
    }

    /// Immediately resolves all pending approvals matching `scope` to `Verdict::Deny` on `FREEZE`.
    pub fn deny_all_pending_for_freeze(&self, scope: &FreezeScope) -> Vec<ApprovalResolution> {
        self.deny_all_pending_for_freeze_at(scope, Utc::now())
    }

    /// Deterministic timestamp variant of [`Self::deny_all_pending_for_freeze`].
    pub fn deny_all_pending_for_freeze_at(
        &self,
        scope: &FreezeScope,
        now: DateTime<Utc>,
    ) -> Vec<ApprovalResolution> {
        let Ok(mut guard) = self.state.lock() else {
            return Vec::new();
        };
        let matching_ids: Vec<Uuid> = guard
            .pending
            .iter()
            .filter_map(|(&id, entry)| guard.matches_freeze_scope(entry, scope).then_some(id))
            .collect();

        let mut resolutions = Vec::with_capacity(matching_ids.len());
        for call_id in matching_ids {
            let resolution = ApprovalResolution::denied(
                call_id,
                ResolutionReason::Frozen {
                    scope: scope.clone(),
                },
                now,
            );
            if let Some(res) = guard.resolve_pending(call_id, resolution) {
                resolutions.push(res);
            }
        }
        resolutions
    }

    /// Verifies a signed [`CloudToDevice::FreezeCommand`] frame and, when `active == true`,
    /// immediately denies all affected pending approvals.
    ///
    /// Returns `(scope, active, denied_resolutions)`.
    pub fn apply_signed_freeze_command(
        &self,
        cloud_verifying_key: &VerifyingKey,
        frame: &CloudToDevice,
        now: DateTime<Utc>,
    ) -> Result<(FreezeScope, bool, Vec<ApprovalResolution>), ApproveError> {
        let (scope, active, _issued_at) = verify_freeze_command_frame(cloud_verifying_key, frame)?;
        let denied = if active {
            self.deny_all_pending_for_freeze_at(&scope, now)
        } else {
            Vec::new()
        };
        Ok((scope, active, denied))
    }

    /// Counts currently pending approvals whose info matches `predicate` without mutating state.
    #[must_use]
    pub fn count_pending_matching<F>(&self, mut predicate: F) -> usize
    where
        F: FnMut(&PendingApprovalInfo) -> bool,
    {
        let Ok(guard) = self.state.lock() else {
            return 0;
        };
        guard
            .pending
            .iter()
            .filter(|&(call_id, entry)| {
                let info = PendingApprovalInfo {
                    call_id: *call_id,
                    session_id: entry.session_id.clone(),
                    agent_id: entry.agent_id.clone(),
                    event: entry.event.clone(),
                    created_at: entry.created_at,
                    expires_at: entry.expires_at,
                };
                predicate(&info)
            })
            .count()
    }

    /// Immediately fails closed all pending approvals matching `predicate` to `Verdict::Deny`
    /// with [`ResolutionReason::RecipientErased`], recording a monotone `Deny` floor so no later
    /// signed `Allow` decision (or Telegram/Slack/Discord tap) can ever approve or execute them.
    pub fn deny_pending_matching<F>(
        &self,
        now: DateTime<Utc>,
        mut predicate: F,
    ) -> Vec<ApprovalResolution>
    where
        F: FnMut(&PendingApprovalInfo) -> bool,
    {
        let Ok(mut guard) = self.state.lock() else {
            return Vec::new();
        };
        let matching_ids: Vec<Uuid> = guard
            .pending
            .iter()
            .filter_map(|(&call_id, entry)| {
                let info = PendingApprovalInfo {
                    call_id,
                    session_id: entry.session_id.clone(),
                    agent_id: entry.agent_id.clone(),
                    event: entry.event.clone(),
                    created_at: entry.created_at,
                    expires_at: entry.expires_at,
                };
                predicate(&info).then_some(call_id)
            })
            .collect();

        let mut resolutions = Vec::with_capacity(matching_ids.len());
        for call_id in matching_ids {
            let resolution =
                ApprovalResolution::denied(call_id, ResolutionReason::RecipientErased, now);
            if let Some(res) = guard.resolve_pending(call_id, resolution) {
                resolutions.push(res);
            }
        }
        resolutions
    }

    /// Immediately fails closed all pending approvals to `Verdict::Deny` when the outbound cloud
    /// WSS connection drops.
    pub fn deny_all_pending_on_disconnect(&self) -> Vec<ApprovalResolution> {
        self.deny_all_pending_on_disconnect_at(Utc::now())
    }

    /// Deterministic timestamp variant of [`Self::deny_all_pending_on_disconnect`].
    pub fn deny_all_pending_on_disconnect_at(&self, now: DateTime<Utc>) -> Vec<ApprovalResolution> {
        let Ok(mut guard) = self.state.lock() else {
            return Vec::new();
        };
        let all_ids: Vec<Uuid> = guard.pending.keys().copied().collect();
        let mut resolutions = Vec::with_capacity(all_ids.len());
        for call_id in all_ids {
            let resolution =
                ApprovalResolution::denied(call_id, ResolutionReason::RelayDisconnected, now);
            if let Some(res) = guard.resolve_pending(call_id, resolution) {
                resolutions.push(res);
            }
        }
        resolutions
    }

    /// Triggers a decider storm pause for `session_id` and immediately resolves any in-flight
    /// pending approvals for that session to `Verdict::Deny`.
    pub fn trigger_decider_storm(
        &self,
        session_id: &str,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<(FatigueOutcome, Vec<ApprovalResolution>), ApproveError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ApproveError::LockPoisoned("trigger_decider_storm"))?;
        let outcome = guard.fatigue.trigger_decider_storm(session_id, reason, now);
        let summary = outcome.summary().unwrap_or(reason).to_owned();
        let matching_ids: Vec<Uuid> = guard
            .pending
            .iter()
            .filter_map(|(&id, entry)| (entry.session_id == session_id).then_some(id))
            .collect();
        let mut denied = Vec::with_capacity(matching_ids.len());
        for call_id in matching_ids {
            let resolution = ApprovalResolution::denied(
                call_id,
                ResolutionReason::FatiguePaused {
                    summary: summary.clone(),
                },
                now,
            );
            if let Some(res) = guard.resolve_pending(call_id, resolution) {
                denied.push(res);
            }
        }
        Ok((outcome, denied))
    }

    /// Returns `true` if `session_id` is currently paused due to fatigue cap or decider storm.
    pub fn is_session_paused(&self, session_id: &str) -> Result<bool, ApproveError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| ApproveError::LockPoisoned("is_session_paused"))?;
        Ok(guard.fatigue.is_session_paused(session_id))
    }

    /// Clears a session pause and resets its 15-minute fatigue window after owner review.
    pub fn clear_session_pause(&self, session_id: &str) -> Result<bool, ApproveError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ApproveError::LockPoisoned("clear_session_pause"))?;
        Ok(guard.fatigue.clear_session_pause(session_id))
    }
}
