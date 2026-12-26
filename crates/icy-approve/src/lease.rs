//! Fail-closed, bounded runtime store for verified [`ApprovalGrant`] leases.
//!
//! Security invariants:
//! - Leases may ONLY bypass an `Ask` prompt — callers MUST NEVER consult [`LeaseStore`] when
//!   Ring-0, PDP, Rule-of-Two, `icy-intent`, or `icy-decider` produced `Verdict::Deny`.
//! - Every lease is strictly bound to `(session_id, agent_id, approved_by, max_taint, grant)`.
//! - **Taint ceiling:** if session `taint.trust > lease.max_taint.trust` or
//!   `taint.sens > lease.max_taint.sens`, matching fails closed (`None`) so a lease granted under
//!   clean taint can never be reused after session taint escalates.
//! - **Strict scope binding:** missing or empty `target_pattern` (`ToolAndTarget`) or `task_id`
//!   (`Task`) never act as wildcards; `ToolAndTarget` requires at least one resolved path/URL
//!   target and requires EVERY resolved target to match `target_pattern`.
//! - **Amount binding:** a lease never covers a monetary call, and any other number in a later
//!   call must stay at or below the value in the call the owner approved.
//! - **Atomic consumption & bounded memory:** `remaining_uses` is decremented atomically under
//!   the store mutex, exhausted/expired leases are evicted, and active capacity is strictly
//!   bounded (default [`DEFAULT_MAX_LEASES`] = 4,096).
//! - **Instant freeze revocation:** [`LeaseStore::revoke_for_freeze`] clears all affected leases
//!   on `Global`, `Device`, `Agent`, or `Session` freezes.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use icy_types::{
    ApprovalGrant, CanonicalCall, CanonicalPath, CanonicalUrl, FreezeScope, GrantScope, TaintState,
    split_canonical_root,
};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::ApproveError;
use crate::crypto::{LeaseAuthPolicy, validate_approval_grant_with_policy};

/// Default maximum number of concurrently active approval leases tracked by [`LeaseStore`].
pub const DEFAULT_MAX_LEASES: usize = 4_096;

/// Verified runtime approval lease stored in [`LeaseStore`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalLease {
    pub session_id: String,
    pub agent_id: String,
    pub approved_by: String,
    pub max_taint: TaintState,
    pub grant: ApprovalGrant,
    pub remaining_uses: Option<u32>,
    /// Every number in the approved call, by JSON pointer. A later call must carry the same
    /// fields, each at or below the approved value.
    #[serde(default)]
    pub numeric_ceilings: BTreeMap<String, Decimal>,
    /// Hash of the approved arguments when the lease covers only that exact call, as for a tool
    /// that runs commands.
    #[serde(default)]
    pub exact_args_sha256: Option<[u8; 32]>,
}

/// Summary returned when [`LeaseStore::try_consume_lease`] atomically matches and consumes a lease.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseMatch {
    pub grant_id: Uuid,
    pub scope: GrantScope,
    pub namespaced_tool: String,
    pub approved_by: String,
    pub remaining_uses: Option<u32>,
    pub expires_at: DateTime<Utc>,
}

struct LeaseStoreState {
    max_leases: usize,
    max_seen_history: usize,
    lease_auth_policy: LeaseAuthPolicy,
    leases: VecDeque<ApprovalLease>,
    seen_grant_ids: HashSet<Uuid>,
    seen_order: VecDeque<Uuid>,
}

impl LeaseStoreState {
    fn purge_expired_and_exhausted(&mut self, now: DateTime<Utc>) -> usize {
        let before = self.leases.len();
        self.leases
            .retain(|lease| now < lease.grant.expires_at && lease.remaining_uses != Some(0));
        before.saturating_sub(self.leases.len())
    }

    fn record_seen_grant(&mut self, grant_id: Uuid) {
        if self.seen_grant_ids.insert(grant_id) {
            self.seen_order.push_back(grant_id);
            while self.seen_order.len() > self.max_seen_history {
                if let Some(oldest) = self.seen_order.pop_front() {
                    self.seen_grant_ids.remove(&oldest);
                }
            }
        }
    }
}

/// Thread-safe (`Send + Sync`), fail-closed, bounded runtime store for verified [`ApprovalLease`]s.
pub struct LeaseStore {
    state: Mutex<LeaseStoreState>,
}

impl Default for LeaseStore {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for LeaseStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let active = self.state.lock().map(|s| s.leases.len()).unwrap_or(0);
        let max_leases = self.state.lock().map(|s| s.max_leases).unwrap_or(0);
        let policy = self
            .state
            .lock()
            .map(|s| s.lease_auth_policy)
            .unwrap_or_default();
        f.debug_struct("LeaseStore")
            .field("active_leases", &active)
            .field("max_leases", &max_leases)
            .field("lease_auth_policy", &policy)
            .finish()
    }
}

impl LeaseStore {
    /// Creates a new [`LeaseStore`] bounded to [`DEFAULT_MAX_LEASES`] (4,096) active leases with
    /// the strict default [`LeaseAuthPolicy`] (Passkey only).
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_LEASES)
    }

    /// Creates a new [`LeaseStore`] bounded to `max_leases` active leases (clamped to `>= 1`)
    /// with the strict default [`LeaseAuthPolicy`] (Passkey only).
    #[must_use]
    pub fn with_capacity(max_leases: usize) -> Self {
        Self::with_policy(max_leases, LeaseAuthPolicy::default())
    }

    /// Creates a new [`LeaseStore`] with explicit capacity and [`LeaseAuthPolicy`].
    #[must_use]
    pub fn with_policy(max_leases: usize, lease_auth_policy: LeaseAuthPolicy) -> Self {
        let max_leases = max_leases.max(1);
        let max_seen_history = max_leases.saturating_mul(4).max(16_384);
        Self {
            state: Mutex::new(LeaseStoreState {
                max_leases,
                max_seen_history,
                lease_auth_policy,
                leases: VecDeque::new(),
                seen_grant_ids: HashSet::new(),
                seen_order: VecDeque::new(),
            }),
        }
    }

    /// Returns the active [`LeaseAuthPolicy`] enforced by this store.
    #[must_use]
    pub fn lease_auth_policy(&self) -> LeaseAuthPolicy {
        self.state
            .lock()
            .map(|s| s.lease_auth_policy)
            .unwrap_or_default()
    }

    /// Returns the configured maximum number of concurrently active leases.
    #[must_use]
    pub fn max_capacity(&self) -> usize {
        self.state.lock().map(|s| s.max_leases).unwrap_or(0)
    }

    /// Returns the current number of stored leases (including any not yet lazily purged).
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.state.lock().map(|s| s.leases.len()).unwrap_or(0)
    }

    /// Returns the number of currently valid, non-expired, non-exhausted leases at `now`.
    #[must_use]
    pub fn active_count_at(&self, now: DateTime<Utc>) -> usize {
        self.state
            .lock()
            .map(|s| {
                s.leases
                    .iter()
                    .filter(|l| now < l.grant.expires_at && l.remaining_uses != Some(0))
                    .count()
            })
            .unwrap_or(0)
    }

    /// Evicts all leases expired (`now >= expires_at`) or exhausted (`remaining_uses == Some(0)`).
    /// Returns the number of evicted leases.
    #[must_use]
    pub fn purge_expired(&self, now: DateTime<Utc>) -> usize {
        let Ok(mut guard) = self.state.lock() else {
            return 0;
        };
        guard.purge_expired_and_exhausted(now)
    }

    /// Inserts a pre-built [`ApprovalLease`] after enforcing [`LeaseAuthPolicy`], structural
    /// grant invariants, non-empty metadata, non-zero remaining uses, and non-expiry.
    ///
    /// Returns:
    /// - `Ok(true)` if the lease was newly inserted.
    /// - `Ok(false)` if `lease.grant.grant_id` was already seen (replay protection).
    /// - `Err(ApproveError::InsufficientAuthStrength)` if `lease.grant.auth_strength` violates
    ///   this store's [`LeaseAuthPolicy`] (including unconditional rejection of `AuthStrength::Sms`).
    /// - `Err(ApproveError::InvalidInput)` if any metadata or grant scope invariant fails.
    /// - `Err(ApproveError::Expired)` if `now >= lease.grant.expires_at`.
    pub fn insert(&self, lease: ApprovalLease, now: DateTime<Utc>) -> Result<bool, ApproveError> {
        if lease.session_id.trim().is_empty() {
            return Err(ApproveError::InvalidInput(
                "approval lease 'session_id' must be non-empty".to_owned(),
            ));
        }
        if lease.agent_id.trim().is_empty() {
            return Err(ApproveError::InvalidInput(
                "approval lease 'agent_id' must be non-empty".to_owned(),
            ));
        }
        if lease.approved_by.trim().is_empty() {
            return Err(ApproveError::InvalidInput(
                "approval lease 'approved_by' must be non-empty".to_owned(),
            ));
        }
        if lease.remaining_uses == Some(0) {
            return Err(ApproveError::InvalidInput(
                "approval lease 'remaining_uses' must be >= 1 when specified".to_owned(),
            ));
        }

        let mut guard = self
            .state
            .lock()
            .map_err(|_| ApproveError::LockPoisoned("insert"))?;

        validate_approval_grant_with_policy(&lease.grant, guard.lease_auth_policy)?;

        if now >= lease.grant.expires_at {
            return Err(ApproveError::Expired {
                call_id: lease.grant.grant_id,
                now,
                expires_at: lease.grant.expires_at,
            });
        }

        if guard.seen_grant_ids.contains(&lease.grant.grant_id) {
            return Ok(false);
        }

        guard.purge_expired_and_exhausted(now);
        while guard.leases.len() >= guard.max_leases {
            // Bounded fail-closed eviction: dropping the oldest lease only causes re-prompting.
            let _ = guard.leases.pop_front();
        }

        guard.record_seen_grant(lease.grant.grant_id);
        guard.leases.push_back(lease);
        Ok(true)
    }

    /// Registers a cryptographically verified [`ApprovalGrant`] as a runtime lease bound to
    /// `(session_id, agent_id, approved_by, max_taint)`.
    ///
    /// Enforces this store's [`LeaseAuthPolicy`] (unconditionally rejecting `AuthStrength::Sms`),
    /// structural grant invariants, and expiry via [`Self::insert`].
    pub fn register_lease(
        &self,
        session_id: impl Into<String>,
        agent_id: impl Into<String>,
        approved_by: impl Into<String>,
        max_taint: TaintState,
        grant: ApprovalGrant,
        now: DateTime<Utc>,
    ) -> Result<bool, ApproveError> {
        let remaining_uses = grant.max_uses;
        self.insert(
            ApprovalLease {
                session_id: session_id.into(),
                agent_id: agent_id.into(),
                approved_by: approved_by.into(),
                max_taint,
                grant,
                remaining_uses,
                numeric_ceilings: BTreeMap::new(),
                exact_args_sha256: None,
            },
            now,
        )
    }

    /// Like [`Self::register_lease`], and also binds the lease to the numbers in `call`, the
    /// call the owner saw. Approving `limit: 10` never covers `limit: 1000000`. With `exact_args`
    /// the lease covers repeats of the approved arguments only: use it for tools that run commands.
    pub fn register_lease_for_call(
        &self,
        call: &CanonicalCall,
        exact_args: bool,
        approved_by: impl Into<String>,
        max_taint: TaintState,
        grant: ApprovalGrant,
        now: DateTime<Utc>,
    ) -> Result<bool, ApproveError> {
        let numeric_ceilings = numeric_leaves(&call.canonical_args).ok_or_else(|| {
            ApproveError::InvalidInput(
                "approved call holds a number a lease cannot bound exactly".to_owned(),
            )
        })?;
        self.insert(
            ApprovalLease {
                session_id: call.session_id.clone(),
                agent_id: call.agent_id.clone(),
                approved_by: approved_by.into(),
                max_taint,
                remaining_uses: grant.max_uses,
                grant,
                numeric_ceilings,
                exact_args_sha256: exact_args.then_some(call.canonical_args_sha256),
            },
            now,
        )
    }

    /// Atomically attempts to match and consume an active lease for `(session_id, agent_id, call)`
    /// under current session `taint` at `now`.
    ///
    /// Strictly fail-closed: returns `None` on lock poisoning, expiry, exhaustion, session/agent
    /// mismatch, tool mismatch, taint ceiling escalation (`taint.trust > max_taint.trust ||
    /// taint.sens > max_taint.sens`), missing/mismatched `task_id`, or empty/non-matching targets.
    #[must_use]
    pub fn try_consume_lease(
        &self,
        session_id: &str,
        agent_id: &str,
        call: &CanonicalCall,
        taint: &TaintState,
        now: DateTime<Utc>,
    ) -> Option<LeaseMatch> {
        if session_id.trim().is_empty() || agent_id.trim().is_empty() {
            return None;
        }
        if call.session_id != session_id || call.agent_id != agent_id {
            return None;
        }

        let Ok(mut guard) = self.state.lock() else {
            // Fail closed on poisoned mutex.
            return None;
        };

        guard.purge_expired_and_exhausted(now);

        let match_idx = guard
            .leases
            .iter()
            .position(|lease| lease_matches(lease, session_id, agent_id, call, taint, now))?;

        let lease = guard.leases.get_mut(match_idx)?;
        if let Some(rem) = lease.remaining_uses.as_mut() {
            if *rem == 0 {
                // Defensive guard; exhausted leases are already purged above.
                guard.leases.remove(match_idx);
                return None;
            }
            *rem -= 1;
        }

        let matched = LeaseMatch {
            grant_id: lease.grant.grant_id,
            scope: lease.grant.scope,
            namespaced_tool: lease.grant.namespaced_tool.clone(),
            approved_by: lease.approved_by.clone(),
            remaining_uses: lease.remaining_uses,
            expires_at: lease.grant.expires_at,
        };

        if lease.remaining_uses == Some(0) {
            guard.leases.remove(match_idx);
        }

        Some(matched)
    }

    /// Immediately revokes all active leases matching `scope` when a `FREEZE` is applied.
    ///
    /// - `FreezeScope::Global` and `FreezeScope::Device { .. }` clear ALL active leases.
    /// - `FreezeScope::Agent { agent_id }` clears all leases bound to `agent_id`.
    /// - `FreezeScope::Session { session_id }` clears all leases bound to `session_id`.
    ///
    /// Returns the number of revoked leases.
    #[must_use]
    pub fn revoke_for_freeze(&self, scope: &FreezeScope) -> usize {
        let Ok(mut guard) = self.state.lock() else {
            return 0;
        };
        let before = guard.leases.len();
        match scope {
            FreezeScope::Global | FreezeScope::Device { .. } => {
                guard.leases.clear();
            }
            FreezeScope::Agent { agent_id } => {
                guard.leases.retain(|lease| lease.agent_id != *agent_id);
            }
            FreezeScope::Session { session_id } => {
                guard.leases.retain(|lease| lease.session_id != *session_id);
            }
        }
        before.saturating_sub(guard.leases.len())
    }

    /// Immediately revokes all active leases matching `predicate`. Returns the number revoked.
    #[must_use]
    pub fn revoke_matching<F>(&self, mut predicate: F) -> usize
    where
        F: FnMut(&ApprovalLease) -> bool,
    {
        let Ok(mut guard) = self.state.lock() else {
            return 0;
        };
        let before = guard.leases.len();
        guard.leases.retain(|lease| !predicate(lease));
        before.saturating_sub(guard.leases.len())
    }
}

/// Collects every JSON number in `args` by pointer, or `None` if one is not exactly representable.
fn numeric_leaves(args: &Value) -> Option<BTreeMap<String, Decimal>> {
    fn walk(value: &Value, path: &str, out: &mut BTreeMap<String, Decimal>) -> Option<()> {
        match value {
            Value::Number(n) => {
                out.insert(
                    path.to_owned(),
                    Decimal::from_str_exact(&n.to_string()).ok()?,
                );
            }
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    walk(item, &format!("{path}/{i}"), out)?;
                }
            }
            Value::Object(map) => {
                for (key, item) in map {
                    let key = key.replace('~', "~0").replace('/', "~1");
                    walk(item, &format!("{path}/{key}"), out)?;
                }
            }
            _ => {}
        }
        Some(())
    }
    let mut out = BTreeMap::new();
    walk(args, "", &mut out)?;
    Some(out)
}

/// `true` when `call` carries exactly the approved numeric fields, none above its approved value.
/// A dropped field fails too: removing `limit` usually means "everything". Negative values must
/// be equal, since "below" is not "smaller" for them.
fn within_numeric_ceilings(ceilings: &BTreeMap<String, Decimal>, call: &CanonicalCall) -> bool {
    numeric_leaves(&call.canonical_args).is_some_and(|actual| {
        actual.len() == ceilings.len()
            && actual.iter().all(|(path, value)| {
                ceilings
                    .get(path)
                    .is_some_and(|max| value == max || (!value.is_sign_negative() && value < max))
            })
    })
}

fn lease_matches(
    lease: &ApprovalLease,
    session_id: &str,
    agent_id: &str,
    call: &CanonicalCall,
    taint: &TaintState,
    now: DateTime<Utc>,
) -> bool {
    // 1. Exact session, agent, tool, expiry, and remaining uses checks.
    if lease.session_id != session_id || lease.agent_id != agent_id {
        return false;
    }
    if now >= lease.grant.expires_at {
        return false;
    }
    if lease.remaining_uses == Some(0) {
        return false;
    }
    if lease.grant.namespaced_tool != call.namespaced_tool {
        return false;
    }

    // 2. Taint ceiling: NEVER reuse a lease after session trust or sensitivity taint escalates.
    if taint.trust > lease.max_taint.trust || taint.sens > lease.max_taint.sens {
        return false;
    }

    // 3. Commitment binding: every payment gets its own approval, and other numbers may not grow.
    if call.money.is_some() || !within_numeric_ceilings(&lease.numeric_ceilings, call) {
        return false;
    }

    if lease
        .exact_args_sha256
        .as_ref()
        .is_some_and(|approved| *approved != call.canonical_args_sha256)
    {
        return false;
    }

    // 4. Scope-specific binding checks (fail closed on missing parameters).
    match lease.grant.scope {
        GrantScope::Tool | GrantScope::Session => true,
        GrantScope::Task => {
            let Some(expected_task) = lease
                .grant
                .task_id
                .as_deref()
                .filter(|id| !id.trim().is_empty())
            else {
                return false;
            };
            call.task_id.as_deref() == Some(expected_task)
        }
        GrantScope::ToolAndTarget => {
            let Some(pattern) = lease
                .grant
                .target_pattern
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
            else {
                return false;
            };
            if call.resolved_paths.is_empty() && call.resolved_urls.is_empty() {
                // Fail closed: ToolAndTarget requires at least one resolved target.
                return false;
            }
            let paths_ok = call
                .resolved_paths
                .iter()
                .all(|path| matches_path_pattern(path, pattern));
            let urls_ok = call
                .resolved_urls
                .iter()
                .all(|url| matches_url_pattern(url, pattern));
            paths_ok && urls_ok
        }
    }
}

fn matches_path_pattern(path: &CanonicalPath, pattern: &str) -> bool {
    if !path.verified_beneath_root
        || split_canonical_root(&path.canonical).is_none()
        || path.canonical.contains('\0')
        || path.canonical.contains('\\')
        || path
            .canonical
            .split('/')
            .any(|seg| seg == "." || seg == "..")
    {
        return false;
    }

    if split_canonical_root(pattern).is_none()
        || pattern.contains('\0')
        || pattern.contains('\\')
        || pattern.split('/').any(|seg| seg == "." || seg == "..")
    {
        return false;
    }

    if let Some(raw_prefix) = pattern.strip_suffix("/**") {
        let prefix = raw_prefix.trim_end_matches('/');
        if prefix.is_empty() || prefix.contains('*') {
            return false;
        }
        let with_slash = format!("{prefix}/");
        return path.canonical.starts_with(&with_slash) && path.canonical.len() > with_slash.len();
    }

    if let Some(raw_prefix) = pattern.strip_suffix("/*") {
        let prefix = raw_prefix.trim_end_matches('/');
        if prefix.is_empty() || prefix.contains('*') {
            return false;
        }
        let with_slash = format!("{prefix}/");
        return path
            .canonical
            .strip_prefix(&with_slash)
            .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'));
    }

    if pattern.contains('*') {
        return false;
    }

    path.canonical == pattern
}

fn url_has_traversal_segment(raw_url: &str) -> bool {
    let Some((_, after_scheme)) = raw_url.split_once("://") else {
        return false;
    };
    let Some((_, after_host)) = after_scheme.split_once('/') else {
        return false;
    };
    let path_only = after_host.split(['?', '#']).next().unwrap_or("");
    path_only.split('/').any(|seg| {
        let lower = seg.to_ascii_lowercase();
        seg == "."
            || seg == ".."
            || lower == "%2e"
            || lower == "%2e%2e"
            || lower == ".%2e"
            || lower == "%2e."
    })
}

fn matches_url_pattern(url: &CanonicalUrl, pattern: &str) -> bool {
    if url.host_ascii.is_empty()
        || url.host_ascii.starts_with('.')
        || url.host_ascii.ends_with('.')
        || url
            .host_ascii
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        || url.normalized.contains('\0')
        || url.normalized.contains('\\')
    {
        return false;
    }

    let pat = pattern.trim().to_ascii_lowercase();
    if pat.is_empty() || pat == "*" || pat == "**" || pat.contains('\0') || pat.contains('\\') {
        return false;
    }

    let host = url.host_ascii.to_ascii_lowercase();
    let normalized = url.normalized.to_ascii_lowercase();

    if url_has_traversal_segment(&normalized) || url_has_traversal_segment(&pat) {
        return false;
    }

    // 1. Full URL exact, single-segment (`/*`), or recursive subtree (`/**`) pattern.
    if pat.starts_with("http://") || pat.starts_with("https://") {
        if let Some(raw_prefix) = pat.strip_suffix("/**") {
            let prefix = raw_prefix.trim_end_matches('/');
            let after_scheme = prefix
                .strip_prefix("https://")
                .or_else(|| prefix.strip_prefix("http://"))
                .unwrap_or("");
            if after_scheme.is_empty()
                || prefix.contains('*')
                || prefix.contains('?')
                || prefix.contains('#')
            {
                return false;
            }
            let with_slash = format!("{prefix}/");
            let Some(rest) = normalized.strip_prefix(&with_slash) else {
                return false;
            };
            let path_rest = rest.split(['?', '#']).next().unwrap_or("");
            return !path_rest.is_empty();
        }
        if let Some(raw_prefix) = pat.strip_suffix("/*") {
            let prefix = raw_prefix.trim_end_matches('/');
            let after_scheme = prefix
                .strip_prefix("https://")
                .or_else(|| prefix.strip_prefix("http://"))
                .unwrap_or("");
            if after_scheme.is_empty()
                || prefix.contains('*')
                || prefix.contains('?')
                || prefix.contains('#')
            {
                return false;
            }
            let with_slash = format!("{prefix}/");
            let Some(rest) = normalized.strip_prefix(&with_slash) else {
                return false;
            };
            let path_rest = rest.split(['?', '#']).next().unwrap_or("");
            return !path_rest.is_empty() && !path_rest.contains('/');
        }
        if pat.contains('*') {
            return false;
        }
        return normalized == pat;
    }

    // 2. Subdomain wildcard (`*.example.com`) — requires at least two DNS labels in base domain.
    if let Some(base) = pat.strip_prefix("*.") {
        if base.is_empty()
            || base.contains('*')
            || base.contains('/')
            || !base.contains('.')
            || base.starts_with('.')
            || base.ends_with('.')
        {
            return false;
        }
        let suffix = format!(".{base}");
        return host.ends_with(&suffix) && host.len() > suffix.len();
    }

    // 3. Exact hostname match (e.g. `api.example.com`).
    if !pat.contains('*') && !pat.contains('/') && !pat.contains("://") && !pat.starts_with('.') {
        return host == pat;
    }

    false
}
