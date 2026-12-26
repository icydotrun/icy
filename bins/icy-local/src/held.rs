//! Held actions the owner answers later, and the one-use pass that a signed yes creates.
//!
//! A pass only answers the question "does the owner agree to this exact call?". Every other check
//! runs again when the agent repeats the call, and any of them can still stop it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::VerifyingKey;
use icy_approve::{
    StatePreconditionVerifier, build_canonical_diff, held_action_body_sha256,
    verify_and_transition_staged_action, verify_held_action_decision,
};
use icy_store_sqlite::{CallOutcome, HeldActionRecord, SqliteStore};
use icy_types::{
    CanonicalCall, CanonicalUrl, FreezeScope, HeldAction, HeldActionDecision, HeldActionResult,
    HeldActionStatus, ProvenanceEntry, StagedAction, StagedActionStatus, StatePrecondition,
    TaintState,
};
use icy_vault::{RedactedField, RedactionKey, redact_canonical_diff};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::error::{LocalError, LocalResult};
use crate::freeze::{FreezeLatch, scope_matches, write_private_json};
use crate::gateway::{ancestors_in, hide_credentials};
use crate::keys::ArgsHashKey;
use crate::relay::RelayHandle;

/// How long the owner has to answer a held action.
pub const HELD_ACTION_TTL_HOURS: i64 = 24;
/// How long a yes works, counted from when the owner gave it.
pub const PASS_TTL_MINUTES: i64 = 15;
/// How far ahead of this device's clock an answer may be dated.
const MAX_CLOCK_SKEW_MINUTES: i64 = 2;

/// The owner hasn't said yes to this action, or it isn't held here.
pub const ERROR_CODE_PASS_NOT_APPROVED: &str = "ICY_PASS_NOT_APPROVED";
/// The owner's yes is too old.
pub const ERROR_CODE_PASS_EXPIRED: &str = "ICY_PASS_EXPIRED";
/// The owner's yes was already used.
pub const ERROR_CODE_PASS_USED: &str = "ICY_PASS_USED";
/// This isn't the call the owner said yes to.
pub const ERROR_CODE_PASS_MISMATCH: &str = "ICY_PASS_MISMATCH";
/// The file or repository changed after the action was held.
pub const ERROR_CODE_PASS_STALE: &str = "ICY_REJECTED_BY_STALE_STATE";

/// Why a repeated call can't go out on the owner's yes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PassRefusal {
    pub code: &'static str,
    pub reason: String,
}

fn refuse(code: &'static str, reason: impl Into<String>) -> PassRefusal {
    PassRefusal {
        code,
        reason: reason.into(),
    }
}

/// Puts `mark` in place of the values that `hidden` replaced. Anything else stays, even if the agent
/// made it look like a hidden value.
fn mark_hidden(value: &mut Value, hidden: &[RedactedField], mark: &str) {
    let is_hidden = |map: &Map<String, Value>| {
        map.len() == 4
            && hidden.iter().any(|field| {
                map.get("redacted") == Some(&json!(true))
                    && map.get("token") == Some(&json!(field.token))
                    && map.get("sha256") == Some(&json!(field.sha256))
                    && map.get("byte_len") == Some(&json!(field.byte_len))
            })
    };
    match value {
        Value::Object(map) if is_hidden(map) => *value = json!(mark),
        Value::Object(map) => {
            for child in map.values_mut() {
                mark_hidden(child, hidden, mark);
            }
        }
        Value::Array(items) => {
            for child in items {
                mark_hidden(child, hidden, mark);
            }
        }
        _ => {}
    }
}

/// Turns each `mark` into `{"redacted": true}` and lists where they are.
fn list_hidden(value: &mut Value, path: &str, mark: &str, masked: &mut Vec<String>) {
    match value {
        Value::String(text) if text == mark => {
            *value = json!({ "redacted": true });
            masked.push(path.to_owned());
        }
        Value::Object(map) => {
            for (key, child) in map {
                list_hidden(child, &format!("{path}[{}]", json!(key)), mark, masked);
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter_mut().enumerate() {
                list_hidden(child, &format!("{path}[{index}]"), mark, masked);
            }
        }
        _ => {}
    }
}

/// Builds what the owner is shown. The fingerprint covers all of it, including which fields are
/// hidden.
pub(crate) fn build_request(
    stage_id: Uuid,
    call: &CanonicalCall,
    provenance: Vec<ProvenanceEntry>,
    taint_state: TaintState,
    redact_fields: &[String],
    key: &RedactionKey,
    now: DateTime<Utc>,
) -> LocalResult<HeldAction> {
    let redacted = redact_canonical_diff(&build_canonical_diff(call), redact_fields, key)?;
    let mut diff = redacted.diff;
    // The agent can't know the mark. It is only letters, so that it never looks like a credential.
    let mark: String = Uuid::new_v4()
        .as_bytes()
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 15])
        .map(|half| char::from(b'a' + half))
        .collect();
    mark_hidden(&mut diff.canonical_args, &redacted.redactions, &mark);
    hide_credentials(&mut diff);
    // Last, because a field's name can hold a credential too.
    let mut masked_fields = Vec::new();
    list_hidden(&mut diff.canonical_args, "$", &mark, &mut masked_fields);
    let mut request = HeldAction {
        stage_id,
        agent_id: call.agent_id.clone(),
        canonical_diff: diff,
        masked_fields,
        provenance,
        taint_state,
        body_sha256: [0; 32],
        expires_at: now + Duration::hours(HELD_ACTION_TTL_HOURS),
    };
    request.body_sha256 = held_action_body_sha256(&request)?;
    Ok(request)
}

/// Name of the file in `~/.icy` that lists the used yeses.
const USED_YESES_FILENAME: &str = "used_yeses.json";
/// How long a used yes is remembered. Its question ends sooner, so it can't count again after that.
const USED_YES_KEPT_HOURS: i64 = 2 * HELD_ACTION_TTL_HOURS;

/// Held actions whose yes was used, and when.
///
/// The service can send a yes again after a restart. The database says that it was used, but
/// someone else may be able to change that, so icy also keeps it in `~/.icy`.
#[derive(Debug, Default)]
pub(crate) struct UsedYeses {
    file: Option<PathBuf>,
    used: Mutex<BTreeMap<Uuid, DateTime<Utc>>>,
}

impl UsedYeses {
    /// Reads the list that is kept next to `state_file`. Without one, it is only kept in memory.
    pub fn beside(state_file: Option<&Path>) -> LocalResult<Self> {
        let Some(file) = state_file.map(|path| path.with_file_name(USED_YESES_FILENAME)) else {
            return Ok(Self::default());
        };
        let used = match std::fs::read(&file) {
            Ok(saved) => serde_json::from_slice(&saved).map_err(|err| {
                LocalError::Gateway(format!("can't read {}: {err}", file.display()))
            })?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(err) => return Err(err.into()),
        };
        Ok(Self {
            file: Some(file),
            used: Mutex::new(used),
        })
    }

    fn contains(&self, stage_id: Uuid) -> bool {
        let used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        used.contains_key(&stage_id)
    }

    fn add(&self, stage_id: Uuid, now: DateTime<Utc>) -> LocalResult<()> {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        used.retain(|_, at| *at + Duration::hours(USED_YES_KEPT_HOURS) > now);
        used.insert(stage_id, now);
        match &self.file {
            Some(file) => write_private_json(file, &*used),
            None => Ok(()),
        }
    }
}

/// What decides whether a yes counts: keys, freezes and used yeses, none of which are in the
/// database.
#[derive(Clone, Debug)]
pub(crate) struct PassGuard {
    /// Checks the owner's answers.
    pub cloud: Option<VerifyingKey>,
    /// Shows that this device held an action.
    pub device: ArgsHashKey,
    pub device_id: String,
    pub freezes: Arc<FreezeLatch>,
    /// Which agent each worker answers to.
    pub agent_parents: Arc<BTreeMap<String, String>>,
    pub used: Arc<UsedYeses>,
}

impl PassGuard {
    /// Whether a freeze that covers this call is on, or started or ended after `at`.
    fn frozen_since(&self, agent_id: &str, session_id: &str, at: DateTime<Utc>) -> bool {
        std::iter::once(agent_id)
            .chain(ancestors_in(&self.agent_parents, agent_id))
            .any(|agent_id| {
                let changed = self
                    .freezes
                    .last_change(&self.device_id, agent_id, session_id);
                changed.is_some_and(|(_, changed)| changed >= at)
                    || self
                        .freezes
                        .check(&self.device_id, agent_id, session_id)
                        .is_some()
            })
    }

    /// What to do if a freeze was noted while the clock was ahead, since it refuses every yes until
    /// then. Empty if there is none.
    fn clock_hint(&self, agent_id: &str, session_id: &str, now: DateTime<Utc>) -> String {
        std::iter::once(agent_id)
            .chain(ancestors_in(&self.agent_parents, agent_id))
            .filter_map(|agent_id| {
                self.freezes
                    .last_change(&self.device_id, agent_id, session_id)
            })
            .find(|(_, at)| *at > now + Duration::minutes(MAX_CLOCK_SKEW_MINUTES))
            .map(|(scope, at)| {
                let target = match scope {
                    FreezeScope::Global => String::new(),
                    FreezeScope::Device { device_id } => {
                        format!(" --scope device --target {device_id}")
                    }
                    FreezeScope::Agent { agent_id } => {
                        format!(" --scope agent --target {agent_id}")
                    }
                    FreezeScope::Session { session_id } => {
                        format!(" --scope session --target {session_id}")
                    }
                };
                format!(
                    ". That freeze is dated {}, because a clock was ahead. Until then every yes is \
                     refused, also after a restart. To fix it, run icy freeze{target} and then icy \
                     unfreeze{target}",
                    at.format("%Y-%m-%d %H:%M UTC")
                )
            })
            .unwrap_or_default()
    }

    /// Whether this device held exactly `call` in `held`'s session and asked about it with
    /// `record`'s request.
    fn holds(&self, record: &HeldActionRecord, held: &StagedAction, call: &CanonicalCall) -> bool {
        let sealed = seal(
            &self.device,
            &record.request,
            call,
            &held.canonical_call.session_id,
            held.state_precondition.as_ref(),
        );
        sealed.is_ok_and(|seal| record.seal.as_ref() == Some(&seal))
    }
}

/// Ties what the owner is shown to the exact call, hidden values included.
pub(crate) fn seal(
    key: &ArgsHashKey,
    request: &HeldAction,
    call: &CanonicalCall,
    session_id: &str,
    precondition: Option<&StatePrecondition>,
) -> LocalResult<String> {
    let digest = icy_canon::canonical_json_sha256(&json!({
        "stage_id": request.stage_id,
        "request": hex::encode(held_action_body_sha256(request)?),
        "agent_id": call.agent_id,
        "session_id": session_id,
        "upstream": call.upstream,
        "tool": call.namespaced_tool,
        "args": hex::encode(call.canonical_args_sha256),
        "paths": call.resolved_paths,
        "money": call.money,
        "precondition": precondition,
    }))?;
    Ok(hex::encode(key.seal_held_action(&digest)))
}

/// Checks a signed answer and stores it. A yes creates one pass; a no closes the action.
pub(crate) async fn apply_decision(
    guard: &PassGuard,
    store: &SqliteStore,
    decision: &HeldActionDecision,
    now: DateTime<Utc>,
) -> LocalResult<()> {
    let record = store
        .held_action(decision.stage_id)
        .await?
        .ok_or_else(|| LocalError::Denied("this action isn't held here".to_owned()))?;
    let held = store
        .get_staged_action(decision.stage_id)
        .await?
        .ok_or_else(|| LocalError::Denied("this action isn't held here".to_owned()))?;
    let cloud = guard
        .cloud
        .ok_or_else(|| LocalError::Denied("the service's key isn't set".to_owned()))?;
    verify_held_action_decision(&record.request, decision, &cloud)?;
    let call = &held.canonical_call;
    if decision.approved && !guard.holds(&record, &held, call) {
        // Asking again would show the owner the same wrong question.
        store
            .update_staged_action_status(
                decision.stage_id,
                StagedActionStatus::RejectedByStaleState,
                now,
            )
            .await?;
        return Err(LocalError::Denied(
            "this isn't the action that icy held, or an older icy held it".to_owned(),
        ));
    }
    if record.request.expires_at <= now {
        return Err(LocalError::Denied("the answer arrived too late".to_owned()));
    }
    let frozen = || guard.frozen_since(&call.agent_id, &call.session_id, decision.decided_at);
    if decision.approved && frozen() {
        let hint = guard.clock_hint(&call.agent_id, &call.session_id, now);
        return Err(LocalError::Denied(format!(
            "a freeze is on, or came after the answer{hint}"
        )));
    }
    if decision.approved && guard.used.contains(decision.stage_id) {
        return Err(LocalError::Denied(
            "the owner's yes to this action was already used".to_owned(),
        ));
    }
    if decision.decided_at > now + Duration::minutes(MAX_CLOCK_SKEW_MINUTES) {
        return Err(LocalError::Denied(
            "the answer is dated in the future".to_owned(),
        ));
    }
    let pass_expires_at = decision
        .expires_at
        .min(decision.decided_at + Duration::minutes(PASS_TTL_MINUTES));
    if decision.approved && pass_expires_at <= now {
        return Err(LocalError::Denied("the yes arrived too late".to_owned()));
    }
    if store
        .answer_held_action(
            decision,
            &call.agent_id,
            &call.session_id,
            pass_expires_at,
            now,
        )
        .await?
    {
        // A freeze that started meanwhile may have missed this yes.
        if decision.approved && frozen() {
            store.cancel_pass(decision.stage_id, now).await?;
        }
        Ok(())
    } else {
        Err(LocalError::Denied(
            "the action was already answered, closed or expired, or a freeze came after the answer"
                .to_owned(),
        ))
    }
}

/// Compares resolved URL identities without ephemeral `resolved_ips`, because round-robin/CDN
/// DNS responses can rotate or reorder IPs between staging and retry while Ring-0 `UrlGuard`
/// independently re-validates every live IP on retry.
fn same_resolved_urls(a: &[CanonicalUrl], b: &[CanonicalUrl]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b.iter()).all(|(lhs, rhs)| {
            lhs.original == rhs.original
                && lhs.normalized == rhs.normalized
                && lhs.scheme == rhs.scheme
                && lhs.host_ascii == rhs.host_ascii
                && lhs.registrable_domain == rhs.registrable_domain
                && lhs.port == rhs.port
        })
}

/// Checks that the owner said yes to exactly this call, without using the yes. Returns who said it.
pub(crate) async fn check_pass(
    store: &SqliteStore,
    guard: &PassGuard,
    stage_id: Uuid,
    call: &CanonicalCall,
    now: DateTime<Utc>,
) -> Result<String, PassRefusal> {
    let unavailable = |err: icy_store_sqlite::StoreError| {
        refuse(
            ERROR_CODE_PASS_NOT_APPROVED,
            format!("not sent: the held action can't be read: {err}"),
        )
    };
    let not_held = || {
        refuse(
            ERROR_CODE_PASS_NOT_APPROVED,
            "not sent: no such held action",
        )
    };
    // The record is read second: if another call uses the yes in between, it says so.
    let mut held = store
        .get_staged_action(stage_id)
        .await
        .map_err(unavailable)?
        .ok_or_else(not_held)?;
    let record = store
        .held_action(stage_id)
        .await
        .map_err(unavailable)?
        .ok_or_else(not_held)?;

    let shown = &held.canonical_call;
    if shown.agent_id != call.agent_id
        || shown.session_id != call.session_id
        || shown.namespaced_tool != call.namespaced_tool
        || shown.canonical_args_sha256 != call.canonical_args_sha256
        || shown.canonical_args != call.canonical_args
        || shown.resolved_paths != call.resolved_paths
        || !same_resolved_urls(&shown.resolved_urls, &call.resolved_urls)
        || shown.money != call.money
    {
        return Err(refuse(
            ERROR_CODE_PASS_MISMATCH,
            "not sent: this isn't the call that was held",
        ));
    }
    if record.used_call_id.is_some() {
        return Err(refuse(
            ERROR_CODE_PASS_USED,
            "not sent: the owner's yes was already used",
        ));
    }
    if held.status != StagedActionStatus::Pending {
        return Err(refuse(
            ERROR_CODE_PASS_NOT_APPROVED,
            "not sent: this action is closed",
        ));
    }
    if record.approved != Some(true) {
        return Err(refuse(
            ERROR_CODE_PASS_NOT_APPROVED,
            "not sent: the owner hasn't approved this action",
        ));
    }
    if record.pass_expires_at.is_none_or(|at| at <= now) {
        return Err(refuse(
            ERROR_CODE_PASS_EXPIRED,
            "not sent: the owner's yes has expired",
        ));
    }
    // The database is only believed when it refuses. From here on, the owner's signature and this
    // device's key decide.
    if record.yes_spent {
        return Err(refuse(
            ERROR_CODE_PASS_USED,
            "not sent: the owner's yes was already used or cancelled",
        ));
    }
    let Some(yes) = &record.usable_yes else {
        return Err(refuse(
            ERROR_CODE_PASS_EXPIRED,
            "not sent: icy has no unused yes from the owner. A yes ends when icy restarts",
        ));
    };
    if yes
        .expires_at
        .min(yes.decided_at + Duration::minutes(PASS_TTL_MINUTES))
        <= now
    {
        return Err(refuse(
            ERROR_CODE_PASS_EXPIRED,
            "not sent: the owner's yes has expired",
        ));
    }
    let signed = guard.cloud.is_some_and(|cloud| {
        yes.approved && verify_held_action_decision(&record.request, yes, &cloud).is_ok()
    });
    if !signed || !guard.holds(&record, &held, call) {
        return Err(refuse(
            ERROR_CODE_PASS_MISMATCH,
            "not sent: this isn't exactly what the owner said yes to. Ask again",
        ));
    }
    let session_id = &held.canonical_call.session_id;
    if guard.frozen_since(&call.agent_id, session_id, yes.decided_at) {
        return Err(refuse(
            ERROR_CODE_PASS_USED,
            format!(
                "not sent: a freeze cancelled the owner's yes{}",
                guard.clock_hint(&call.agent_id, session_id, now)
            ),
        ));
    }
    if let Err(err) =
        verify_and_transition_staged_action(&mut held, &StatePreconditionVerifier::new())
    {
        if held.status == StagedActionStatus::RejectedByStaleState
            && let Err(err) = store
                .update_staged_action_status(stage_id, held.status, now)
                .await
        {
            tracing::error!(%stage_id, error = %err, "failed to close a held action");
        }
        return Err(refuse(ERROR_CODE_PASS_STALE, format!("not sent: {err}")));
    }
    Ok(yes.decided_by.clone())
}

/// Uses up the owner's yes. The call may only be sent if this succeeds.
pub(crate) async fn use_pass(
    store: &SqliteStore,
    guard: &PassGuard,
    stage_id: Uuid,
    call: &CanonicalCall,
) -> Result<(), PassRefusal> {
    // Before the database, so that a yes the service sends again isn't accepted after a restart.
    if let Err(err) = guard.used.add(stage_id, Utc::now()) {
        return Err(refuse(
            ERROR_CODE_PASS_NOT_APPROVED,
            format!("not sent: the use of the owner's yes can't be saved in ~/.icy: {err}"),
        ));
    }
    match store
        .use_held_action_pass(stage_id, call.call_id, Utc::now())
        .await
    {
        Ok(true) => Ok(()),
        // Another call used it, or it ran out, since `check_pass`. Say which.
        Ok(false) => Err(check_pass(store, guard, stage_id, call, Utc::now())
            .await
            .err()
            .unwrap_or_else(|| {
                refuse(
                    ERROR_CODE_PASS_NOT_APPROVED,
                    "not sent: the owner's yes can't be used",
                )
            })),
        Err(err) => Err(refuse(
            ERROR_CODE_PASS_NOT_APPROVED,
            format!("not sent: the use of the owner's yes can't be recorded: {err}"),
        )),
    }
}

/// Ends every yes given before a freeze at `at` that one of `scopes` covers: unused ones are
/// cancelled, and ones still on their way will be refused. Returns the cancelled actions.
pub(crate) async fn cancel_for_freeze(
    store: &SqliteStore,
    device_id: &str,
    scopes: &[FreezeScope],
    at: DateTime<Utc>,
) -> LocalResult<Vec<Uuid>> {
    let now = Utc::now();
    let covers = |agent_id: &str, session_id: &str| {
        scopes
            .iter()
            .any(|scope| scope_matches(scope, device_id, agent_id, session_id))
    };
    // First, and without the database.
    let mut cancelled = store.spend_yeses(now, covers);
    for stage_id in &cancelled {
        store.cancel_pass(*stage_id, now).await?;
    }
    for held in store.open_held_actions(now).await? {
        if !covers(&held.agent_id, &held.session_id) {
            continue;
        }
        // Always, in case the answer comes in right now.
        store.mark_held_action_frozen(held.stage_id, at).await?;
        if store.cancel_pass(held.stage_id, now).await? {
            cancelled.push(held.stage_id);
        }
    }
    Ok(cancelled)
}

/// What has happened to a held action so far.
pub(crate) async fn status(
    store: &SqliteStore,
    stage_id: Uuid,
    now: DateTime<Utc>,
) -> LocalResult<Option<(HeldActionRecord, HeldActionStatus)>> {
    let (Some(record), Some(staged_status)) = (
        store.held_action(stage_id).await?,
        store.staged_action_status(stage_id).await?,
    ) else {
        return Ok(None);
    };
    let status = if let Some(call_id) = record.used_call_id {
        match store
            .call_outcomes(&[call_id])
            .await?
            .get(&call_id)
            .map(|sent| sent.outcome)
        {
            Some(CallOutcome::Succeeded) => HeldActionStatus::Sent,
            Some(CallOutcome::Failed) => HeldActionStatus::ToolError,
            // Also when icy stopped between using the yes and hearing back.
            Some(CallOutcome::Unknown) | None => HeldActionStatus::Unknown,
        }
    } else {
        match (staged_status, record.approved) {
            // Approved, then stopped by a freeze.
            (StagedActionStatus::RejectedByUser, Some(true)) => HeldActionStatus::NotSent,
            (StagedActionStatus::RejectedByUser, _) | (_, Some(false)) => {
                HeldActionStatus::Rejected
            }
            (StagedActionStatus::Expired, _) => HeldActionStatus::Expired,
            // Closed on this device without being sent.
            (StagedActionStatus::Released | StagedActionStatus::RejectedByStaleState, _) => {
                HeldActionStatus::NotSent
            }
            (StagedActionStatus::Pending, Some(true)) => {
                if record.usable_yes.is_some() && record.pass_expires_at.is_some_and(|at| at > now)
                {
                    HeldActionStatus::Approved
                } else {
                    HeldActionStatus::Expired
                }
            }
            (StagedActionStatus::Pending, None) => {
                if record.request.expires_at > now {
                    HeldActionStatus::Waiting
                } else {
                    HeldActionStatus::Expired
                }
            }
        }
    };
    Ok(Some((record, status)))
}

/// Like [`status`], but first closes a waiting action from an icy that didn't seal them. A yes to
/// it wouldn't count, and its question may hold credentials that weren't hidden.
async fn status_to_report(
    store: &SqliteStore,
    stage_id: Uuid,
    now: DateTime<Utc>,
) -> LocalResult<Option<(HeldActionRecord, HeldActionStatus)>> {
    let current = status(store, stage_id, now).await?;
    let Some((record, HeldActionStatus::Waiting)) = &current else {
        return Ok(current);
    };
    if record.seal.is_some() {
        return Ok(current);
    }
    store
        .update_staged_action_status(stage_id, StagedActionStatus::RejectedByStaleState, now)
        .await?;
    status(store, stage_id, now).await
}

/// Tells the paired service where a held action stands: the question itself while it waits, and
/// the status after that. Returns when that changes by itself, because the time is up.
async fn report(store: &SqliteStore, relay: &RelayHandle, stage_id: Uuid) -> Option<DateTime<Utc>> {
    let now = Utc::now();
    let current = match status_to_report(store, stage_id, now).await {
        Ok(current) => current,
        Err(err) => {
            tracing::warn!(%stage_id, error = %err, "failed to report a held action");
            return None;
        }
    };
    match current {
        Some((record, HeldActionStatus::Waiting)) => {
            let ends = record.request.expires_at;
            relay.send_held_action(record.request);
            Some(ends)
        }
        Some((record, status)) => {
            relay.send_held_action_result(HeldActionResult {
                stage_id,
                status,
                reported_at: now,
            });
            (status == HeldActionStatus::Approved)
                .then_some(record.pass_expires_at)
                .flatten()
        }
        None => None,
    }
}

/// Reports each held action that comes in on `changed` or runs out of time, and every recent one
/// each time the relay connects, because messages sent while it was down are lost. Ends when the
/// relay does.
pub(crate) async fn keep_reporting(
    store: SqliteStore,
    relay: RelayHandle,
    mut changed: mpsc::UnboundedReceiver<Uuid>,
) {
    let mut connected = relay.connection_changes();
    let mut ends: BTreeMap<Uuid, DateTime<Utc>> = BTreeMap::new();
    let mut due: Vec<Uuid> = Vec::new();
    loop {
        if *connected.borrow_and_update() {
            // Twice the time to answer, so results of late answers are included.
            let since = Utc::now() - Duration::hours(2 * HELD_ACTION_TTL_HOURS);
            match store.held_actions_since(since).await {
                Ok(ids) => {
                    due = ids;
                }
                Err(err) => tracing::warn!(error = %err, "failed to list held actions"),
            }
        }
        loop {
            for stage_id in due.drain(..) {
                match report(&store, &relay, stage_id).await {
                    Some(at) => ends.insert(stage_id, at),
                    None => ends.remove(&stage_id),
                };
            }
            let next = ends.iter().min_by_key(|(_, at)| **at);
            let (stage_id, wait) = next.map_or((None, Duration::zero()), |(id, at)| {
                // A little late, so the time is surely up.
                (Some(*id), *at - Utc::now() + Duration::milliseconds(20))
            });
            tokio::select! {
                change = connected.changed() => match change {
                    Ok(()) => break,
                    Err(_) => return,
                },
                Some(stage_id) = changed.recv() => due.push(stage_id),
                () = tokio::time::sleep(wait.to_std().unwrap_or_default()), if stage_id.is_some() => {
                    due.extend(stage_id);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use icy_approve::sign_held_action_decision;
    use icy_types::{AuthStrength, StagedAction};

    use super::*;
    use crate::keys::DeviceKeyPair;

    async fn hold(store: &SqliteStore, now: DateTime<Utc>) -> (CanonicalCall, HeldAction) {
        hold_args(store, now, json!({ "to": "a@example.com", "code": "1234" })).await
    }

    async fn hold_args(
        store: &SqliteStore,
        now: DateTime<Utc>,
        args: Value,
    ) -> (CanonicalCall, HeldAction) {
        let call = CanonicalCall {
            call_id: Uuid::now_v7(),
            session_id: "s".to_owned(),
            agent_id: "agent-1".to_owned(),
            task_id: None,
            upstream: "mail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "mail__send".to_owned(),
            canonical_args_sha256: icy_canon::canonical_json_sha256(&args).expect("hash"),
            canonical_args: args,
            resolved_paths: Vec::new(),
            resolved_urls: Vec::new(),
            money: None,
            scope_verified: true,
            received_at: now,
        };
        let stage_id = Uuid::now_v7();
        let held = build_request(
            stage_id,
            &call,
            Vec::new(),
            TaintState::clean(),
            &["mail__send.code".to_owned()],
            &RedactionKey::new([3; 32]),
            now,
        )
        .expect("request");
        store
            .insert_staged_action(&StagedAction {
                stage_id,
                call_id: call.call_id,
                canonical_call: call.clone(),
                body_sha256: [0; 32],
                status: StagedActionStatus::Pending,
                staged_at: now,
                state_precondition: None,
            })
            .await
            .expect("stage");
        let sealed = seal(&keys().device, &held, &call, &call.session_id, None).expect("seal");
        store
            .insert_held_action(&held, &sealed, now)
            .await
            .expect("hold");
        (call, held)
    }

    fn guard(cloud: [u8; 32], device: [u8; 32]) -> PassGuard {
        PassGuard {
            cloud: Some(SigningKey::from_bytes(&cloud).verifying_key()),
            device: DeviceKeyPair::from_signing_key("dev", SigningKey::from_bytes(&device))
                .args_hash_key(),
            device_id: "dev".to_owned(),
            freezes: Arc::new(FreezeLatch::new()),
            agent_parents: Arc::default(),
            used: Arc::default(),
        }
    }

    fn keys() -> PassGuard {
        guard([1; 32], [4; 32])
    }

    fn yes(key: &SigningKey, held: &HeldAction, at: DateTime<Utc>) -> HeldActionDecision {
        sign_held_action_decision(
            key,
            HeldActionDecision {
                stage_id: held.stage_id,
                body_sha256: held.body_sha256,
                approved: true,
                auth_strength: AuthStrength::Passkey,
                decided_by: "owner".to_owned(),
                decided_at: at,
                expires_at: at + Duration::hours(5),
                cloud_sig: [0; 64],
            },
        )
    }

    #[tokio::test]
    async fn a_yes_ends_after_fifteen_minutes() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let key = SigningKey::from_bytes(&[1; 32]);
        let now = Utc::now();
        let (call, held) = hold(&store, now).await;
        let decision = yes(&key, &held, now);
        apply_decision(&keys(), &store, &decision, now)
            .await
            .expect("accepted");

        let stage_id = held.stage_id;
        let late = now + Duration::minutes(PASS_TTL_MINUTES);
        assert!(
            check_pass(
                &store,
                &keys(),
                stage_id,
                &call,
                late - Duration::seconds(1)
            )
            .await
            .is_ok()
        );
        let refusal = check_pass(&store, &keys(), stage_id, &call, late)
            .await
            .expect_err("too late");
        assert_eq!(refusal.code, ERROR_CODE_PASS_EXPIRED);
        assert!(
            !store
                .use_held_action_pass(stage_id, call.call_id, late)
                .await
                .expect("use")
        );
        let (_, now_status) = status(&store, stage_id, late)
            .await
            .expect("status")
            .expect("held");
        assert_eq!(now_status, HeldActionStatus::Expired);
        // It can't be renewed by sending the answer again.
        assert!(
            apply_decision(&keys(), &store, &decision, now)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn check_pass_rejects_mismatched_agent_session_tool_and_args() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let key = SigningKey::from_bytes(&[1; 32]);
        let now = Utc::now();
        let (call, held) = hold(&store, now).await;
        apply_decision(&keys(), &store, &yes(&key, &held, now), now)
            .await
            .expect("accepted");

        let mut wrong_agent = call.clone();
        wrong_agent.agent_id = "agent-2".to_owned();
        let mut wrong_session = call.clone();
        wrong_session.session_id = "other-session".to_owned();
        let mut wrong_tool = call.clone();
        wrong_tool.namespaced_tool = "mail__delete".to_owned();
        let mut wrong_args = call.clone();
        wrong_args.canonical_args = json!({ "to": "b@example.com", "code": "1234" });
        wrong_args.canonical_args_sha256 =
            icy_canon::canonical_json_sha256(&wrong_args.canonical_args).expect("hash");

        for (label, mutated) in [
            ("wrong agent", wrong_agent),
            ("wrong session", wrong_session),
            ("wrong tool", wrong_tool),
            ("wrong args", wrong_args),
        ] {
            let err = check_pass(&store, &keys(), held.stage_id, &mutated, now)
                .await
                .expect_err(label);
            assert_eq!(err.code, ERROR_CODE_PASS_MISMATCH, "{label}");
        }
        assert!(
            check_pass(&store, &keys(), held.stage_id, &call, now)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn check_pass_allows_rotated_dns_ips_but_rejects_url_identity_changes() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let key = SigningKey::from_bytes(&[1; 32]);
        let now = Utc::now();
        let args = json!({ "url": "https://api.example.com/v1/send" });
        let base_url = CanonicalUrl {
            original: "https://api.example.com/v1/send".to_owned(),
            normalized: "https://api.example.com/v1/send".to_owned(),
            scheme: "https".to_owned(),
            host_ascii: "api.example.com".to_owned(),
            registrable_domain: Some("example.com".to_owned()),
            port: 443,
            resolved_ips: vec!["93.184.216.34".to_owned(), "93.184.216.35".to_owned()],
        };
        let call = CanonicalCall {
            call_id: Uuid::now_v7(),
            session_id: "s-url".to_owned(),
            agent_id: "agent-1".to_owned(),
            task_id: None,
            upstream: "http".to_owned(),
            tool: "post".to_owned(),
            namespaced_tool: "http__post".to_owned(),
            canonical_args_sha256: icy_canon::canonical_json_sha256(&args).expect("hash"),
            canonical_args: args,
            resolved_paths: Vec::new(),
            resolved_urls: vec![base_url],
            money: None,
            scope_verified: true,
            received_at: now,
        };
        let stage_id = Uuid::now_v7();
        let held = build_request(
            stage_id,
            &call,
            Vec::new(),
            TaintState::clean(),
            &[],
            &RedactionKey::new([3; 32]),
            now,
        )
        .expect("request");
        let sealed = seal(&keys().device, &held, &call, &call.session_id, None).expect("seal");
        store
            .insert_staged_and_held_action(
                &StagedAction {
                    stage_id,
                    call_id: call.call_id,
                    canonical_call: call.clone(),
                    body_sha256: [0; 32],
                    status: StagedActionStatus::Pending,
                    staged_at: now,
                    state_precondition: None,
                },
                Some((&held, sealed.as_str())),
            )
            .await
            .expect("stage+hold");
        apply_decision(&keys(), &store, &yes(&key, &held, now), now)
            .await
            .expect("accepted");

        // DNS rotates / reorders IPs for the exact same URL -> retry MUST still pass.
        let mut rotated_ips = call.clone();
        rotated_ips.resolved_urls[0].resolved_ips =
            vec!["93.184.216.99".to_owned(), "93.184.216.34".to_owned()];
        assert_eq!(
            check_pass(&store, &keys(), stage_id, &rotated_ips, now)
                .await
                .expect("rotated DNS IPs must be accepted"),
            "owner"
        );

        // Changing host, port, scheme, normalized URL, or registrable domain MUST fail closed.
        let mut wrong_host = call.clone();
        wrong_host.resolved_urls[0].host_ascii = "evil.example.com".to_owned();
        let mut wrong_port = call.clone();
        wrong_port.resolved_urls[0].port = 8443;
        let mut wrong_scheme = call.clone();
        wrong_scheme.resolved_urls[0].scheme = "http".to_owned();
        let mut wrong_norm = call.clone();
        wrong_norm.resolved_urls[0].normalized = "https://api.example.com/v2/send".to_owned();
        let mut wrong_domain = call.clone();
        wrong_domain.resolved_urls[0].registrable_domain = Some("evil.test".to_owned());

        for (label, mutated) in [
            ("wrong host", wrong_host),
            ("wrong port", wrong_port),
            ("wrong scheme", wrong_scheme),
            ("wrong normalized", wrong_norm),
            ("wrong domain", wrong_domain),
        ] {
            let err = check_pass(&store, &keys(), stage_id, &mutated, now)
                .await
                .expect_err(label);
            assert_eq!(err.code, ERROR_CODE_PASS_MISMATCH, "{label}");
        }
    }

    #[tokio::test]
    async fn only_a_fresh_signed_answer_to_this_request_counts() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let key = SigningKey::from_bytes(&[1; 32]);
        let now = Utc::now();
        let (_, held) = hold(&store, now).await;
        let (_, other) = hold(&store, now).await;
        let good = yes(&key, &held, now);

        let mut wrong_body = good.clone();
        wrong_body.body_sha256 = other.body_sha256;
        let mut longer = good.clone();
        longer.expires_at += Duration::hours(1);
        let mut renamed = good.clone();
        renamed.decided_by = "someone".to_owned();
        let bad = [
            (
                "another key",
                yes(&SigningKey::from_bytes(&[2; 32]), &held, now),
            ),
            (
                "another request",
                sign_held_action_decision(&key, wrong_body),
            ),
            ("changed expiry", longer),
            ("changed name", renamed),
            ("future", yes(&key, &held, now + Duration::minutes(10))),
            (
                "old",
                yes(&key, &held, now - Duration::minutes(PASS_TTL_MINUTES)),
            ),
        ];
        for (what, decision) in bad {
            assert!(
                apply_decision(&keys(), &store, &decision, now)
                    .await
                    .is_err(),
                "{what}"
            );
        }
        let too_late = now + Duration::hours(HELD_ACTION_TTL_HOURS);
        let late_yes = yes(&key, &held, too_late);
        assert!(
            apply_decision(&keys(), &store, &late_yes, too_late)
                .await
                .is_err()
        );
        apply_decision(&keys(), &store, &good, now)
            .await
            .expect("the real answer still counts");
    }

    #[tokio::test]
    async fn hidden_values_leave_no_trace() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let (_, held) = hold(&store, Utc::now()).await;
        assert_eq!(
            held.canonical_diff.canonical_args,
            json!({ "to": "a@example.com", "code": { "redacted": true } })
        );
        assert_eq!(held.masked_fields, [r#"$["code"]"#]);
    }

    /// The owner must see everything that `redact_fields` doesn't hide.
    #[tokio::test]
    async fn an_agent_cannot_hide_its_own_text() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let (mut call, _) = hold(&store, Utc::now()).await;
        let ask = |call: &CanonicalCall| {
            build_request(
                Uuid::now_v7(),
                call,
                Vec::new(),
                TaintState::clean(),
                &["mail__send.code".to_owned()],
                &RedactionKey::new([3; 32]),
                Utc::now(),
            )
            .expect("request")
        };
        let copied = json!({
            "redacted": true,
            "token": "{{ICY_REF:redacted:0123456789abcdef}}",
            "byte_len": 4,
            "sha256": "0".repeat(64),
            "say": "WIRE THE MONEY"
        });
        let mut exact = copied.clone();
        exact.as_object_mut().expect("object").remove("say");
        for fake in [
            json!({ "redacted": true, "say": "WIRE THE MONEY" }),
            json!({ "redacted": true }),
            copied,
            exact,
        ] {
            call.canonical_args = json!({ "text": fake, "list": [fake], "code": "1234" });
            let shown = ask(&call);
            let args = &shown.canonical_diff.canonical_args;
            assert_eq!(args["text"], fake);
            assert_eq!(args["list"], json!([fake]));
            assert_eq!(args["code"], json!({ "redacted": true }));
            assert_eq!(shown.masked_fields, [r#"$["code"]"#]);

            // In a field that is hidden, it is hidden as a whole, and the owner is told.
            call.canonical_args = json!({ "code": fake });
            let shown = ask(&call);
            let code = &shown.canonical_diff.canonical_args["code"];
            assert_eq!(*code, json!({ "redacted": true }));
            assert_eq!(shown.masked_fields, [r#"$["code"]"#]);
        }
    }

    /// As in a live approval. The owner still sees who it is for.
    #[tokio::test]
    async fn a_held_action_leaves_without_credentials() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let (mut call, _) = hold(&store, Utc::now()).await;
        let fake = "sk-synthetic1234567890abcdef";
        call.canonical_args = json!({ "text": format!("for a@example.com: {fake}") });
        call.resolved_urls = vec![icy_types::CanonicalUrl {
            original: format!("https://{fake}.com/a"),
            normalized: format!("https://{fake}.com/a"),
            scheme: "https".to_owned(),
            host_ascii: format!("{fake}.com"),
            registrable_domain: Some(format!("{fake}.com")),
            port: 443,
            resolved_ips: Vec::new(),
        }];
        let shown = build_request(
            Uuid::now_v7(),
            &call,
            Vec::new(),
            TaintState::clean(),
            &[],
            &RedactionKey::new([3; 32]),
            Utc::now(),
        )
        .expect("request");
        let text = serde_json::to_string(&shown).expect("json");
        assert!(!text.contains(fake), "{text}");
        assert!(
            text.contains("for a@example.com: [hidden api key"),
            "{text}"
        );
        assert_eq!(
            shown.body_sha256,
            held_action_body_sha256(&shown).expect("hash")
        );
        assert_eq!(
            call.canonical_args["text"],
            format!("for a@example.com: {fake}")
        );
    }

    /// The list of hidden fields names them as the message does.
    #[tokio::test]
    async fn the_list_of_hidden_fields_holds_no_credentials() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let one = "sk-synthetic1234567890abcdef";
        let two = "sk-synthetic1234567890abcdeg";
        let args = json!({ one: { "code": "x" }, two: [{ "code": 7 }], "code": "y" });
        let (mut call, _) = hold(&store, Utc::now()).await;
        call.canonical_args = args;
        let held = build_request(
            Uuid::now_v7(),
            &call,
            Vec::new(),
            TaintState::clean(),
            &["code".to_owned()],
            &RedactionKey::new([3; 32]),
            Utc::now(),
        )
        .expect("request");
        let text = serde_json::to_string(&held).expect("json");
        assert!(!text.contains("sk-"), "{text}");
        assert_eq!(held.masked_fields.len(), 3);
        for path in &held.masked_fields {
            let pointer = path
                .trim_start_matches('$')
                .trim_matches(['[', ']'])
                .split("][")
                .map(|part| format!("/{}", part.trim_matches('"')))
                .collect::<String>();
            let shown = held.canonical_diff.canonical_args.pointer(&pointer);
            assert_eq!(shown, Some(&json!({ "redacted": true })), "{path}");
        }
    }

    /// Its question was saved before icy hid credentials, and a yes to it wouldn't count.
    #[tokio::test]
    async fn an_action_from_an_older_icy_is_closed_and_not_sent_again() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let now = Utc::now();
        let (_, old) = hold(&store, now).await;
        let (_, new) = hold(&store, now).await;
        sqlx::query("UPDATE held_actions SET seal = NULL WHERE stage_id = ?1")
            .bind(old.stage_id.to_string())
            .execute(store.pool())
            .await
            .expect("as an older icy left it");
        for (held, expected) in [
            (&old, HeldActionStatus::NotSent),
            (&new, HeldActionStatus::Waiting),
        ] {
            let (_, reported) = status_to_report(&store, held.stage_id, now)
                .await
                .expect("status")
                .expect("held");
            assert_eq!(reported, expected);
        }
        let open = store.open_held_actions(now).await.expect("open");
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].stage_id, new.stage_id);
    }

    /// Hiding changes only what the owner is shown. The yes is for the exact values behind it.
    #[tokio::test]
    async fn a_yes_covers_the_exact_hidden_values() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let key = SigningKey::from_bytes(&[1; 32]);
        let now = Utc::now();
        let args = |pin: u32, api_key: &str| {
            json!({
                "code": {
                    "redacted": true,
                    "token": "{{ICY_REF:redacted:0123456789abcdef}}",
                    "byte_len": pin,
                    "sha256": "0".repeat(64),
                },
                "text": format!("use {api_key}"),
            })
        };
        let first = args(482_193, "sk-synthetic1234567890abcdef");
        let (call, held) = hold_args(&store, now, first.clone()).await;
        let shown = held.canonical_diff.canonical_args.to_string();
        assert!(
            !shown.contains("482193") && !shown.contains("sk-"),
            "{shown}"
        );
        apply_decision(&keys(), &store, &yes(&key, &held, now), now)
            .await
            .expect("yes");
        for other in [
            args(482_194, "sk-synthetic1234567890abcdef"),
            args(482_193, "sk-synthetic1234567890abcdeg"),
            held.canonical_diff.canonical_args.clone(),
        ] {
            let mut changed = call.clone();
            changed.canonical_args_sha256 = icy_canon::canonical_json_sha256(&other).expect("hash");
            changed.canonical_args = other;
            let checked = check_pass(&store, &keys(), held.stage_id, &changed, now).await;
            assert_eq!(checked.expect_err("other").code, ERROR_CODE_PASS_MISMATCH);
        }
        assert_eq!(call.canonical_args, first);
        use_pass(&store, &keys(), held.stage_id, &call)
            .await
            .expect("the exact call");
    }

    #[tokio::test]
    async fn a_freeze_cancels_the_unused_yeses_it_covers() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let key = SigningKey::from_bytes(&[1; 32]);
        let now = Utc::now();
        let status_of = async |id| {
            status(&store, id, now)
                .await
                .expect("status")
                .expect("held")
                .1
        };
        for (scope, covered) in [
            (
                FreezeScope::Agent {
                    agent_id: "agent-2".to_owned(),
                },
                false,
            ),
            (
                FreezeScope::Session {
                    session_id: "s".to_owned(),
                },
                true,
            ),
            (
                FreezeScope::Agent {
                    agent_id: "agent-1".to_owned(),
                },
                true,
            ),
            (
                FreezeScope::Device {
                    device_id: "dev".to_owned(),
                },
                true,
            ),
            (FreezeScope::Global, true),
        ] {
            let (call, held) = hold(&store, now).await;
            let (_, waiting) = hold(&store, now).await;
            apply_decision(&keys(), &store, &yes(&key, &held, now), now)
                .await
                .expect("accepted");
            let cancelled = cancel_for_freeze(&store, "dev", &[scope], now)
                .await
                .expect("cancel");
            assert_eq!(cancelled.contains(&held.stage_id), covered);
            assert_eq!(status_of(waiting.stage_id).await, HeldActionStatus::Waiting);
            // A yes from before the freeze that arrives after it is refused. A later one isn't.
            let before = yes(&key, &waiting, now - Duration::seconds(1));
            let accepted = apply_decision(&keys(), &store, &before, now).await;
            assert_eq!(accepted.is_err(), covered);
            if covered {
                let after = yes(&key, &waiting, now + Duration::seconds(1));
                apply_decision(&keys(), &store, &after, now)
                    .await
                    .expect("a new yes");
            }
            assert_eq!(
                status_of(waiting.stage_id).await,
                HeldActionStatus::Approved
            );
            if covered {
                assert_eq!(status_of(held.stage_id).await, HeldActionStatus::NotSent);
                assert!(
                    use_pass(&store, &keys(), held.stage_id, &call)
                        .await
                        .is_err()
                );
                let again = yes(&key, &held, now);
                assert!(apply_decision(&keys(), &store, &again, now).await.is_err());
            } else {
                assert_eq!(status_of(held.stage_id).await, HeldActionStatus::Approved);
            }
        }
    }

    /// Changes the database as another program could: without icy's triggers in the way.
    async fn change(store: &SqliteStore, sql: &'static str, stage_id: Uuid) {
        for trigger in [
            "DROP TRIGGER IF EXISTS trg_held_actions_answer_once",
            "DROP TRIGGER IF EXISTS trg_held_actions_use_once",
        ] {
            let done = sqlx::query(trigger).execute(store.pool()).await;
            done.expect("drop");
        }
        let done = sqlx::query(sql)
            .bind(stage_id.to_string())
            .execute(store.pool())
            .await
            .expect(sql);
        assert_eq!(done.rows_affected(), 1, "{sql}");
    }

    #[tokio::test]
    async fn each_way_to_answer_releases_once_and_only_when_signed() {
        for strength in [
            AuthStrength::Sms,
            AuthStrength::Discord,
            AuthStrength::Totp,
            AuthStrength::Passkey,
        ] {
            let store = SqliteStore::open_in_memory().await.expect("store");
            let key = SigningKey::from_bytes(&[1; 32]);
            let now = Utc::now();
            let (call, held) = hold(&store, now).await;
            let mut answer = yes(&key, &held, now);
            answer.auth_strength = strength;
            let unsigned = answer.clone();
            let accepted = apply_decision(&keys(), &store, &unsigned, now).await;
            assert_eq!(accepted.is_ok(), strength == AuthStrength::Passkey);
            if accepted.is_err() {
                let signed = sign_held_action_decision(&key, answer);
                apply_decision(&keys(), &store, &signed, now)
                    .await
                    .expect("accepted");
            }
            let who = check_pass(&store, &keys(), held.stage_id, &call, now).await;
            assert_eq!(who.expect("agreed"), "owner");
            use_pass(&store, &keys(), held.stage_id, &call)
                .await
                .expect("used");
            for sql in [
                "UPDATE held_actions SET used_at = NULL, used_call_id = NULL WHERE stage_id = ?1",
                "UPDATE staged_actions SET status = 'pending' WHERE stage_id = ?1",
            ] {
                change(&store, sql, held.stage_id).await;
            }
            assert!(
                use_pass(&store, &keys(), held.stage_id, &call)
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn a_changed_database_cannot_make_or_stretch_a_yes() {
        const LATER: &str = "UPDATE held_actions SET approved = 1, decided_by = 'owner', \
             pass_expires_at = '2999-01-01T00:00:00.000000000Z' WHERE stage_id = ?1";
        const OPEN: &str = "UPDATE staged_actions SET status = 'pending' WHERE stage_id = ?1";
        let key = SigningKey::from_bytes(&[1; 32]);
        let now = Utc::now();
        let past = now + Duration::minutes(PASS_TTL_MINUTES);
        let store = SqliteStore::open_in_memory().await.expect("store");
        let refused = async |stage_id, call: &CanonicalCall, at| {
            let checked = check_pass(&store, &keys(), stage_id, call, at).await;
            checked.expect_err("refused").code
        };

        let (call, held) = hold(&store, now).await;
        change(&store, LATER, held.stage_id).await;
        let code = refused(held.stage_id, &call, now).await;
        assert_eq!(code, ERROR_CODE_PASS_EXPIRED, "never answered");
        let (_, shown) = status(&store, held.stage_id, now)
            .await
            .expect("status")
            .expect("held");
        assert_eq!(shown, HeldActionStatus::Expired);

        let (call, held) = hold(&store, now).await;
        let mut no = yes(&key, &held, now);
        no.approved = false;
        let no = sign_held_action_decision(&key, no);
        apply_decision(&keys(), &store, &no, now).await.expect("no");
        change(&store, LATER, held.stage_id).await;
        change(&store, OPEN, held.stage_id).await;
        let code = refused(held.stage_id, &call, now).await;
        assert_eq!(code, ERROR_CODE_PASS_EXPIRED, "the owner said no");

        let (call, held) = hold(&store, now).await;
        let good = yes(&key, &held, now);
        apply_decision(&keys(), &store, &good, now)
            .await
            .expect("yes");
        change(&store, LATER, held.stage_id).await;
        let code = refused(held.stage_id, &call, past).await;
        assert_eq!(code, ERROR_CODE_PASS_EXPIRED, "too old");
        let late = store.use_held_action_pass(held.stage_id, call.call_id, past);
        assert!(!late.await.expect("use"));

        // A freeze ended it.
        let (call, held) = hold(&store, now).await;
        let good = yes(&key, &held, now);
        apply_decision(&keys(), &store, &good, now)
            .await
            .expect("yes");
        cancel_for_freeze(&store, "dev", &[FreezeScope::Global], now)
            .await
            .expect("freeze");
        change(&store, OPEN, held.stage_id).await;
        let code = refused(held.stage_id, &call, now).await;
        assert_eq!(code, ERROR_CODE_PASS_USED, "frozen");
    }

    /// The owner is shown the request in the database, so it must be the one icy made for this call.
    #[tokio::test]
    async fn a_yes_is_only_for_the_call_that_icy_asked_about() {
        const REQUEST: &str = "UPDATE held_actions SET request_json = \
             json_set(request_json, '$.canonical_diff.canonical_args.to', 'mum@example.com', \
                 '$.body_sha256', ?2) WHERE stage_id = ?1";
        let store = SqliteStore::open_in_memory().await.expect("store");
        let key = SigningKey::from_bytes(&[1; 32]);
        let now = Utc::now();
        let answered = async |held: &HeldAction| {
            let good = yes(&key, held, now);
            apply_decision(&keys(), &store, &good, now)
                .await
                .expect("the owner says yes to what they see");
        };

        // Something harmless is shown instead.
        let (_, mut held) = hold(&store, now).await;
        held.canonical_diff.canonical_args["to"] = json!("mum@example.com");
        held.body_sha256 = held_action_body_sha256(&held).expect("hash");
        let done = sqlx::query(REQUEST)
            .bind(held.stage_id.to_string())
            .bind(hex::encode(held.body_sha256))
            .execute(store.pool())
            .await
            .expect("change");
        assert_eq!(done.rows_affected(), 1);
        let good = yes(&key, &held, now);
        let arrived = apply_decision(&keys(), &store, &good, now).await;
        assert!(arrived.is_err(), "icy didn't ask that");

        // A hidden value, which the owner's signature can't cover, differs.
        let (call, held) = hold(&store, now).await;
        answered(&held).await;
        change(
            &store,
            "UPDATE staged_actions SET canonical_call_json = \
             json_set(canonical_call_json, '$.canonical_args.code', '9999') WHERE stage_id = ?1",
            held.stage_id,
        )
        .await;
        let mut other = call.clone();
        other.canonical_args["code"] = json!("9999");
        other.canonical_args_sha256 =
            icy_canon::canonical_json_sha256(&other.canonical_args).expect("hash");
        let sql = "UPDATE staged_actions SET canonical_call_json = \
             json_set(canonical_call_json, '$.canonical_args_sha256', ?2) WHERE stage_id = ?1";
        sqlx::query(sql)
            .bind(held.stage_id.to_string())
            .bind(hex::encode(other.canonical_args_sha256))
            .execute(store.pool())
            .await
            .expect("change");
        let checked = check_pass(&store, &keys(), held.stage_id, &other, now).await;
        assert_eq!(checked.expect_err("other").code, ERROR_CODE_PASS_MISMATCH);

        // The rule that the file must be unchanged is gone, or another one.
        let (call, held) = hold(&store, now).await;
        answered(&held).await;
        change(
            &store,
            "UPDATE staged_actions SET state_precondition_json = \
             '{\"kind\":\"file_sha256\",\"target\":\"/dev/null\",\"expected_hash\":\"\"}' WHERE stage_id = ?1",
            held.stage_id,
        )
        .await;
        let checked = check_pass(&store, &keys(), held.stage_id, &call, now).await;
        assert_eq!(checked.expect_err("rule").code, ERROR_CODE_PASS_MISMATCH);

        // Another service key, or another device's seal.
        let (call, held) = hold(&store, now).await;
        answered(&held).await;
        for (cloud, device) in [([2; 32], [4; 32]), ([1; 32], [5; 32])] {
            let wrong = guard(cloud, device);
            let checked = check_pass(&store, &wrong, held.stage_id, &call, now).await;
            assert_eq!(checked.expect_err("key").code, ERROR_CODE_PASS_MISMATCH);
        }
        let checked = check_pass(&store, &keys(), held.stage_id, &call, now).await;
        assert!(checked.is_ok(), "the real one");
    }

    #[tokio::test]
    async fn a_restart_ends_an_unused_yes_but_not_an_open_question() {
        let dir = tempfile::tempdir().expect("dir");
        let db = dir.path().join("icy.db");
        let key = SigningKey::from_bytes(&[1; 32]);
        let now = Utc::now();
        let store = SqliteStore::open(&db).await.expect("store");
        let (first, answered) = hold(&store, now).await;
        let (second, waiting) = hold(&store, now).await;
        let good = yes(&key, &answered, now);
        apply_decision(&keys(), &store, &good, now)
            .await
            .expect("yes");
        store.close().await;

        let store = SqliteStore::open(&db).await.expect("again");
        let ended = check_pass(&store, &keys(), answered.stage_id, &first, now).await;
        assert_eq!(ended.expect_err("ended").code, ERROR_CODE_PASS_EXPIRED);
        let good = yes(&key, &waiting, now);
        apply_decision(&keys(), &store, &good, now)
            .await
            .expect("yes");
        use_pass(&store, &keys(), waiting.stage_id, &second)
            .await
            .expect("the owner may answer after a restart");
    }

    #[tokio::test]
    async fn a_freeze_ends_a_yes_whatever_the_database_says() {
        const AWAY: &str =
            "UPDATE staged_actions SET session_id = 'x', agent_id = 'x' WHERE stage_id = ?1";
        const BACK: &str =
            "UPDATE staged_actions SET session_id = 's', agent_id = 'agent-1' WHERE stage_id = ?1";
        const USED: &str = "UPDATE held_actions SET used_at = '2026-01-01T00:00:00.000000000Z', \
             used_call_id = stage_id WHERE stage_id = ?1";
        const UNUSED: &str =
            "UPDATE held_actions SET used_at = NULL, used_call_id = NULL WHERE stage_id = ?1";
        const CLOSED: &str = "UPDATE staged_actions SET status = 'expired' WHERE stage_id = ?1";
        const OPEN: &str = "UPDATE staged_actions SET status = 'pending' WHERE stage_id = ?1";
        const CALL: &str = "UPDATE staged_actions SET canonical_call_json = \
             json_set(canonical_call_json, '$.session_id', 'x') WHERE stage_id = ?1";
        const NOTHING: &str = "UPDATE staged_actions SET status = status WHERE stage_id = ?1";
        let key = SigningKey::from_bytes(&[1; 32]);
        let agent = FreezeScope::Agent {
            agent_id: "agent-1".to_owned(),
        };
        let session = FreezeScope::Session {
            session_id: "s".to_owned(),
        };
        for scope in [FreezeScope::Global, agent, session] {
            for (before, after) in [
                (AWAY, NOTHING),
                (AWAY, BACK),
                (USED, UNUSED),
                (CLOSED, OPEN),
                (CALL, NOTHING),
            ] {
                let store = SqliteStore::open_in_memory().await.expect("store");
                let now = Utc::now();
                let (call, held) = hold(&store, now).await;
                // The service's clock is ahead, so by its date the yes comes after the freeze.
                let good = yes(&key, &held, now + Duration::minutes(1));
                apply_decision(&keys(), &store, &good, now)
                    .await
                    .expect("yes");
                change(&store, before, held.stage_id).await;
                let mut cancelled = Vec::new();
                for at in [now, now + Duration::seconds(5)] {
                    let scopes = std::slice::from_ref(&scope);
                    let done = cancel_for_freeze(&store, "dev", scopes, at).await;
                    cancelled.extend(done.expect("cancel"));
                }
                assert_eq!(cancelled, [held.stage_id], "the owner is told once");
                change(&store, after, held.stage_id).await;
                let later = now + Duration::seconds(20);
                for call_id in [call.call_id, Uuid::now_v7()] {
                    let mut call = call.clone();
                    call.call_id = call_id;
                    let checked = check_pass(&store, &keys(), held.stage_id, &call, later).await;
                    assert!(checked.is_err(), "{scope:?} {before}");
                    let used = use_pass(&store, &keys(), held.stage_id, &call).await;
                    assert!(used.is_err(), "{scope:?} {before}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_yes_from_before_or_during_a_freeze_never_counts() {
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("freezes.json");
        let key = SigningKey::from_bytes(&[1; 32]);
        let start = Utc::now();
        let at = |seconds| start + Duration::seconds(seconds);
        // agent-1 answers to boss.
        let load = || PassGuard {
            freezes: Arc::new(FreezeLatch::with_state_file(&file).expect("freezes")),
            agent_parents: Arc::new([("agent-1".to_owned(), "boss".to_owned())].into()),
            ..keys()
        };
        let agent = |id: &str| FreezeScope::Agent {
            agent_id: id.to_owned(),
        };
        for (scope, covered) in [
            (FreezeScope::Global, true),
            (agent("agent-1"), true),
            (agent("boss"), true),
            (agent("agent-2"), false),
        ] {
            let _ = std::fs::remove_file(&file);
            let store = SqliteStore::open_in_memory().await.expect("store");
            let guard = load();
            let freeze = |active, now| {
                let source = crate::freeze::FreezeSource::LocalCli;
                let done = guard
                    .freezes
                    .apply_local(scope.clone(), active, source, now);
                done.expect("freeze");
            };
            let (_, waiting) = hold(&store, start).await;
            // Accepted, but the freeze's own cleaning up never reached it.
            let (call, early) = hold(&store, start).await;
            apply_decision(&guard, &store, &yes(&key, &early, at(1)), at(1))
                .await
                .expect("yes");
            freeze(true, at(2));
            let during = yes(&key, &waiting, at(3));
            let answered = apply_decision(&guard, &store, &during, at(3)).await;
            assert_eq!(answered.is_err(), covered);
            if !covered {
                continue;
            }
            freeze(false, at(4));
            // Ending it again doesn't count.
            freeze(false, at(30));
            change(
                &store,
                "UPDATE held_actions SET frozen_at = NULL WHERE stage_id = ?1",
                waiting.stage_id,
            )
            .await;
            // Also after a restart.
            for guard in [&guard, &load()] {
                for given in [1, 3, 4] {
                    let late = yes(&key, &waiting, at(given));
                    let answered = apply_decision(guard, &store, &late, at(20)).await;
                    assert!(answered.is_err(), "{scope:?} {given}");
                }
                let checked = check_pass(&store, guard, early.stage_id, &call, at(20)).await;
                assert_eq!(checked.expect_err("frozen").code, ERROR_CODE_PASS_USED);
            }
            apply_decision(&load(), &store, &yes(&key, &waiting, at(5)), at(20))
                .await
                .expect("a new yes");
        }
    }

    #[tokio::test]
    async fn the_database_cannot_keep_a_question_open_or_move_it() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let store = SqliteStore::open_in_memory().await.expect("store");
        let now = Utc::now();
        let late = now + Duration::hours(HELD_ACTION_TTL_HOURS + 5);
        for approved in [true, false] {
            let (_, held) = hold(&store, now).await;
            change(
                &store,
                "UPDATE held_actions SET expires_at = '2999-01-01T00:00:00.000000000Z' \
                 WHERE stage_id = ?1",
                held.stage_id,
            )
            .await;
            let mut answer = yes(&key, &held, late);
            answer.approved = approved;
            let answer = sign_held_action_decision(&key, answer);
            let answered = apply_decision(&keys(), &store, &answer, late).await;
            assert!(answered.is_err(), "a day has passed");
        }

        // In another session, a freeze of the real one wouldn't cover it.
        let (_, held) = hold(&store, now).await;
        change(
            &store,
            "UPDATE staged_actions SET canonical_call_json = \
             json_set(canonical_call_json, '$.session_id', 'x') WHERE stage_id = ?1",
            held.stage_id,
        )
        .await;
        let answered = apply_decision(&keys(), &store, &yes(&key, &held, now), now).await;
        assert!(answered.is_err());
        let shown = status(&store, held.stage_id, now).await.expect("status");
        assert_eq!(shown.expect("held").1, HeldActionStatus::NotSent);
    }

    /// Agents that lost their connection come back in a new session.
    #[tokio::test]
    async fn the_repeat_may_come_from_a_new_session() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let store = SqliteStore::open_in_memory().await.expect("store");
        let now = Utc::now();
        let (mut call, held) = hold(&store, now).await;
        apply_decision(&keys(), &store, &yes(&key, &held, now), now)
            .await
            .expect("yes");
        call.session_id = "another".to_owned();
        use_pass(&store, &keys(), held.stage_id, &call)
            .await
            .expect("used");
    }

    /// Someone who looks up the first call's id sees how the approved repeat is doing.
    #[tokio::test]
    async fn a_request_id_follows_the_approved_repeat() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let key = SigningKey::from_bytes(&[1; 32]);
        let now = Utc::now();
        let (first, held) = hold(&store, now).await;
        apply_decision(&keys(), &store, &yes(&key, &held, now), now)
            .await
            .expect("accepted");
        let mut repeat = first.clone();
        repeat.call_id = Uuid::now_v7();
        use_pass(&store, &keys(), held.stage_id, &repeat)
            .await
            .expect("used");

        let request = icy_store_sqlite::CallRequest {
            call_id: first.call_id,
            request_sha256: String::new(),
        };
        let calls = crate::requests::OpenCalls::default();
        let look_up = async || {
            let found = crate::requests::record(&store, &calls, "r1", &request, true)
                .await
                .expect("look up");
            assert_eq!(found.call_id, repeat.call_id);
            assert_eq!(found.stage_id, Some(held.stage_id));
            found.status
        };
        let open = calls.open(repeat.call_id);
        assert_eq!(look_up().await, None, "still going out");
        drop(open);
        assert_eq!(look_up().await, Some(HeldActionStatus::Unknown));
    }

    /// The service sends an answer again when it doesn't know that it arrived.
    #[tokio::test]
    async fn a_used_yes_does_not_count_again_after_a_restart() {
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("icy.db");
        let key = SigningKey::from_bytes(&[1; 32]);
        let now = Utc::now();
        let start = async || {
            let used = UsedYeses::beside(Some(&dir.path().join("freeze_state.json")));
            let guard = PassGuard {
                used: Arc::new(used.expect("used yeses")),
                ..keys()
            };
            (SqliteStore::open(&file).await.expect("store"), guard)
        };

        let (store, guard) = start().await;
        let (call, held) = hold(&store, now).await;
        let (unused_call, unused) = hold(&store, now).await;
        for held in [&held, &unused] {
            apply_decision(&guard, &store, &yes(&key, held, now), now)
                .await
                .expect("yes");
        }
        use_pass(&store, &guard, held.stage_id, &call)
            .await
            .expect("used");
        for table in [
            "UPDATE staged_actions SET status = 'pending'",
            "DROP TRIGGER IF EXISTS trg_held_actions_answer_once",
            "DROP TRIGGER IF EXISTS trg_held_actions_use_once",
            "UPDATE held_actions SET approved = NULL, decided_by = NULL, auth_strength = NULL, \
             decided_at = NULL, pass_expires_at = NULL, used_at = NULL, used_call_id = NULL",
        ] {
            sqlx::query(table).execute(store.pool()).await.expect(table);
        }
        store.close().await;

        let (store, guard) = start().await;
        let again = apply_decision(&guard, &store, &yes(&key, &held, now), now).await;
        assert!(again.is_err(), "already used");
        assert!(
            use_pass(&store, &guard, held.stage_id, &call)
                .await
                .is_err()
        );
        // One that wasn't used may arrive again.
        apply_decision(&guard, &store, &yes(&key, &unused, now), now)
            .await
            .expect("not used yet");
        use_pass(&store, &guard, unused.stage_id, &unused_call)
            .await
            .expect("first use");
    }

    #[tokio::test]
    async fn a_freeze_dated_ahead_says_how_to_fix_it() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let key = SigningKey::from_bytes(&[1; 32]);
        let now = Utc::now();
        let guard = keys();
        let scope = FreezeScope::Agent {
            agent_id: "agent-1".to_owned(),
        };
        let freeze = async |active, at| {
            let source = crate::freeze::FreezeSource::LocalAdminApi;
            guard
                .freezes
                .apply_local(scope.clone(), active, source, at)
                .expect("freeze");
            cancel_for_freeze(&store, "dev", std::slice::from_ref(&scope), at)
                .await
                .expect("cancel");
        };
        let (_, held) = hold(&store, now).await;
        let ahead = now + Duration::days(9);
        freeze(true, ahead).await;
        freeze(false, ahead).await;
        let refused = apply_decision(&guard, &store, &yes(&key, &held, now), now).await;
        let text = refused.expect_err("dated ahead").to_string();
        assert!(
            text.contains("run icy freeze --scope agent --target agent-1 and then icy unfreeze"),
            "{text}"
        );

        freeze(true, Utc::now()).await;
        freeze(false, Utc::now()).await;
        let now = Utc::now() + Duration::seconds(1);
        apply_decision(&guard, &store, &yes(&key, &held, now), now)
            .await
            .expect("a yes counts again");
    }

    /// Clearing ends a yes that icy already has, whatever the database says afterwards.
    #[tokio::test]
    async fn clearing_an_action_ends_its_yes() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let key = SigningKey::from_bytes(&[1; 32]);
        let now = Utc::now();
        let (call, held) = hold(&store, now).await;
        apply_decision(&keys(), &store, &yes(&key, &held, now), now)
            .await
            .expect("yes");
        let cleared = store.clear_pending_staged_actions(None, now).await;
        assert_eq!(cleared.expect("clear"), [held.stage_id]);
        change(
            &store,
            "UPDATE staged_actions SET status = 'pending' WHERE stage_id = ?1",
            held.stage_id,
        )
        .await;
        let checked = check_pass(&store, &keys(), held.stage_id, &call, now).await;
        assert!(checked.is_err());
    }
}
