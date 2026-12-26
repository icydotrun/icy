//! Calls that an agent gave its own id (`X-Icy-Request-Id`), so it can find out what happened when
//! it never read the answer.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};

use chrono::{Duration, Utc};
use icy_store_sqlite::{CallOutcome, CallRequest, STAGED_ACTION_TTL_HOURS, SqliteStore};
use icy_types::{HeldActionStatus, StagedActionStatus};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::error::LocalResult;
use crate::held;

/// This agent already used the id for the same call. Nothing was sent now.
pub const ERROR_CODE_DUPLICATE_REQUEST: &str = "ICY_DUPLICATE_REQUEST";
/// This agent already used the id for a different call. Nothing was sent now.
pub const ERROR_CODE_REQUEST_ID_REUSED: &str = "ICY_REQUEST_ID_REUSED";
const MAX_REQUEST_ID_LEN: usize = 128;

/// What happened to a call that has a request id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestRecord {
    /// The agent's id for the call.
    pub request_id: String,
    /// icy's id for the call that went out, or for the first call if none did.
    pub call_id: Uuid,
    /// The held action it became.
    pub stage_id: Option<Uuid>,
    /// Where it stands, or `None` while icy is still working on it.
    pub status: Option<HeldActionStatus>,
}

impl RequestRecord {
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "request_id": self.request_id,
            "call_id": self.call_id,
            "stage_id": self.stage_id,
            "status": self.status.map_or_else(|| json!("in_progress"), |status| json!(status)),
        })
    }
}

/// Whether `id` can be used as a request id: 1 to 128 letters, digits and `-`, `_`, `.` or `:`.
pub(crate) fn is_valid_id(id: &str) -> bool {
    (1..=MAX_REQUEST_ID_LEN).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}

/// Calls icy is working on right now.
#[derive(Clone, Debug, Default)]
pub(crate) struct OpenCalls(Arc<Mutex<HashSet<Uuid>>>);

/// Keeps a call open until dropped.
#[derive(Debug)]
pub(crate) struct OpenCall {
    calls: OpenCalls,
    call_id: Uuid,
}

impl OpenCalls {
    /// Marks a call as open. Do this before its id is stored: a stored call that isn't open is then
    /// known to be finished.
    pub(crate) fn open(&self, call_id: Uuid) -> OpenCall {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(call_id);
        OpenCall {
            calls: self.clone(),
            call_id,
        }
    }

    fn contains(&self, call_id: Uuid) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&call_id)
    }
}

impl Drop for OpenCall {
    fn drop(&mut self) {
        self.calls
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.call_id);
    }
}

/// Finds out what happened to `request`, which must have been read from the store.
///
/// When `held_actions_active` is `false` (either `[cloud] held_actions = false` or no
/// `cloud_verifying_key` is linked), an unused previously-approved pass cannot be executed and is
/// never reported as `HeldActionStatus::Approved` (while already-executed repeats still accurately
/// report `Sent` / `ToolError` / `Unknown`).
pub(crate) async fn record(
    store: &SqliteStore,
    open: &OpenCalls,
    request_id: &str,
    request: &CallRequest,
    held_actions_active: bool,
) -> LocalResult<RequestRecord> {
    let call_id = request.call_id;
    let mut found = RequestRecord {
        request_id: request_id.to_owned(),
        call_id,
        stage_id: None,
        status: None,
    };
    // Look here before reading results. The other way round, a call that finishes in between would
    // read as not sent.
    if open.contains(call_id) {
        return Ok(found);
    }
    found.stage_id = store.stage_id_of_call(call_id).await?;
    found.status = Some(if let Some(stage_id) = found.stage_id {
        if let Some((held, status)) = held::status(store, stage_id, Utc::now()).await? {
            found.call_id = held.used_call_id.unwrap_or(call_id);
            // The approved repeat is still going out.
            if status == HeldActionStatus::Unknown && open.contains(found.call_id) {
                found.status = None;
                return Ok(found);
            }
            if !held_actions_active && status == HeldActionStatus::Approved {
                HeldActionStatus::NotSent
            } else {
                status
            }
        } else {
            // Reads the status alone first: an erased action has nothing else left to read.
            match store.staged_action_status(stage_id).await? {
                Some(StagedActionStatus::Pending) => {
                    let expired = store.get_staged_action(stage_id).await?.is_none_or(|a| {
                        a.staged_at + Duration::hours(STAGED_ACTION_TTL_HOURS) <= Utc::now()
                    });
                    if expired {
                        HeldActionStatus::Expired
                    } else {
                        HeldActionStatus::Waiting
                    }
                }
                Some(StagedActionStatus::RejectedByUser) => HeldActionStatus::Rejected,
                Some(StagedActionStatus::Expired) => HeldActionStatus::Expired,
                _ => HeldActionStatus::NotSent,
            }
        }
    } else {
        // icy writes a row here before a call leaves, so no row means it never left.
        match store.call_outcomes(&[call_id]).await?.get(&call_id) {
            Some(sent) => match sent.outcome {
                CallOutcome::Succeeded => HeldActionStatus::Sent,
                CallOutcome::Failed => HeldActionStatus::ToolError,
                CallOutcome::Unknown => HeldActionStatus::Unknown,
            },
            None => HeldActionStatus::NotSent,
        }
    });
    Ok(found)
}
