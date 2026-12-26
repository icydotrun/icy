//! Held actions, the owner's signed answer to each, and the single use of a yes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use chrono::{DateTime, Utc};
use icy_types::{HeldAction, HeldActionDecision, StagedAction};
use sqlx::Row;
use uuid::Uuid;

use crate::codec::{encode_hex32, format_rfc3339_nanos, parse_rfc3339_utc, parse_uuid};
use crate::{SqliteStore, StoreError};

/// Yeses from the owner that this process checked, by held action.
///
/// The database only reports what was answered. Someone else may be able to write it, so a yes counts
/// only while it is here, and only once. A restart ends the unused ones.
#[derive(Clone, Debug, Default)]
pub(crate) struct Answers(Arc<Mutex<HashMap<Uuid, Answer>>>);

#[derive(Clone, Debug)]
struct Answer {
    decision: HeldActionDecision,
    agent_id: String,
    session_id: String,
    ends: DateTime<Utc>,
    spent: bool,
}

impl Answers {
    fn lock(&self) -> MutexGuard<'_, HashMap<Uuid, Answer>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Marks a yes as spent. Returns whether it could still be used at `now`.
    pub(crate) fn spend(&self, stage_id: Uuid, now: DateTime<Utc>) -> bool {
        self.lock()
            .get_mut(&stage_id)
            .is_some_and(|answer| !std::mem::replace(&mut answer.spent, true) && answer.ends > now)
    }

    /// Ends a yes to an erased action, and forgets who said it.
    pub(crate) fn erase(&self, stage_id: Uuid) {
        if let Some(answer) = self.lock().get_mut(&stage_id) {
            answer.spent = true;
            answer.decision.decided_by.clear();
        }
    }
}

/// A held action with its answer, if there is one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldActionRecord {
    /// What the owner was asked.
    pub request: HeldAction,
    /// The owner's answer, or `None` while icy waits for it.
    pub approved: Option<bool>,
    /// Who answered.
    pub decided_by: Option<String>,
    /// When a yes stops working.
    pub pass_expires_at: Option<DateTime<Utc>>,
    /// The call that used the yes.
    pub used_call_id: Option<Uuid>,
    /// The owner's signed yes, if this process accepted it and it wasn't used or cancelled.
    pub usable_yes: Option<HeldActionDecision>,
    /// Whether this process saw a yes that was then used or cancelled.
    pub yes_spent: bool,
    /// Ties the request to the exact call. Made and checked by the caller.
    pub seal: Option<String>,
}

/// A held action that can still go out, and whose call it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenHeldAction {
    /// The held action.
    pub stage_id: Uuid,
    /// The agent that made the call.
    pub agent_id: String,
    /// The session it was made in.
    pub session_id: String,
    /// Whether the owner said yes. Otherwise it waits for an answer.
    pub approved: bool,
}

impl SqliteStore {
    /// Atomically inserts a Morning Outbox [`StagedAction`] and optional [`HeldAction`] inside a
    /// single SQLite transaction, so a failure writing `held_actions` never leaves an orphaned
    /// `staged_actions` row. The held one comes with the device's seal over it.
    pub async fn insert_staged_and_held_action(
        &self,
        action: &StagedAction,
        held: Option<(&HeldAction, &str)>,
    ) -> Result<(), StoreError> {
        let canonical_call_json = serde_json::to_string(&action.canonical_call)?;
        let precondition_json = action
            .state_precondition
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let staged_at_str = format_rfc3339_nanos(action.staged_at);
        let body_hex = encode_hex32(&action.body_sha256);
        let held_encoded = held
            .map(|(h, seal)| {
                Ok::<_, StoreError>((
                    h.stage_id.to_string(),
                    serde_json::to_string(h)?,
                    format_rfc3339_nanos(h.expires_at),
                    seal,
                ))
            })
            .transpose()?;

        let mut tx = self.pool.begin().await?;
        sqlx::query(
            r#"
            INSERT INTO staged_actions (
                stage_id, call_id, session_id, agent_id, namespaced_tool,
                canonical_call_json, body_sha256, status, staged_at, updated_at,
                state_precondition_json
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            "#,
        )
        .bind(action.stage_id.to_string())
        .bind(action.call_id.to_string())
        .bind(&action.canonical_call.session_id)
        .bind(&action.canonical_call.agent_id)
        .bind(&action.canonical_call.namespaced_tool)
        .bind(&canonical_call_json)
        .bind(&body_hex)
        .bind(action.status.as_str())
        .bind(&staged_at_str)
        .bind(&staged_at_str)
        .bind(&precondition_json)
        .execute(&mut *tx)
        .await?;

        if let Some((held_stage_id, request_json, expires_at, seal)) = held_encoded {
            sqlx::query(
                "INSERT INTO held_actions (stage_id, request_json, created_at, expires_at, seal) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .bind(held_stage_id)
            .bind(request_json)
            .bind(&staged_at_str)
            .bind(expires_at)
            .bind(seal)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    /// Stores what the owner is asked about a held action. Its `staged_actions` row must exist.
    pub async fn insert_held_action(
        &self,
        request: &HeldAction,
        seal: &str,
        created_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO held_actions (stage_id, request_json, created_at, expires_at, seal) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(request.stage_id.to_string())
        .bind(serde_json::to_string(request)?)
        .bind(format_rfc3339_nanos(created_at))
        .bind(format_rfc3339_nanos(request.expires_at))
        .bind(seal)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Loads a held action by `stage_id`.
    pub async fn held_action(
        &self,
        stage_id: Uuid,
    ) -> Result<Option<HeldActionRecord>, StoreError> {
        let Some(row) = sqlx::query(
            "SELECT request_json, approved, decided_by, pass_expires_at, used_call_id, seal \
             FROM held_actions WHERE stage_id = ?1",
        )
        .bind(stage_id.to_string())
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };
        let request: String = row.try_get("request_json")?;
        let pass_expires_at: Option<String> = row.try_get("pass_expires_at")?;
        let used_call_id: Option<String> = row.try_get("used_call_id")?;
        let answer = self.answers.lock().get(&stage_id).cloned();
        Ok(Some(HeldActionRecord {
            request: serde_json::from_str(&request)?,
            approved: row.try_get("approved")?,
            decided_by: row.try_get("decided_by")?,
            pass_expires_at: pass_expires_at
                .as_deref()
                .map(parse_rfc3339_utc)
                .transpose()?,
            used_call_id: used_call_id.as_deref().map(parse_uuid).transpose()?,
            yes_spent: answer.as_ref().is_some_and(|answer| answer.spent),
            usable_yes: answer
                .filter(|answer| !answer.spent)
                .map(|answer| answer.decision),
            seal: row.try_get("seal")?,
        }))
    }

    /// Stores a verified answer about a call that `agent_id` made in `session_id`. Returns `false`,
    /// changing nothing, if the action isn't waiting for one any more. `pass_expires_at` is ignored
    /// for a no.
    ///
    /// Masks email addresses in `decided_by` on write, and when denying (`approved == false`),
    /// masks email addresses inside `request_json` atomically so denied rows retain no raw emails.
    pub async fn answer_held_action(
        &self,
        decision: &HeldActionDecision,
        agent_id: &str,
        session_id: &str,
        pass_expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let at = now;
        let now = format_rfc3339_nanos(now);
        let stage_id_str = decision.stage_id.to_string();
        let masked_decided_by = crate::erasure::mask_emails_in_str(&decision.decided_by);
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let masked_request_json = if !decision.approved {
            let current_req: Option<String> = sqlx::query_scalar(
                "SELECT request_json FROM held_actions \
                 WHERE stage_id = ?1 AND approved IS NULL AND used_at IS NULL",
            )
            .bind(&stage_id_str)
            .fetch_optional(&mut *tx)
            .await?;
            current_req.map(|raw| crate::erasure::mask_held_action_json(&raw))
        } else {
            None
        };
        let answered = if let Some(masked_req) = masked_request_json {
            sqlx::query(
                "UPDATE held_actions \
                 SET approved = ?2, decided_by = ?3, auth_strength = ?4, decided_at = ?5, \
                     pass_expires_at = ?6, request_json = ?8 \
                 WHERE stage_id = ?1 AND approved IS NULL AND julianday(expires_at) > julianday(?7) \
                   AND (?2 = 0 OR frozen_at IS NULL OR julianday(frozen_at) < julianday(?5)) \
                   AND EXISTS (SELECT 1 FROM staged_actions s \
                               WHERE s.stage_id = ?1 AND s.status = 'pending')",
            )
            .bind(&stage_id_str)
            .bind(decision.approved)
            .bind(&masked_decided_by)
            .bind(decision.auth_strength.as_str())
            .bind(format_rfc3339_nanos(decision.decided_at))
            .bind(
                decision
                    .approved
                    .then(|| format_rfc3339_nanos(pass_expires_at)),
            )
            .bind(&now)
            .bind(masked_req)
            .execute(&mut *tx)
            .await?
            .rows_affected()
                == 1
        } else {
            sqlx::query(
                "UPDATE held_actions \
                 SET approved = ?2, decided_by = ?3, auth_strength = ?4, decided_at = ?5, \
                     pass_expires_at = ?6 \
                 WHERE stage_id = ?1 AND approved IS NULL AND julianday(expires_at) > julianday(?7) \
                   AND (?2 = 0 OR frozen_at IS NULL OR julianday(frozen_at) < julianday(?5)) \
                   AND EXISTS (SELECT 1 FROM staged_actions s \
                               WHERE s.stage_id = ?1 AND s.status = 'pending')",
            )
            .bind(&stage_id_str)
            .bind(decision.approved)
            .bind(&masked_decided_by)
            .bind(decision.auth_strength.as_str())
            .bind(format_rfc3339_nanos(decision.decided_at))
            .bind(
                decision
                    .approved
                    .then(|| format_rfc3339_nanos(pass_expires_at)),
            )
            .bind(&now)
            .execute(&mut *tx)
            .await?
            .rows_affected()
                == 1
        };
        if answered && !decision.approved {
            sqlx::query(
                "UPDATE staged_actions SET status = 'rejected_by_user', updated_at = ?2 \
                 WHERE stage_id = ?1",
            )
            .bind(&stage_id_str)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        }
        let receipt = if answered {
            self.receipt_for_held_answer(&mut tx, decision).await?
        } else {
            None
        };
        tx.commit().await?;
        if answered && decision.approved {
            let mut answers = self.answers.lock();
            answers.retain(|_, answer| answer.ends > at);
            let answer = Answer {
                decision: decision.clone(),
                agent_id: agent_id.to_owned(),
                session_id: session_id.to_owned(),
                ends: pass_expires_at,
                spent: false,
            };
            // Never a second time, whatever the database says.
            answers.entry(decision.stage_id).or_insert(answer);
        }
        self.receipt_written(receipt, answered);
        Ok(answered)
    }

    /// Uses up the owner's yes for `call_id`. Only one call ever gets `true`, and only that call may
    /// be sent.
    ///
    /// Atomically masks email addresses inside `request_json` in the same UPDATE that sets
    /// `used_at` (while `OLD.used_at IS NULL`, before migration `0007`'s `trg_held_actions_use_once`
    /// freezes the row permanently), preserving valid `HeldAction` JSON structure for status reads.
    pub async fn use_held_action_pass(
        &self,
        stage_id: Uuid,
        call_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        // First, so that nothing written to the database can bring it back.
        if !self.answers.spend(stage_id, now) {
            return Ok(false);
        }
        let now = format_rfc3339_nanos(now);
        let stage_id_str = stage_id.to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let current_req: Option<String> = sqlx::query_scalar(
            "SELECT request_json FROM held_actions \
             WHERE stage_id = ?1 AND approved = 1 AND used_at IS NULL \
               AND julianday(pass_expires_at) > julianday(?2)",
        )
        .bind(&stage_id_str)
        .bind(&now)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(raw_req) = current_req else {
            tx.commit().await?;
            return Ok(false);
        };
        let masked_req = crate::erasure::mask_held_action_json(&raw_req);
        let used = sqlx::query(
            "UPDATE held_actions SET used_at = ?3, used_call_id = ?2, request_json = ?4 \
             WHERE stage_id = ?1 AND approved = 1 AND used_at IS NULL AND julianday(pass_expires_at) > julianday(?3) \
               AND EXISTS (SELECT 1 FROM staged_actions s \
                           WHERE s.stage_id = ?1 AND s.status = 'pending')",
        )
        .bind(&stage_id_str)
        .bind(call_id.to_string())
        .bind(&now)
        .bind(masked_req)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        if used {
            sqlx::query(
                "UPDATE staged_actions SET status = 'released', updated_at = ?2 WHERE stage_id = ?1",
            )
            .bind(&stage_id_str)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(used)
    }

    /// Every held action that waits for an answer, or has a yes that could be used, at `now`.
    pub async fn open_held_actions(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Vec<OpenHeldAction>, StoreError> {
        let rows = sqlx::query(
            "SELECT s.stage_id, s.agent_id, s.session_id, h.approved IS 1 AS approved \
             FROM held_actions h JOIN staged_actions s ON s.stage_id = h.stage_id \
             WHERE h.used_at IS NULL \
               AND julianday(COALESCE(h.pass_expires_at, h.expires_at)) > julianday(?1) \
               AND s.status = 'pending'",
        )
        .bind(format_rfc3339_nanos(now))
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(OpenHeldAction {
                    stage_id: parse_uuid(&row.try_get::<String, _>("stage_id")?)?,
                    agent_id: row.try_get("agent_id")?,
                    session_id: row.try_get("session_id")?,
                    approved: row.try_get("approved")?,
                })
            })
            .collect()
    }

    /// Makes a held action refuse a yes that was given before `at`, when a freeze that
    /// covers it started or ended.
    pub async fn mark_held_action_frozen(
        &self,
        stage_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            // A time that is still to come was noted while the clock was ahead.
            "UPDATE held_actions \
             SET frozen_at = MAX(MIN(COALESCE(frozen_at, ''), ?3), ?2) \
             WHERE stage_id = ?1 AND used_at IS NULL",
        )
        .bind(stage_id.to_string())
        .bind(format_rfc3339_nanos(at))
        .bind(format_rfc3339_nanos(Utc::now()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Spends every unused yes to a call whose agent and session `covers`. Doesn't look at the
    /// database, which may say something else. Returns those that could still be used at `now`.
    pub fn spend_yeses(
        &self,
        now: DateTime<Utc>,
        covers: impl Fn(&str, &str) -> bool,
    ) -> Vec<Uuid> {
        let mut spent = Vec::new();
        for (stage_id, answer) in self.answers.lock().iter_mut() {
            if !answer.spent && covers(&answer.agent_id, &answer.session_id) {
                answer.spent = true;
                if answer.ends > now {
                    spent.push(*stage_id);
                }
            }
        }
        spent
    }

    /// Closes a held action whose yes hasn't been used. Returns `false` if it was used first.
    pub async fn cancel_pass(
        &self,
        stage_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let usable = self.answers.spend(stage_id, now);
        let closed = sqlx::query(
            "UPDATE staged_actions SET status = 'rejected_by_user', updated_at = ?2 \
             WHERE stage_id = ?1 AND status = 'pending' \
               AND EXISTS (SELECT 1 FROM held_actions h \
                           WHERE h.stage_id = ?1 AND h.approved = 1 AND h.used_at IS NULL)",
        )
        .bind(stage_id.to_string())
        .bind(format_rfc3339_nanos(now))
        .execute(&self.pool)
        .await?;
        Ok(closed.rows_affected() == 1 || usable)
    }

    /// Held actions created after `since`, oldest first.
    pub async fn held_actions_since(&self, since: DateTime<Utc>) -> Result<Vec<Uuid>, StoreError> {
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT stage_id FROM held_actions WHERE created_at > ?1 ORDER BY created_at",
        )
        .bind(format_rfc3339_nanos(since))
        .fetch_all(&self.pool)
        .await?;
        ids.iter().map(|id| parse_uuid(id)).collect()
    }
}
