//! What happened to each forwarded call, kept apart from the decision in `audit_log`.
//!
//! [`SqliteStore::record_call_started`] runs before a call leaves icy. If it fails, the caller
//! must not forward the call. [`SqliteStore::record_call_result`] appends the result.

use std::collections::HashMap;

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::shape::{Cell, insert_exactly};
use crate::{SqliteStore, StoreError};

/// Longest `detail` kept for a failed or unknown result.
const MAX_DETAIL_CHARS: usize = 300;

/// Result of a call that icy forwarded to a tool server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallOutcome {
    /// The tool server answered and did not report an error.
    Succeeded,
    /// The tool server answered with an error.
    Failed,
    /// No usable answer came back (timeout, lost connection, or icy stopped). The action may or
    /// may not have happened, so check before repeating it.
    Unknown,
}

impl CallOutcome {
    /// Snake-case name used in SQLite and JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }
}

/// Recorded outcome of one forwarded call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallOutcomeRecord {
    /// What happened.
    pub outcome: CallOutcome,
    /// SHA-256 (hex) of the rules that were in force when the call was sent.
    pub policy_sha256: String,
    /// Short error text, when there is one.
    pub detail: Option<String>,
}

impl SqliteStore {
    /// Records that `call_id` is about to be sent under the rules `policy_sha256`.
    pub async fn record_call_started(
        &self,
        call_id: Uuid,
        policy_sha256: &str,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let entry = [
            ("call_id", call_id.to_string().into()),
            ("phase", "started".into()),
            ("policy_sha256", policy_sha256.into()),
            ("outcome", Cell::Empty),
            ("detail", Cell::Empty),
            (
                "created_at",
                Utc::now()
                    .to_rfc3339_opts(SecondsFormat::Millis, true)
                    .into(),
            ),
        ];
        let id = insert_exactly(&mut tx, "call_outcomes", "id", &entry).await?;
        let receipt = self.receipt_for_sent(&mut tx, id).await?;
        tx.commit().await?;
        self.receipt_written(receipt, false);
        Ok(())
    }

    /// Appends the result of a call recorded by [`Self::record_call_started`].
    ///
    /// Masks any email addresses in `detail` BEFORE cutting at `MAX_DETAIL_CHARS` so append-only
    /// `call_outcomes` rows never store raw or cut-off recipient email prefixes.
    pub async fn record_call_result(
        &self,
        call_id: Uuid,
        outcome: CallOutcome,
        detail: Option<&str>,
    ) -> Result<(), StoreError> {
        let detail =
            detail.map(|d| crate::erasure::truncate_with_masked_emails(d, MAX_DETAIL_CHARS));
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let entry = [
            ("call_id", call_id.to_string().into()),
            ("phase", "result".into()),
            ("policy_sha256", Cell::Empty),
            ("outcome", outcome.as_str().into()),
            ("detail", detail.into()),
            (
                "created_at",
                Utc::now()
                    .to_rfc3339_opts(SecondsFormat::Millis, true)
                    .into(),
            ),
        ];
        let id = insert_exactly(&mut tx, "call_outcomes", "id", &entry).await?;
        let receipt = self.receipt_for_result(&mut tx, id).await?;
        tx.commit().await?;
        self.receipt_written(receipt, false);
        Ok(())
    }

    /// Which of `call_ids` were recorded and not sent because their agent is watch-only, with what
    /// the rules would have answered (`"allow"` or `"ask"`).
    pub async fn watch_only_calls(
        &self,
        call_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, String>, StoreError> {
        let mut found = HashMap::new();
        for call_id in call_ids {
            let would: Option<String> = sqlx::query_scalar(
                "SELECT substr(r.value, length('watch_only:would_') + 1) \
                 FROM events e, json_each(e.metadata_json, '$.reasons') r \
                 WHERE e.call_id = ?1 \
                   AND r.value IN ('watch_only:would_allow', 'watch_only:would_ask') \
                 LIMIT 1",
            )
            .bind(call_id.to_string())
            .fetch_optional(&self.pool)
            .await?;
            if let Some(would) = would {
                found.insert(*call_id, would);
            }
        }
        Ok(found)
    }

    /// Why each of `call_ids` was decided as it was, in the order the checks ran.
    pub async fn call_reasons(
        &self,
        call_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<String>>, StoreError> {
        let mut found = HashMap::with_capacity(call_ids.len());
        for call_id in call_ids {
            let reasons: Vec<String> = sqlx::query_scalar(
                "SELECT r.value FROM events e, json_each(e.metadata_json, '$.reasons') r \
                 WHERE e.call_id = ?1 ORDER BY e.rowid, r.key",
            )
            .bind(call_id.to_string())
            .fetch_all(&self.pool)
            .await?;
            if !reasons.is_empty() {
                found.insert(*call_id, reasons);
            }
        }
        Ok(found)
    }

    /// Outcomes for `call_ids`. Calls icy never forwarded are absent. A call that started and
    /// has no result yet is [`CallOutcome::Unknown`].
    pub async fn call_outcomes(
        &self,
        call_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, CallOutcomeRecord>, StoreError> {
        let mut found = HashMap::with_capacity(call_ids.len());
        for call_id in call_ids {
            let row = sqlx::query(
                "SELECT s.policy_sha256 AS policy_sha256, r.outcome AS outcome, r.detail AS detail \
                 FROM call_outcomes s \
                 LEFT JOIN call_outcomes r ON r.call_id = s.call_id AND r.phase = 'result' \
                 WHERE s.call_id = ?1 AND s.phase = 'started'",
            )
            .bind(call_id.to_string())
            .fetch_optional(&self.pool)
            .await?;
            let Some(row) = row else { continue };
            let outcome = match row.try_get::<Option<String>, _>("outcome")?.as_deref() {
                Some("succeeded") => CallOutcome::Succeeded,
                Some("failed") => CallOutcome::Failed,
                _ => CallOutcome::Unknown,
            };
            found.insert(
                *call_id,
                CallOutcomeRecord {
                    outcome,
                    policy_sha256: row.try_get("policy_sha256")?,
                    detail: row.try_get("detail")?,
                },
            );
        }
        Ok(found)
    }
}
