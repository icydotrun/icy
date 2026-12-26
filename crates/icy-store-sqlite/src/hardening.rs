//! Wave H0 SQLite repository helpers for `agent_tokens`, `staged_actions`, and `approval_grants`.
//!
//! Security invariants:
//! - Plaintext bearer tokens are NEVER stored in SQLite; `agent_tokens.token_sha256` stores
//!   strictly 32-byte SHA-256 digests and verification uses constant-time comparison over active
//!   (`revoked_at IS NULL`) rows.
//! - `staged_actions` persists optional `state_precondition_json` for stale-state drift checks
//!   before `ReleaseStaged` execution.
//! - `approval_grants` persists verified `auth_strength` (`passkey` | `totp` | `discord` | `sms`).

use chrono::{DateTime, Utc};
use icy_types::{
    AgentIdentity, ApprovalGrant, AuthStrength, CanonicalCall, GrantScope, StagedAction,
    StagedActionStatus, StatePrecondition,
};
use sqlx::Row;
use uuid::Uuid;

use crate::SqliteStore;
use crate::codec::{
    decode_hex32, encode_hex32, format_rfc3339_nanos, parse_rfc3339_utc, parse_uuid,
};
use crate::error::StoreError;

/// How long a staged action remains open before expiring (matches `HELD_ACTION_TTL_HOURS`).
pub const STAGED_ACTION_TTL_HOURS: i64 = 24;

/// Metadata record for a stored hashed per-agent loopback bearer token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentTokenRecord {
    pub agent_id: String,
    pub token_sha256: [u8; 32],
    pub trusted_harness: bool,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

fn grant_scope_to_str(scope: GrantScope) -> &'static str {
    match scope {
        GrantScope::Tool => "tool",
        GrantScope::ToolAndTarget => "tool_and_target",
        GrantScope::Task => "task",
        GrantScope::Session => "session",
    }
}

fn str_to_grant_scope(s: &str) -> Result<GrantScope, StoreError> {
    match s {
        "tool" => Ok(GrantScope::Tool),
        "tool_and_target" => Ok(GrantScope::ToolAndTarget),
        "task" => Ok(GrantScope::Task),
        "session" => Ok(GrantScope::Session),
        other => Err(StoreError::CorruptData(format!(
            "invalid grant scope '{other}' in approval_grants"
        ))),
    }
}

impl SqliteStore {
    /// Registers or replaces a hashed per-agent loopback bearer token in `agent_tokens`.
    pub async fn upsert_agent_token(
        &self,
        agent_id: &str,
        token_sha256: [u8; 32],
        trusted_harness: bool,
        created_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        if agent_id.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "agent_id must be non-empty".to_owned(),
            ));
        }
        let trusted_int: i64 = if trusted_harness { 1 } else { 0 };
        let created_str = format_rfc3339_nanos(created_at);

        sqlx::query(
            r#"
            INSERT INTO agent_tokens (agent_id, token_sha256, trusted_harness, created_at, revoked_at)
            VALUES (?1, ?2, ?3, ?4, NULL)
            ON CONFLICT(agent_id) DO UPDATE SET
                token_sha256    = excluded.token_sha256,
                trusted_harness = excluded.trusted_harness,
                created_at      = excluded.created_at,
                revoked_at      = NULL
            "#,
        )
        .bind(agent_id)
        .bind(token_sha256.as_slice())
        .bind(trusted_int)
        .bind(&created_str)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    /// Revokes an agent's bearer token so it can no longer authenticate loopback requests.
    pub async fn revoke_agent_token(
        &self,
        agent_id: &str,
        revoked_at: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let revoked_str = format_rfc3339_nanos(revoked_at);
        let res = sqlx::query(
            "UPDATE agent_tokens SET revoked_at = ?1 WHERE agent_id = ?2 AND revoked_at IS NULL",
        )
        .bind(&revoked_str)
        .bind(agent_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Resolves a verified [`AgentIdentity`] from a 32-byte bearer token SHA-256 digest using
    /// constant-time digest comparison across all active (`revoked_at IS NULL`) agent tokens.
    pub async fn lookup_agent_by_token_sha256(
        &self,
        candidate_sha256: &[u8; 32],
    ) -> Result<Option<AgentIdentity>, StoreError> {
        let rows = sqlx::query(
            "SELECT agent_id, token_sha256, trusted_harness FROM agent_tokens WHERE revoked_at IS NULL",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut matched: Option<AgentIdentity> = None;
        for row in rows {
            let agent_id: String = row.try_get("agent_id")?;
            let blob: Vec<u8> = row.try_get("token_sha256")?;
            let trusted_int: i64 = row.try_get("trusted_harness")?;
            let Ok(stored_hash): Result<[u8; 32], _> = blob.try_into() else {
                return Err(StoreError::CorruptData(
                    "invalid 32-byte token_sha256 in agent_tokens".to_owned(),
                ));
            };
            if ct_eq_32(&stored_hash, candidate_sha256) {
                matched = Some(AgentIdentity {
                    agent_id,
                    trusted_harness: trusted_int != 0,
                });
            }
        }
        Ok(matched)
    }

    /// Lists all active (`revoked_at IS NULL`) agent token records.
    pub async fn list_active_agent_tokens(&self) -> Result<Vec<AgentTokenRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT agent_id, token_sha256, trusted_harness, created_at, revoked_at \
             FROM agent_tokens WHERE revoked_at IS NULL ORDER BY agent_id ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let blob: Vec<u8> = row.try_get("token_sha256")?;
            let token_sha256: [u8; 32] = blob.try_into().map_err(|_| {
                StoreError::CorruptData("invalid token_sha256 length in agent_tokens".to_owned())
            })?;
            let trusted_int: i64 = row.try_get("trusted_harness")?;
            let created_raw: String = row.try_get("created_at")?;
            let revoked_raw: Option<String> = row.try_get("revoked_at")?;
            out.push(AgentTokenRecord {
                agent_id: row.try_get("agent_id")?,
                token_sha256,
                trusted_harness: trusted_int != 0,
                created_at: parse_rfc3339_utc(&created_raw)?,
                revoked_at: revoked_raw.as_deref().map(parse_rfc3339_utc).transpose()?,
            });
        }
        Ok(out)
    }

    /// Inserts a Morning Outbox [`StagedAction`] (with optional [`StatePrecondition`]) into
    /// `staged_actions`.
    pub async fn insert_staged_action(&self, action: &StagedAction) -> Result<(), StoreError> {
        let canonical_call_json = serde_json::to_string(&action.canonical_call)?;
        let precondition_json = action
            .state_precondition
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let staged_at_str = format_rfc3339_nanos(action.staged_at);
        let body_hex = encode_hex32(&action.body_sha256);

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
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    /// Loads a [`StagedAction`] by `stage_id`.
    pub async fn get_staged_action(
        &self,
        stage_id: Uuid,
    ) -> Result<Option<StagedAction>, StoreError> {
        let row = sqlx::query(
            r#"
            SELECT stage_id, call_id, canonical_call_json, body_sha256, status, staged_at,
                   state_precondition_json
            FROM staged_actions
            WHERE stage_id = ?1
            "#,
        )
        .bind(stage_id.to_string())
        .fetch_optional(&self.pool)
        .await?;

        row.map(|r| decode_staged_action_row(&r)).transpose()
    }

    /// Lists pending Morning Outbox [`StagedAction`] entries ordered newest first.
    pub async fn list_pending_staged_actions(
        &self,
        limit: usize,
    ) -> Result<Vec<StagedAction>, StoreError> {
        let limit_i64 = i64::try_from(limit.max(1)).unwrap_or(100);
        let rows = sqlx::query(
            r#"
            SELECT stage_id, call_id, canonical_call_json, body_sha256, status, staged_at,
                   state_precondition_json
            FROM staged_actions
            WHERE status = 'pending'
            ORDER BY staged_at DESC
            LIMIT ?1
            "#,
        )
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await?;

        rows.iter().map(decode_staged_action_row).collect()
    }

    /// Counts open pending Morning Outbox [`StagedAction`] rows for a specific `session_id`
    /// as of `Utc::now()`.
    ///
    /// A row counts as open only when `status = 'pending'` AND either it was staged within the
    /// last 24 hours OR it has a matching `held_actions` row with `approved IS NULL` and
    /// `expires_at > now`. Older rows are ignored without modifying or deleting them.
    pub async fn count_pending_staged_actions_for_session(
        &self,
        session_id: &str,
    ) -> Result<u64, StoreError> {
        self.count_open_staged_actions_for_session_at(session_id, Utc::now())
            .await
    }

    /// Counts open pending Morning Outbox [`StagedAction`] rows for a specific `session_id`
    /// evaluated at timestamp `now`.
    pub async fn count_open_staged_actions_for_session_at(
        &self,
        session_id: &str,
        now: DateTime<Utc>,
    ) -> Result<u64, StoreError> {
        let cutoff = format_rfc3339_nanos(now - chrono::Duration::hours(STAGED_ACTION_TTL_HOURS));
        let now_str = format_rfc3339_nanos(now);
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM staged_actions s \
             WHERE s.session_id = ?1 \
               AND s.status = 'pending' \
               AND ( \
                   (NOT EXISTS (SELECT 1 FROM held_actions h WHERE h.stage_id = s.stage_id) \
                    AND COALESCE(julianday(s.staged_at) > julianday(?2), 1)) \
                   OR EXISTS ( \
                       SELECT 1 FROM held_actions h \
                       WHERE h.stage_id = s.stage_id \
                         AND ( \
                             (h.approved IS NULL AND julianday(h.expires_at) > julianday(?3)) \
                             OR (h.approved IS 1 AND h.used_at IS NULL AND julianday(h.pass_expires_at) > julianday(?3)) \
                         ) \
                   ) \
               )",
        )
        .bind(session_id)
        .bind(&cutoff)
        .bind(&now_str)
        .fetch_one(&self.pool)
        .await?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// Counts all open pending Morning Outbox [`StagedAction`] rows across the local store
    /// as of `Utc::now()`.
    ///
    /// A row counts as open only when `status = 'pending'` AND either it has no `held_actions`
    /// row and was staged within the last 24 hours, OR it has a matching `held_actions` row with
    /// `approved IS NULL` and `expires_at > now` (or an unexpired unused approved pass). Older
    /// rows are ignored without modifying or deleting them.
    pub async fn count_pending_staged_actions(&self) -> Result<u64, StoreError> {
        self.count_open_staged_actions_at(Utc::now()).await
    }

    /// Counts all open pending Morning Outbox [`StagedAction`] rows across the local store
    /// evaluated at timestamp `now`.
    pub async fn count_open_staged_actions_at(
        &self,
        now: DateTime<Utc>,
    ) -> Result<u64, StoreError> {
        let cutoff = format_rfc3339_nanos(now - chrono::Duration::hours(STAGED_ACTION_TTL_HOURS));
        let now_str = format_rfc3339_nanos(now);
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM staged_actions s \
             WHERE s.status = 'pending' \
               AND ( \
                   (NOT EXISTS (SELECT 1 FROM held_actions h WHERE h.stage_id = s.stage_id) \
                    AND COALESCE(julianday(s.staged_at) > julianday(?1), 1)) \
                   OR EXISTS ( \
                       SELECT 1 FROM held_actions h \
                       WHERE h.stage_id = s.stage_id \
                         AND ( \
                             (h.approved IS NULL AND julianday(h.expires_at) > julianday(?2)) \
                             OR (h.approved IS 1 AND h.used_at IS NULL AND julianday(h.pass_expires_at) > julianday(?2)) \
                         ) \
                   ) \
               )",
        )
        .bind(&cutoff)
        .bind(&now_str)
        .fetch_one(&self.pool)
        .await?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// Explicitly clears one (`Some(stage_id)`) or all (`None`) currently open (waiting) Morning
    /// Outbox [`StagedAction`] rows on owner request by transitioning `staged_actions.status` to
    /// `'expired'` and closing any matching unanswered `held_actions` rows (`approved = 0`,
    /// `decided_by = 'owner:cleared'`) inside a single SQLite transaction.
    ///
    /// Already-expired historical rows are left untouched. Returns the `stage_id`s of the cleared
    /// rows. Never runs automatically.
    pub async fn clear_pending_staged_actions(
        &self,
        stage_id: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> Result<Vec<Uuid>, StoreError> {
        let cutoff = format_rfc3339_nanos(now - chrono::Duration::hours(STAGED_ACTION_TTL_HOURS));
        let now_str = format_rfc3339_nanos(now);
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let raw_ids: Vec<String> = match stage_id {
            Some(id) => {
                sqlx::query_scalar(
                    "SELECT s.stage_id FROM staged_actions s \
                     WHERE s.stage_id = ?1 \
                       AND s.status = 'pending' \
                       AND ( \
                           (NOT EXISTS (SELECT 1 FROM held_actions h WHERE h.stage_id = s.stage_id) \
                            AND COALESCE(julianday(s.staged_at) > julianday(?2), 1)) \
                           OR EXISTS ( \
                               SELECT 1 FROM held_actions h \
                               WHERE h.stage_id = s.stage_id \
                                 AND ( \
                                     (h.approved IS NULL AND julianday(h.expires_at) > julianday(?3)) \
                                     OR (h.approved IS 1 AND h.used_at IS NULL AND julianday(h.pass_expires_at) > julianday(?3)) \
                                 ) \
                           ) \
                       )",
                )
                .bind(id.to_string())
                .bind(&cutoff)
                .bind(&now_str)
                .fetch_all(&mut *tx)
                .await?
            }
            None => {
                sqlx::query_scalar(
                    "SELECT s.stage_id FROM staged_actions s \
                     WHERE s.status = 'pending' \
                       AND ( \
                           (NOT EXISTS (SELECT 1 FROM held_actions h WHERE h.stage_id = s.stage_id) \
                            AND COALESCE(julianday(s.staged_at) > julianday(?1), 1)) \
                           OR EXISTS ( \
                               SELECT 1 FROM held_actions h \
                               WHERE h.stage_id = s.stage_id \
                                 AND ( \
                                     (h.approved IS NULL AND julianday(h.expires_at) > julianday(?2)) \
                                     OR (h.approved IS 1 AND h.used_at IS NULL AND julianday(h.pass_expires_at) > julianday(?2)) \
                                 ) \
                           ) \
                       )",
                )
                .bind(&cutoff)
                .bind(&now_str)
                .fetch_all(&mut *tx)
                .await?
            }
        };

        let mut cleared = Vec::with_capacity(raw_ids.len());
        for raw_id in &raw_ids {
            let updated = sqlx::query(
                "UPDATE staged_actions SET status = 'expired', updated_at = ?2 \
                 WHERE stage_id = ?1 AND status = 'pending'",
            )
            .bind(raw_id)
            .bind(&now_str)
            .execute(&mut *tx)
            .await?;
            if updated.rows_affected() == 1 {
                cleared.push(parse_uuid(raw_id)?);
                sqlx::query(
                    "UPDATE held_actions \
                     SET approved = 0, decided_by = 'owner:cleared', decided_at = ?2, \
                         pass_expires_at = NULL \
                     WHERE stage_id = ?1 AND approved IS NULL",
                )
                .bind(raw_id)
                .bind(&now_str)
                .execute(&mut *tx)
                .await?;
            }
        }

        tx.commit().await?;
        // A cleared action's yes is over too.
        for id in &cleared {
            self.answers.spend(*id, now);
        }
        Ok(cleared)
    }

    /// Transitions a [`StagedAction`] to a terminal status (`released`,
    /// `rejected_by_stale_state`, `rejected_by_user`, or `expired`).
    ///
    /// Only a pending action can move, so of two racing releases exactly one gets `true`.
    pub async fn update_staged_action_status(
        &self,
        stage_id: Uuid,
        new_status: StagedActionStatus,
        updated_at: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let updated_str = format_rfc3339_nanos(updated_at);
        // A closed action's yes is over too.
        self.answers.spend(stage_id, updated_at);
        let res = sqlx::query(
            "UPDATE staged_actions SET status = ?1, updated_at = ?2 \
             WHERE stage_id = ?3 AND status = 'pending'",
        )
        .bind(new_status.as_str())
        .bind(&updated_str)
        .bind(stage_id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Persists a verified [`ApprovalGrant`] lease (with its verified `auth_strength`) into
    /// `approval_grants`.
    pub async fn insert_approval_grant(
        &self,
        grant: &ApprovalGrant,
        created_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let expires_str = format_rfc3339_nanos(grant.expires_at);
        let created_str = format_rfc3339_nanos(created_at);
        let max_uses_i64 = grant.max_uses.map(i64::from);

        sqlx::query(
            r#"
            INSERT INTO approval_grants (
                grant_id, scope, namespaced_tool, task_id, target_pattern,
                max_uses, uses_remaining, auth_strength, expires_at, created_at, revoked_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)
            "#,
        )
        .bind(grant.grant_id.to_string())
        .bind(grant_scope_to_str(grant.scope))
        .bind(&grant.namespaced_tool)
        .bind(&grant.task_id)
        .bind(&grant.target_pattern)
        .bind(max_uses_i64)
        .bind(max_uses_i64)
        .bind(grant.auth_strength.as_str())
        .bind(&expires_str)
        .bind(&created_str)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    /// Lists all active (unrevoked, unexpired) [`ApprovalGrant`] leases as of `now`.
    pub async fn list_active_approval_grants(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Vec<ApprovalGrant>, StoreError> {
        let now_str = format_rfc3339_nanos(now);
        let rows = sqlx::query(
            r#"
            SELECT grant_id, scope, namespaced_tool, task_id, target_pattern,
                   max_uses, auth_strength, expires_at
            FROM approval_grants
            WHERE revoked_at IS NULL
              AND expires_at > ?1
              AND (uses_remaining IS NULL OR uses_remaining > 0)
            ORDER BY created_at DESC
            "#,
        )
        .bind(&now_str)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let grant_id_raw: String = row.try_get("grant_id")?;
            let scope_raw: String = row.try_get("scope")?;
            let auth_raw: String = row.try_get("auth_strength")?;
            let expires_raw: String = row.try_get("expires_at")?;
            let max_uses_i64: Option<i64> = row.try_get("max_uses")?;
            let max_uses = max_uses_i64
                .map(|v| {
                    u32::try_from(v).map_err(|_| {
                        StoreError::CorruptData(format!("invalid max_uses {v} in approval_grants"))
                    })
                })
                .transpose()?;
            let auth_strength: AuthStrength = auth_raw
                .parse()
                .map_err(|e: String| StoreError::CorruptData(e))?;

            out.push(ApprovalGrant {
                grant_id: parse_uuid(&grant_id_raw)?,
                scope: str_to_grant_scope(&scope_raw)?,
                namespaced_tool: row.try_get("namespaced_tool")?,
                task_id: row.try_get("task_id")?,
                target_pattern: row.try_get("target_pattern")?,
                max_uses,
                auth_strength,
                expires_at: parse_rfc3339_utc(&expires_raw)?,
            });
        }
        Ok(out)
    }
    /// Returns only the [`StagedActionStatus`] for `stage_id` without deserializing
    /// `canonical_call_json`, allowing status queries to inspect erased staged actions cleanly.
    pub async fn staged_action_status(
        &self,
        stage_id: Uuid,
    ) -> Result<Option<StagedActionStatus>, StoreError> {
        let status_raw: Option<String> =
            sqlx::query_scalar("SELECT status FROM staged_actions WHERE stage_id = ?1")
                .bind(stage_id.to_string())
                .fetch_optional(&self.pool)
                .await?;
        status_raw
            .as_deref()
            .map(|raw| raw.parse().map_err(|e: String| StoreError::CorruptData(e)))
            .transpose()
    }
}

fn decode_staged_action_row(row: &sqlx::sqlite::SqliteRow) -> Result<StagedAction, StoreError> {
    let stage_id_raw: String = row.try_get("stage_id")?;
    let call_id_raw: String = row.try_get("call_id")?;
    let canonical_call_json: String = row.try_get("canonical_call_json")?;
    if canonical_call_json == crate::erasure::ERASED_STAGED_CALL_JSON {
        return Err(StoreError::InvalidInput(format!(
            "staged action {stage_id_raw} was erased and expired"
        )));
    }
    let body_hex: String = row.try_get("body_sha256")?;
    let status_raw: String = row.try_get("status")?;
    let staged_at_raw: String = row.try_get("staged_at")?;
    let precond_raw: Option<String> = row.try_get("state_precondition_json")?;

    let canonical_call: CanonicalCall = serde_json::from_str(&canonical_call_json)?;
    let status: StagedActionStatus = status_raw
        .parse()
        .map_err(|e: String| StoreError::CorruptData(e))?;
    let state_precondition: Option<StatePrecondition> = precond_raw
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?;

    Ok(StagedAction {
        stage_id: parse_uuid(&stage_id_raw)?,
        call_id: parse_uuid(&call_id_raw)?,
        canonical_call,
        body_sha256: decode_hex32(&body_hex)?,
        status,
        staged_at: parse_rfc3339_utc(&staged_at_raw)?,
        state_precondition,
    })
}
