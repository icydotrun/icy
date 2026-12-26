//! A signed, linked receipt for each entry in the logs.
//!
//! A receipt is written in the same transaction as the entry it is about, so neither exists without
//! the other: if the receipt can't be written, the entry isn't either, and the call isn't sent.
//!
//! Receipts hold no personal details, only a salted hash of them. [`SqliteStore::erase_receipt_details`]
//! deletes the salt, and the chain still checks.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use chrono::{DateTime, SecondsFormat, Utc};
use icy_receipt::{
    ChainChecker, ChainSummary, Details, Entry, Head, Problems, Receipt, ReceiptSigner,
    VerifyingKey,
};
use icy_types::{CloudToDevice, FreezeScope, HeldActionDecision};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, Row, SqliteConnection};
use tokio::sync::Notify;
use uuid::Uuid;

use crate::shape::{Differences, Shape, insert_exactly};
use crate::{SqliteStore, StoreError};

/// Receipts read at a time while checking.
const PAGE: i64 = 1_000;

const OPENED: &str = "opened";
const ERASED: &str = "erased";

/// Signs receipts for one store.
#[derive(Clone, Debug)]
pub(crate) struct ReceiptLog {
    signer: ReceiptSigner,
    important: Arc<Notify>,
    /// Receipts written since the last [`SqliteStore::forget_written`].
    written: Arc<Mutex<Vec<Receipt>>>,
    /// The tables this version of icy makes.
    shape: Arc<Shape>,
}

/// A log whose entries get receipts.
struct Source {
    kind: &'static str,
    table: &'static str,
    /// Columns copied into the receipt, under the names used there. Never personal.
    facts: &'static [(&'static str, &'static str)],
    /// Columns only the salted hash covers, because they can hold personal details.
    details: &'static [&'static str],
}

const DECISION: Source = Source {
    kind: "decision",
    table: "audit_log",
    facts: &[
        ("tool", "namespaced_tool"),
        ("verdict", "final_verdict"),
        ("status", "decision_status"),
        ("logged_at", "created_at"),
    ],
    details: &[
        "session_id",
        "agent_id",
        "task_id",
        "canonical_args_sha256",
        "ring0_verdict",
        "pdp_verdict",
        "jev_probs_json",
        "second_judge_verdict",
        "taint_trust",
        "taint_sens",
        "tainted_sources_json",
        "latency_ms",
        "approved_by",
        "sealed_handles_count",
        "canary_tripped_json",
    ],
};

const SENT: Source = Source {
    kind: "sent",
    table: "call_outcomes",
    // The empty columns too, or a result could be written into them.
    facts: &[
        ("phase", "phase"),
        ("policy", "policy_sha256"),
        ("outcome", "outcome"),
        ("detail", "detail"),
        ("logged_at", "created_at"),
    ],
    details: &[],
};

const RESULT: Source = Source {
    kind: "result",
    table: "call_outcomes",
    facts: &[
        ("phase", "phase"),
        ("policy", "policy_sha256"),
        ("outcome", "outcome"),
        ("logged_at", "created_at"),
    ],
    details: &["detail"],
};

const SOURCES: [&Source; 3] = [&DECISION, &SENT, &RESULT];
const TABLES: [&str; 2] = ["audit_log", "call_outcomes"];

/// The part of a log entry its receipt covers.
struct Covered {
    call_id: String,
    facts: BTreeMap<String, Value>,
    details: Option<String>,
}

impl Source {
    async fn read(
        &self,
        conn: &mut SqliteConnection,
        id: i64,
    ) -> Result<Option<Covered>, StoreError> {
        let columns: Vec<String> = self
            .facts
            .iter()
            .map(|(_, column)| *column)
            .chain(self.details.iter().copied())
            .map(|column| format!("CAST({column} AS TEXT) AS {column}"))
            .collect();
        let sql = format!(
            "SELECT call_id, {} FROM {} WHERE id = ?1",
            columns.join(", "),
            self.table
        );
        // Built from the constants above only.
        let Some(row) = sqlx::query(AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(conn)
            .await?
        else {
            return Ok(None);
        };
        let text = |column: &str| row.try_get::<Option<String>, _>(column);
        let mut facts = BTreeMap::from([("log_id".to_owned(), json!(id))]);
        for (name, column) in self.facts {
            facts.insert((*name).to_owned(), json!(text(column)?));
        }
        let mut details = BTreeMap::new();
        for column in self.details {
            details.insert(*column, text(column)?);
        }
        Ok(Some(Covered {
            call_id: row.try_get("call_id")?,
            facts,
            details: (!details.is_empty())
                .then(|| serde_json::to_string(&details))
                .transpose()?,
        }))
    }
}

/// What `icy audit verify` found.
#[derive(Clone, Debug, Serialize)]
pub struct ReceiptReport {
    /// How far the chain reaches.
    #[serde(flatten)]
    pub chain: ChainSummary,
    /// Receipts of each kind.
    pub kinds: BTreeMap<String, u64>,
    /// Log entries from before the first receipt. Nothing can be said about them.
    pub entries_before_receipts: i64,
    /// Receipts whose details were erased, and say so.
    pub erased: u64,
    /// Calls that were sent and have no result. icy stopped, or they are still running.
    pub without_result: u64,
    /// What is wrong.
    pub problems: Problems,
}

fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

async fn newest_receipt(conn: &mut SqliteConnection) -> Result<Option<Receipt>, StoreError> {
    sqlx::query("SELECT body, hash, sig FROM receipts ORDER BY seq DESC LIMIT 1")
        .fetch_optional(conn)
        .await?
        .map(|row| to_receipt(&row))
        .transpose()
}

async fn last_receipt(conn: &mut SqliteConnection) -> Result<Option<Head>, StoreError> {
    let Some(receipt) = newest_receipt(conn).await? else {
        return Ok(None);
    };
    let body = receipt.read().map_err(|err| {
        StoreError::CorruptData(format!(
            "{err}. The last receipt was damaged or changed; run icy audit verify"
        ))
    })?;
    Ok(Some(Head {
        chain: body.chain,
        seq: body.seq,
        hash: receipt.hash,
    }))
}

/// `None` for something that isn't what icy stores there, such as a damaged page or a table of
/// another shape. A file that is busy or can't be read now stays an error, to try again.
fn readable<T>(result: Result<T, StoreError>) -> Result<Option<T>, StoreError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(StoreError::Sqlx(sqlx::Error::ColumnDecode { .. } | sqlx::Error::Decode(_))) => {
            Ok(None)
        }
        Err(StoreError::Sqlx(sqlx::Error::Database(err))) => {
            // SQLite's plain codes: error, corrupt, mismatch and not a database.
            let code = err.code().and_then(|code| code.parse::<i64>().ok());
            match code.map(|code| code & 0xff) {
                Some(1 | 11 | 20 | 26) => Ok(None),
                _ => Err(StoreError::Sqlx(sqlx::Error::Database(err))),
            }
        }
        Err(err) => Err(err),
    }
}

fn to_receipt(row: &sqlx::sqlite::SqliteRow) -> Result<Receipt, StoreError> {
    Ok(Receipt {
        body: row.try_get("body")?,
        hash: row.try_get("hash")?,
        sig: row.try_get("sig")?,
    })
}

/// Fields of a kept answer or freeze that can name a person, or something named after one.
const NAME_FIELDS: [&str; 6] = [
    "decided_by",
    "agent_id",
    "session_id",
    "device_id",
    "task_id",
    "target_pattern",
];

/// Collects the name fields in `value` that are one of `names`, which are in lower case.
fn find_names(value: &Value, names: &[String], found: &mut Vec<(String, String)>) {
    match value {
        Value::Object(fields) => {
            for (field, value) in fields {
                match value {
                    Value::String(text) if NAME_FIELDS.contains(&field.as_str()) => {
                        if names.contains(&text.trim().to_lowercase()) {
                            found.push((field.clone(), text.clone()));
                        }
                    }
                    _ => find_names(value, names, found),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| find_names(item, names, found)),
        _ => {}
    }
}

/// A receipt whose details can be erased.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ErasableReceipt {
    /// Its number.
    pub seq: u64,
    /// What kind of event it is about.
    pub kind: String,
    /// When it was written.
    pub at: String,
    /// The call it was found by, if any.
    pub call_id: Option<Uuid>,
    /// The fields and texts it was found by.
    pub names: Vec<(String, String)>,
}

/// How a log goes on from a receipt.
#[derive(Clone, Debug)]
pub struct Followed {
    /// Whether signed, linked receipts lead from that receipt to the end of the log.
    pub whole: bool,
    /// The receipt at the end, if a trusted key signed it.
    pub newest: Option<Receipt>,
}

/// Rows in `table` up to its newest one, and that one's id.
async fn extent(conn: &mut SqliteConnection, table: &str) -> Result<(i64, i64), StoreError> {
    let sql = format!("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM {table} NOT INDEXED");
    Ok(sqlx::query_as(AssertSqlSafe(sql)).fetch_one(conn).await?)
}

impl SqliteStore {
    /// Writes receipts from now on, signed by `signer`, starting with one that says icy opened the
    /// log and whether it was `frozen`. Entries that exist already stay without a receipt.
    pub async fn with_receipts(
        mut self,
        signer: ReceiptSigner,
        frozen: bool,
    ) -> Result<Self, StoreError> {
        self.receipts = Some(ReceiptLog {
            signer,
            shape: Arc::new(Shape::expected().await?),
            important: Arc::new(Notify::new()),
            written: Arc::default(),
        });
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        for missing in self.check_shape(&mut tx).await?.missing {
            tracing::error!("{missing}");
        }
        let mut facts = BTreeMap::from([
            ("frozen".to_owned(), json!(frozen)),
            ("icy".to_owned(), json!(env!("CARGO_PKG_VERSION"))),
        ]);
        if last_receipt(&mut tx).await?.is_none() {
            for table in TABLES {
                let (rows, last) = extent(&mut tx, table).await?;
                facts.insert(format!("{table}_rows_before"), json!(rows));
                facts.insert(format!("{table}_last_before"), json!(last));
            }
        }
        let receipt = self
            .write_receipt(&mut tx, OPENED, None, facts, None, None)
            .await?;
        tx.commit().await?;
        self.receipt_written(receipt, false);
        Ok(self)
    }

    /// Signs receipts with `signer` for one change made while icy is off. Unlike
    /// [`Self::with_receipts`], it doesn't say that icy opened the log.
    pub async fn with_signer(mut self, signer: ReceiptSigner) -> Result<Self, StoreError> {
        self.receipts = Some(ReceiptLog {
            signer,
            shape: Arc::new(Shape::expected().await?),
            important: Arc::new(Notify::new()),
            written: Arc::default(),
        });
        Ok(self)
    }

    /// The newest receipt, to copy somewhere else.
    pub async fn last_receipt(&self) -> Result<Option<Head>, StoreError> {
        last_receipt(&mut *self.pool.acquire().await?).await
    }

    /// The newest receipt itself, signature included.
    pub async fn newest_receipt(&self) -> Result<Option<Receipt>, StoreError> {
        newest_receipt(&mut *self.pool.acquire().await?).await
    }

    /// Whether receipt `seq` is in the log with this `hash`. Doesn't check what it says.
    pub async fn has_receipt(&self, seq: u64, hash: &str) -> Result<bool, StoreError> {
        let found: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM receipts WHERE seq = ?1 AND hash = ?2")
                .bind(seq.cast_signed())
                .bind(hash)
                .fetch_one(&self.pool)
                .await?;
        Ok(found > 0)
    }

    /// Checks every receipt from `from` to the end of the log: content, signature and link.
    pub async fn follow_receipts(
        &self,
        from: Option<&Receipt>,
        trusted: &[VerifyingKey],
    ) -> Result<Followed, StoreError> {
        // One view of the database, so nothing can change halfway through.
        let mut tx = self.pool.begin().await?;
        let end = async {
            let end = newest_receipt(&mut tx).await?;
            Ok::<_, StoreError>(end.filter(|end| end.verified_by(trusted).is_some()))
        };
        let end = readable(end.await)?.flatten();
        let Some(from) = from else {
            return Ok(Followed {
                whole: true,
                newest: end,
            });
        };
        let broken = Followed {
            whole: false,
            newest: end,
        };
        let Some(mut last) = from.verified_by(trusted) else {
            return Ok(broken);
        };
        let mut newest = from.clone();
        let mut after = last.seq.cast_signed() - 1;
        let mut met = false;
        loop {
            let rows = sqlx::query(
                "SELECT seq, body, hash, sig FROM receipts WHERE seq > ?1 ORDER BY seq LIMIT ?2",
            )
            .bind(after)
            .bind(PAGE)
            .fetch_all(&mut *tx)
            .await;
            let Some(rows) = readable(rows.map_err(StoreError::from))? else {
                return Ok(broken);
            };
            if rows.is_empty() {
                return Ok(if met {
                    Followed {
                        whole: true,
                        newest: Some(newest),
                    }
                } else {
                    broken
                });
            }
            for row in &rows {
                let Some(receipt) = readable(to_receipt(row))? else {
                    return Ok(broken);
                };
                let Some(body) = receipt.verified_by(trusted) else {
                    return Ok(broken);
                };
                let follows = if met {
                    body.chain == last.chain && body.seq == last.seq + 1 && body.prev == newest.hash
                } else {
                    receipt == *from
                };
                after = row.try_get("seq")?;
                if !follows || after.cast_unsigned() != body.seq {
                    return Ok(broken);
                }
                (met, last, newest) = (true, body, receipt);
            }
        }
    }

    /// Writes a whole copy of the database to a new file at `path`, also while icy uses it.
    /// Copying `icy.db` alone would miss the entries that are still in `icy.db-wal`.
    pub async fn copy_to(&self, path: &Path) -> Result<(), StoreError> {
        let path = path
            .to_str()
            .ok_or_else(|| StoreError::InvalidInput("the path isn't valid UTF-8".to_owned()))?;
        sqlx::query("VACUUM INTO ?1")
            .bind(path)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Waits until someone answers or freezes something, which is worth copying at once. Returns
    /// never if receipts are off.
    pub async fn important_receipt(&self) {
        match &self.receipts {
            Some(log) => log.important.notified().await,
            None => std::future::pending().await,
        }
    }

    /// Call after the transaction that wrote a receipt has committed.
    pub(crate) fn receipt_written(&self, receipt: Option<Receipt>, important: bool) {
        let Some(log) = &self.receipts else { return };
        let mut written = log.written.lock().unwrap_or_else(PoisonError::into_inner);
        written.extend(receipt);
        drop(written);
        if important {
            log.important.notify_one();
        }
    }

    /// Receipts this process wrote since [`Self::forget_written`], in no exact order. The log
    /// should still have every one of them.
    #[must_use]
    pub fn written_receipts(&self) -> Vec<Receipt> {
        self.receipts.as_ref().map_or_else(Vec::new, |log| {
            let written = log.written.lock().unwrap_or_else(PoisonError::into_inner);
            written.clone()
        })
    }

    /// Drops the first `count` of [`Self::written_receipts`], once they are noted elsewhere.
    pub fn forget_written(&self, count: usize) {
        if let Some(log) = &self.receipts {
            let mut written = log.written.lock().unwrap_or_else(PoisonError::into_inner);
            let count = count.min(written.len());
            written.drain(..count);
        }
    }

    /// Whether the log has exactly this receipt.
    pub async fn holds_receipt(&self, receipt: &Receipt) -> Result<bool, StoreError> {
        let Ok(body) = receipt.read() else {
            return Ok(false);
        };
        let found = sqlx::query("SELECT body, hash, sig FROM receipts WHERE seq = ?1")
            .bind(body.seq.cast_signed())
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::from)
            .and_then(|row| row.map(|row| to_receipt(&row)).transpose());
        Ok(readable(found)?.flatten().as_ref() == Some(receipt))
    }

    /// Refuses a database whose tables could drop or change what icy writes.
    async fn check_shape(&self, conn: &mut SqliteConnection) -> Result<Differences, StoreError> {
        let Some(log) = &self.receipts else {
            return Ok(Differences::default());
        };
        let differences = log.shape.differences(&Shape::read(conn).await?);
        differences.refuse_changed()?;
        Ok(differences)
    }

    /// Adds a receipt inside the caller's transaction, which must already hold the write lock.
    /// `covered` is hashed with a salt; `kept` is stored beside the salt.
    async fn write_receipt(
        &self,
        conn: &mut SqliteConnection,
        kind: &str,
        call_id: Option<Uuid>,
        facts: BTreeMap<String, Value>,
        covered: Option<&str>,
        kept: Option<&str>,
    ) -> Result<Option<Receipt>, StoreError> {
        let Some(log) = &self.receipts else {
            return Ok(None);
        };
        // The tables could have changed since icy started.
        self.check_shape(conn).await?;
        let last = last_receipt(conn).await?;
        let salted = covered.map(|text| (Details::new(), text));
        let entry = Entry {
            kind: kind.to_owned(),
            call_id,
            facts,
            details: salted.as_ref().map(|(salt, text)| salt.commitment(text)),
        };
        let (receipt, head) = log
            .signer
            .sign(last.as_ref(), now(), entry)
            .map_err(|err| StoreError::InvalidInput(err.to_string()))?;
        let row = [
            ("seq", head.seq.cast_signed().into()),
            ("call_id", call_id.map(|id| id.to_string()).into()),
            ("body", receipt.body.as_str().into()),
            ("hash", receipt.hash.as_str().into()),
            ("sig", receipt.sig.as_str().into()),
        ];
        insert_exactly(conn, "receipts", "seq", &row).await?;
        if let Some((salt, _)) = salted {
            let row = [
                ("seq", head.seq.cast_signed().into()),
                ("salt", salt.to_hex().into()),
                ("content", kept.into()),
            ];
            insert_exactly(conn, "receipt_details", "seq", &row).await?;
        }
        Ok(Some(receipt))
    }

    async fn receipt_for(
        &self,
        conn: &mut SqliteConnection,
        source: &Source,
        id: i64,
    ) -> Result<Option<Receipt>, StoreError> {
        if self.receipts.is_none() {
            return Ok(None);
        }
        let covered = source.read(conn, id).await?.ok_or_else(|| {
            StoreError::CorruptData(format!("{} has no entry {id}", source.table))
        })?;
        let call_id = crate::codec::parse_uuid(&covered.call_id)?;
        self.write_receipt(
            conn,
            source.kind,
            Some(call_id),
            covered.facts,
            covered.details.as_deref(),
            None,
        )
        .await
    }

    pub(crate) async fn receipt_for_decision(
        &self,
        conn: &mut SqliteConnection,
        id: i64,
    ) -> Result<Option<Receipt>, StoreError> {
        self.receipt_for(conn, &DECISION, id).await
    }

    pub(crate) async fn receipt_for_sent(
        &self,
        conn: &mut SqliteConnection,
        id: i64,
    ) -> Result<Option<Receipt>, StoreError> {
        self.receipt_for(conn, &SENT, id).await
    }

    pub(crate) async fn receipt_for_result(
        &self,
        conn: &mut SqliteConnection,
        id: i64,
    ) -> Result<Option<Receipt>, StoreError> {
        self.receipt_for(conn, &RESULT, id).await
    }

    /// Keeps the owner's signed answer to a held action, signature included.
    pub(crate) async fn receipt_for_held_answer(
        &self,
        conn: &mut SqliteConnection,
        decision: &HeldActionDecision,
    ) -> Result<Option<Receipt>, StoreError> {
        let facts = BTreeMap::from([
            ("approved".to_owned(), json!(decision.approved)),
            ("held_action".to_owned(), json!(decision.stage_id)),
        ]);
        let signed = serde_json::to_string(decision)?;
        self.write_receipt(
            conn,
            "held_answer",
            None,
            facts,
            Some(&signed),
            Some(&signed),
        )
        .await
    }

    /// Keeps a signed answer that icy checked and accepted, signature included.
    pub async fn record_signed_answer(&self, frame: &CloudToDevice) -> Result<(), StoreError> {
        let CloudToDevice::ApprovalDecision {
            call_id, verdict, ..
        } = frame
        else {
            return Err(StoreError::InvalidInput("not an answer".to_owned()));
        };
        let facts = BTreeMap::from([("verdict".to_owned(), serde_json::to_value(verdict)?)]);
        let signed = serde_json::to_string(frame)?;
        self.write_event("answer", Some(*call_id), facts, &signed)
            .await
    }

    /// Records a freeze that started or ended.
    pub async fn record_freeze(
        &self,
        scope: &FreezeScope,
        active: bool,
        source: &str,
        issued_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let kind = match scope {
            FreezeScope::Global => "global",
            FreezeScope::Device { .. } => "device",
            FreezeScope::Agent { .. } => "agent",
            FreezeScope::Session { .. } => "session",
        };
        let facts = BTreeMap::from([
            ("frozen".to_owned(), json!(active)),
            ("scope".to_owned(), json!(kind)),
            ("source".to_owned(), json!(source)),
        ]);
        let details = serde_json::to_string(&json!({"issued_at": issued_at, "scope": scope}))?;
        self.write_event("freeze", None, facts, &details).await
    }

    /// The latest change of each scope in the log: when it was, and whether it started a freeze.
    ///
    /// Someone else may be able to write the log, so this can add a freeze but never show that one
    /// ended. Skips entries that were erased or can't be read.
    pub async fn logged_freezes(
        &self,
    ) -> Result<Vec<(FreezeScope, bool, DateTime<Utc>)>, StoreError> {
        #[derive(Deserialize)]
        struct Details {
            issued_at: DateTime<Utc>,
            scope: FreezeScope,
        }
        let mut latest: Vec<(FreezeScope, bool, DateTime<Utc>)> = Vec::new();
        let mut after = i64::MIN;
        loop {
            let rows = sqlx::query(
                "SELECT r.seq, r.body, d.content FROM receipt_details d \
                 JOIN receipts r ON r.seq = d.seq \
                 WHERE d.seq > ?1 AND d.content IS NOT NULL ORDER BY d.seq LIMIT ?2",
            )
            .bind(after)
            .bind(PAGE)
            .fetch_all(&self.pool)
            .await?;
            let Some(last) = rows.last() else {
                return Ok(latest);
            };
            after = last.try_get("seq")?;
            for row in &rows {
                let (Ok(body), Ok(content)) = (
                    row.try_get::<String, _>("body"),
                    row.try_get::<String, _>("content"),
                ) else {
                    continue;
                };
                let Ok(body) = serde_json::from_str::<Value>(&body) else {
                    continue;
                };
                if body["kind"] != "freeze" {
                    continue;
                }
                let (Some(frozen), Ok(change)) = (
                    body["facts"]["frozen"].as_bool(),
                    serde_json::from_str::<Details>(&content),
                ) else {
                    continue;
                };
                latest.retain(|(scope, ..)| *scope != change.scope);
                latest.push((change.scope, frozen, change.issued_at));
            }
        }
    }

    async fn write_event(
        &self,
        kind: &str,
        call_id: Option<Uuid>,
        facts: BTreeMap<String, Value>,
        details: &str,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let receipt = self
            .write_receipt(&mut tx, kind, call_id, facts, Some(details), Some(details))
            .await?;
        tx.commit().await?;
        self.receipt_written(receipt, true);
        Ok(())
    }

    /// Finds receipts with details left to erase: those about `call_ids`, and answers and freezes
    /// that name one of `names`.
    ///
    /// Freezes and late answers aren't filed under a call, so only `names` finds them. A name must
    /// be the whole text of a name field, in any letter case: "ana" doesn't find "diana". Show the
    /// result to someone before erasing, because erasing can't be undone.
    pub async fn erasable_receipts(
        &self,
        call_ids: &[Uuid],
        names: &[&str],
    ) -> Result<Vec<ErasableReceipt>, StoreError> {
        let names: Vec<String> = names
            .iter()
            .map(|name| name.trim().to_lowercase())
            .collect();
        if names.iter().any(String::is_empty) {
            return Err(StoreError::InvalidInput(
                "a name to find is empty".to_owned(),
            ));
        }
        let calls: HashSet<&Uuid> = call_ids.iter().collect();
        let mut found = Vec::new();
        let mut after = i64::MIN;
        loop {
            let rows = sqlx::query(
                "SELECT r.seq, r.body, r.hash, r.sig, d.content FROM receipt_details d \
                 JOIN receipts r ON r.seq = d.seq WHERE r.seq > ?1 ORDER BY r.seq LIMIT ?2",
            )
            .bind(after)
            .bind(PAGE)
            .fetch_all(&self.pool)
            .await?;
            let Some(last) = rows.last() else { break };
            after = last.try_get("seq")?;
            for row in &rows {
                let body = to_receipt(row)?
                    .read()
                    .map_err(|err| StoreError::CorruptData(err.to_string()))?;
                let mut named = Vec::new();
                if let Some(content) = row.try_get::<Option<String>, _>("content")? {
                    find_names(&serde_json::from_str(&content)?, &names, &mut named);
                }
                let call_id = body.call_id.filter(|id| calls.contains(id));
                if call_id.is_some() || !named.is_empty() {
                    found.push(ErasableReceipt {
                        seq: body.seq,
                        kind: body.kind,
                        at: body.at,
                        call_id,
                        names: named,
                    });
                }
            }
        }
        Ok(found)
    }

    /// Erases the details of the receipts numbered `seqs`, found with [`Self::erasable_receipts`],
    /// and adds one that says so without naming anyone. Returns how many were erased.
    ///
    /// This covers receipts only. Mask or delete the log entries themselves first: until then the
    /// person is still in the log, and afterwards an edit to them can't be told from the erasure.
    /// Backups keep what they had.
    pub async fn erase_receipt_details(&self, seqs: &[u64]) -> Result<u64, StoreError> {
        if self.receipts.is_none() {
            return Err(StoreError::InvalidInput(
                "details can only be erased where receipts are signed".to_owned(),
            ));
        }
        let mut conn = self.pool.acquire().await?;
        // Overwrite the salts on disk. Without this, SQLite only marks their space as free.
        let before: i64 = sqlx::query_scalar("PRAGMA secure_delete")
            .fetch_one(&mut *conn)
            .await?;
        sqlx::query("PRAGMA secure_delete = ON")
            .execute(&mut *conn)
            .await?;
        let erased = self.erase_in(&mut conn, seqs).await;
        if before == 0 {
            sqlx::query("PRAGMA secure_delete = OFF")
                .execute(&mut *conn)
                .await?;
        }
        let erased = erased?;
        // The write-ahead log still has the old pages.
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&mut *conn)
            .await?;
        Ok(erased)
    }

    async fn erase_in(&self, conn: &mut SqliteConnection, seqs: &[u64]) -> Result<u64, StoreError> {
        use sqlx::Connection;
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        let mut erased = BTreeSet::new();
        for seq in seqs {
            let done = sqlx::query("DELETE FROM receipt_details WHERE seq = ?1")
                .bind(seq.cast_signed())
                .execute(&mut *tx)
                .await?;
            if done.rows_affected() > 0 {
                erased.insert(*seq);
            }
        }
        let erased: Vec<u64> = erased.into_iter().collect();
        let receipt = self.record_erased_receipts(&mut tx, &erased).await?;
        tx.commit().await?;
        self.receipt_written(receipt, false);
        Ok(erased.len() as u64)
    }

    /// Writes the receipt that says the details of `erased` were deleted, unless there are none.
    pub(crate) async fn record_erased_receipts(
        &self,
        conn: &mut SqliteConnection,
        erased: &[u64],
    ) -> Result<Option<Receipt>, StoreError> {
        if erased.is_empty() {
            return Ok(None);
        }
        if self.receipts.is_none() {
            // Without that receipt, the log would look tampered with.
            return Err(StoreError::InvalidInput(
                "details can only be erased where receipts are signed".to_owned(),
            ));
        }
        let facts = BTreeMap::from([("receipts".to_owned(), json!(erased))]);
        self.write_receipt(conn, ERASED, None, facts, None, None)
            .await
    }

    /// Checks every receipt, and every log entry against its receipt.
    ///
    /// `trusted` are the keys that may have signed. `copied` are heads kept outside this computer;
    /// without them, a log cut short or rewritten by someone with the key looks whole. `known` names
    /// earlier logs the owner replaced on purpose.
    pub async fn check_receipts(
        &self,
        trusted: Vec<VerifyingKey>,
        copied: Vec<Head>,
        known: &[Uuid],
    ) -> Result<ReceiptReport, StoreError> {
        // One view of the database, so a running icy can't add an entry halfway through.
        let mut tx = self.pool.begin().await?;
        let shape = Shape::read(&mut tx).await?;
        if !shape.has_table("receipts") {
            // Fails with SQLite's own "no such table", which callers tell apart.
            newest_receipt(&mut tx).await?;
        }
        let differences = Shape::expected().await?.differences(&shape);
        let mut problems = Problems::default();
        let changed = differences.changed.clone();
        for difference in differences.changed.into_iter().chain(differences.missing) {
            problems.add(difference);
        }
        let checked = async {
            // An index that doesn't match its table can hide entries from a search.
            let damage: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check(5)")
                .fetch_all(&mut *tx)
                .await?;
            for damage in damage.iter().filter(|line| *line != "ok") {
                problems.add(format!("SQLite finds the database damaged: {damage}"));
            }
            check_entries(&mut tx, trusted, copied, known, problems).await
        };
        checked.await.map_err(|err| {
            // Reading a table of another shape can fail. Say why.
            if changed.is_empty() {
                return err;
            }
            StoreError::CorruptData(format!("{} ({err})", changed.join(" ")))
        })
    }
}

async fn check_entries(
    tx: &mut SqliteConnection,
    trusted: Vec<VerifyingKey>,
    copied: Vec<Head>,
    known: &[Uuid],
    mut problems: Problems,
) -> Result<ReceiptReport, StoreError> {
    let mut checker = ChainChecker::new(trusted, copied);
    let mut kinds: BTreeMap<String, u64> = BTreeMap::new();
    let mut before: BTreeMap<&str, (i64, i64)> = BTreeMap::new();
    let mut covered: BTreeMap<&str, HashSet<i64>> = TABLES
        .iter()
        .map(|table| (*table, HashSet::new()))
        .collect();
    let (mut gone, mut declared) = (BTreeSet::new(), BTreeSet::new());
    let mut unfinished = HashSet::new();

    let mut after = i64::MIN;
    loop {
        let rows = sqlx::query(
            "SELECT r.seq, r.call_id, r.body, r.hash, r.sig, d.salt, d.content \
                 FROM receipts r LEFT JOIN receipt_details d ON d.seq = r.seq \
                 WHERE r.seq > ?1 ORDER BY r.seq LIMIT ?2",
        )
        .bind(after)
        .bind(PAGE)
        .fetch_all(&mut *tx)
        .await?;
        let Some(last) = rows.last() else { break };
        after = last.try_get("seq")?;

        for row in &rows {
            let first = kinds.is_empty();
            let Some(body) = checker.next(&to_receipt(row)?, &mut problems) else {
                continue;
            };
            let seq = body.seq;
            *kinds.entry(body.kind.clone()).or_default() += 1;

            let named: Option<String> = row.try_get("call_id")?;
            if named != body.call_id.map(|id| id.to_string())
                || row.try_get::<i64, _>("seq")?.cast_unsigned() != seq
            {
                problems.add(format!("Receipt {seq} is filed under the wrong call."));
            }
            if first {
                if body.kind != OPENED {
                    problems.add(format!("Receipt {seq} isn't the start of a log."));
                }
                for table in TABLES {
                    let number = |name: &str| {
                        let value = body.facts.get(&format!("{table}_{name}_before"));
                        value.and_then(Value::as_i64).unwrap_or(0)
                    };
                    before.insert(table, (number("rows"), number("last")));
                }
            }
            if body.kind == ERASED {
                let seqs = body.facts.get("receipts").and_then(Value::as_array);
                declared.extend(seqs.into_iter().flatten().filter_map(Value::as_u64));
            }

            let salt: Option<String> = row.try_get("salt")?;
            let mut content: Option<String> = row.try_get("content")?;
            if body.details.is_some() && salt.is_none() {
                gone.insert(seq);
            }
            if let Some(source) = SOURCES.iter().find(|source| source.kind == body.kind) {
                let id = body.facts.get("log_id").and_then(Value::as_i64);
                let id = id.unwrap_or_default();
                covered.entry(source.table).or_default().insert(id);
                let Some(entry) = source.read(tx, id).await? else {
                    problems.add(format!(
                        "Receipt {seq}: its entry, number {id} in {}, was removed.",
                        source.table
                    ));
                    continue;
                };
                if entry.facts != body.facts || Some(entry.call_id) != named {
                    problems.add(format!(
                        "Receipt {seq}: its entry, number {id} in {}, was changed.",
                        source.table
                    ));
                    continue;
                }
                content = entry.details;
            }
            if let Some(call_id) = body.call_id {
                match body.kind.as_str() {
                    "sent" => drop(unfinished.insert(call_id)),
                    "result" => drop(unfinished.remove(&call_id)),
                    _ => {}
                }
            }

            let Some(commitment) = &body.details else {
                continue;
            };
            match (salt.as_deref().map(Details::from_hex), content) {
                (None, _) => {}
                (Some(Some(salt)), Some(text)) if salt.commitment(&text) == *commitment => {}
                _ => problems.add(format!(
                    "Receipt {seq}: the details it is about were changed."
                )),
            }
        }
    }

    for seq in gone.difference(&declared) {
        problems.add(format!(
            "Receipt {seq}: its details are gone, and no receipt says they were erased."
        ));
    }
    for seq in declared.difference(&gone) {
        problems.add(format!(
            "Receipt {seq}: its details were erased, but they are back. Was a backup restored?"
        ));
    }

    let mut entries_before_receipts = 0;
    if !before.is_empty() {
        for table in TABLES {
            let (rows, last) = before[table];
            entries_before_receipts += rows;
            let sql = format!("SELECT id FROM {table} ORDER BY id");
            let ids: Vec<i64> = sqlx::query_scalar(AssertSqlSafe(sql))
                .fetch_all(&mut *tx)
                .await?;
            let old = ids.iter().filter(|id| **id <= last).count();
            if i64::try_from(old).unwrap_or(i64::MAX) != rows {
                problems.add(format!(
                    "{table} had {rows} entries before receipts began, and now has {old}."
                ));
            }
            for id in ids.iter().filter(|id| **id > last) {
                if !covered[table].contains(id) {
                    problems.add(format!("Entry {id} in {table} has no receipt."));
                }
            }
        }
    }

    let chain = checker.finish(known, &mut problems);
    Ok(ReceiptReport {
        chain,
        kinds,
        entries_before_receipts,
        erased: gone.intersection(&declared).count() as u64,
        without_result: unfinished.len() as u64,
        problems,
    })
}
