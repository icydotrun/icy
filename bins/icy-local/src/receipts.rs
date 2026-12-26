//! Signed receipts in a running icy, their copy outside this computer, and `icy audit verify`.
//!
//! The store writes a receipt with each log entry. This module adds the ones for freezes and signed
//! answers, and copies the newest receipt's number and hash to a private GitHub repository. Each
//! copy is a new, empty-handed file: its name holds all there is to know.
//!
//! It also notes the newest receipt in `~/.icy` ([`crate::receipt_record`]).
//!
//! A failed copy never stops a call. It is logged, tried again, and `icy audit verify` shows how far
//! the copy reaches.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use chrono::Utc;
use clap::Subcommand;
use icy_config::{ReceiptsConfig, parse_config};
use icy_receipt::{Head, ReceiptSigner, VerifyingKey};
use icy_store_sqlite::{ReceiptReport, SqliteStore, StoreError};
use icy_types::{CloudToDevice, FreezeScope};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tokio::sync::broadcast::error::RecvError;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::error::{LocalError, LocalResult};
use crate::freeze::{FreezeLatch, FreezeSource};
use crate::keys::{
    DEVICE_META_FILENAME, DeviceIdentityMetadata, DeviceKeyPair, create_private_dir,
    default_icy_home_dir, parse_verifying_key_hex,
};
use crate::receipt_record::{self, AcceptedRestore, ReceiptRecord};

const GITHUB_API: &str = "https://api.github.com";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// Name of the log in a folder made by `icy audit copy`.
const COPIED_LOG: &str = "icy.db";
/// Time between notes in `~/.icy`.
const NOTE_INTERVAL: Duration = Duration::from_secs(5);
/// Wait after an answer or a freeze, so several at once make one copy.
const SETTLE: Duration = Duration::from_secs(5);
/// Exit code when the log is whole but its copy couldn't be read.
const EXIT_COPY_UNREAD: i32 = 2;

/// Exit code when nothing is wrong except a loss that someone accepted.
const EXIT_ACCEPTED_LOSS: i32 = 3;

/// Subcommands under `icy audit`.
#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Check every receipt, every log entry against its receipt, and the copy outside this
    /// computer. Changes nothing. Exits with 1 if something is wrong, 2 if the
    /// outside copy couldn't be read, and 3 if someone accepted that the log lost receipts.
    Verify {
        /// Path to the local SQLite database.
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Path to `icy.toml`, to find the outside copy.
        #[arg(long, default_value = "icy.toml")]
        config: PathBuf,
        /// Directory that holds this device's public key, if `icy up` used `--key-dir`.
        #[arg(long)]
        key_dir: Option<PathBuf>,
        /// Another public key (hex) to accept, such as this computer's earlier one.
        #[arg(long)]
        trust_key: Vec<String>,
        /// An earlier log that you deleted or replaced yourself.
        #[arg(long)]
        earlier_log: Vec<Uuid>,
        /// A restore you accepted, by its ID, to accept it for the outside copy and the exit code too.
        #[arg(long)]
        accepted_restore: Vec<String>,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Accept that the log lost receipts, because you put back a backup, or deleted or replaced
    /// `icy.db` yourself. Signs a record that `verify` goes on showing. Without `--yes`, only lists
    /// what is lost.
    AcceptRestore {
        /// Path to the local SQLite database.
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Directory that holds this device's key, if `icy up` used `--key-dir`.
        #[arg(long)]
        key_dir: Option<PathBuf>,
        /// Accept it.
        #[arg(long)]
        yes: bool,
    },
    /// Copy the log to a new folder, with what another computer needs to check it. Works while icy
    /// runs. The private key isn't copied.
    Copy {
        /// Folder to make.
        to: PathBuf,
        /// Path to the local SQLite database.
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Directory that holds this device's public key, if `icy up` used `--key-dir`.
        #[arg(long)]
        key_dir: Option<PathBuf>,
    },
}

// ---- While icy runs ----

/// Background work for receipts. Stops when dropped.
#[derive(Debug)]
pub struct ReceiptTasks {
    tasks: Vec<JoinHandle<()>>,
    store: SqliteStore,
    record: Arc<Mutex<ReceiptRecord>>,
    key: VerifyingKey,
    copy: Option<Arc<GitHubCopy>>,
}

impl Drop for ReceiptTasks {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl ReceiptTasks {
    /// Notes and copies the last receipt before icy stops.
    pub async fn finish(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
        if let Err(err) = self.record.lock().await.save(&self.store, &self.key).await {
            tracing::error!(error = %err, "the last receipt was not noted");
        }
        if let Some(copy) = self.copy.take() {
            copy.copy_newest(&self.store, &mut None).await;
        }
    }
}

/// Starts signing receipts with the device key. Fails if the first can't be written or noted, or if a
/// copy is set up without its token: icy shouldn't look protected when it isn't.
pub(crate) async fn start(
    store: SqliteStore,
    device: &DeviceKeyPair,
    freezes: &Arc<FreezeLatch>,
    config: Option<&ReceiptsConfig>,
    mut record: ReceiptRecord,
) -> LocalResult<(SqliteStore, ReceiptTasks)> {
    let copy = config
        .map(|config| GitHubCopy::from_config(config, device.public_key_hex()))
        .transpose()?
        .map(Arc::new);
    let mut changes = freezes.subscribe();
    let logged = store.logged_freezes().await?;
    for entry in freezes.restore(&logged, device.device_id())? {
        tracing::error!(
            scope = ?entry.scope,
            since = %entry.issued_at,
            "icy starts FROZEN: the log says this freeze never ended, but the saved freezes in {} \
             don't have it. To end it, run icy unfreeze while icy is running",
            freezes.state_file().unwrap_or(Path::new("memory")).display()
        );
    }
    let frozen = freezes.check(device.device_id(), "", "").is_some();
    let store = store
        .with_receipts(ReceiptSigner::new(device.signing_key().clone()), frozen)
        .await?;
    let key = device.verifying_key();
    if record.save(&store, &key).await? > 0 {
        tracing::error!(
            "the log has lost receipts that icy signed. Someone changed it, or put back an older \
             file. Run icy audit verify"
        );
    }
    // Freezes that started or ended while icy was off aren't in the log yet.
    let now_frozen = freezes.active_entries();
    for entry in &now_frozen {
        let known = |(scope, frozen, _): &(FreezeScope, bool, _)| *frozen && *scope == entry.scope;
        if !logged.iter().any(known) {
            store
                .record_freeze(&entry.scope, true, &source(entry.source), entry.issued_at)
                .await?;
        }
    }
    for (scope, frozen, at) in &logged {
        if *frozen && !now_frozen.iter().any(|entry| entry.scope == *scope) {
            let ended = freezes.scope_change(scope).unwrap_or(*at);
            let by = if ended > *at {
                FreezeSource::LocalCli
            } else {
                FreezeSource::Log
            };
            store
                .record_freeze(scope, false, &source(by), ended)
                .await?;
        }
    }
    let record = Arc::new(Mutex::new(record));

    let log = store.clone();
    let mut tasks = vec![tokio::spawn(async move {
        loop {
            let change = match changes.recv().await {
                Ok(change) => change,
                Err(RecvError::Lagged(missed)) => {
                    tracing::error!(missed, "freezes changed too fast to write their receipts");
                    continue;
                }
                Err(RecvError::Closed) => return,
            };
            let source = source(change.source);
            if let Err(err) = log
                .record_freeze(&change.scope, change.active, &source, change.issued_at)
                .await
            {
                tracing::error!(error = %err, "no receipt for a freeze");
            }
        }
    })];
    let (notes, log) = (Arc::clone(&record), store.clone());
    tasks.push(tokio::spawn(async move {
        loop {
            tokio::time::sleep(NOTE_INTERVAL).await;
            if let Err(err) = notes.lock().await.save(&log, &key).await {
                tracing::error!(error = %err, "the newest receipt was not noted; icy will try again");
            }
        }
    }));
    if let (Some(copy), Some(config)) = (&copy, config) {
        let (copy, log) = (Arc::clone(copy), store.clone());
        let interval = Duration::from_secs(config.interval_secs);
        tasks.push(tokio::spawn(async move {
            let mut copied = None;
            loop {
                copy.copy_newest(&log, &mut copied).await;
                tokio::select! {
                    () = tokio::time::sleep(interval) => {}
                    () = log.important_receipt() => tokio::time::sleep(SETTLE).await,
                }
            }
        }));
    }
    let tasks = ReceiptTasks {
        tasks,
        store: store.clone(),
        record,
        key,
        copy,
    };
    Ok((store, tasks))
}

fn source(source: FreezeSource) -> String {
    match serde_json::to_value(source) {
        Ok(serde_json::Value::String(name)) => name,
        _ => "unknown".to_owned(),
    }
}

/// Keeps an answer that icy accepted, with the service's signature.
pub(crate) fn keep_answer(store: &SqliteStore, frame: CloudToDevice) {
    let store = store.clone();
    tokio::spawn(async move {
        if let Err(err) = store.record_signed_answer(&frame).await {
            tracing::error!(error = %err, "no receipt for a signed answer");
        }
    });
}

// ---- The copy ----

/// A folder in a private GitHub repository. Each copied receipt is one file:
/// `receipts/<key>/<log>/<day>/<number>-<hash>.txt`.
pub struct GitHubCopy {
    api: String,
    repo: String,
    token: String,
    public_key: String,
    client: reqwest::Client,
}

impl std::fmt::Debug for GitHubCopy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitHubCopy")
            .field("repo", &self.repo)
            .field("token", &"<REDACTED>")
            .finish_non_exhaustive()
    }
}

fn folder_for(public_key: &str) -> &str {
    public_key.get(..16).unwrap_or(public_key)
}

fn copy_error(message: impl Into<String>) -> LocalError {
    LocalError::Gateway(format!("receipt copy: {}", message.into()))
}

impl GitHubCopy {
    fn from_config(config: &ReceiptsConfig, public_key: String) -> LocalResult<Self> {
        let token = std::env::var(&config.token_env).unwrap_or_default();
        if token.trim().is_empty() {
            return Err(copy_error(format!(
                "[receipts] is set, but the {} environment variable doesn't hold a GitHub token",
                config.token_env
            )));
        }
        Self::new(config, token.trim(), public_key, GITHUB_API)
    }

    /// Uses an explicit token and API address (for tests).
    pub fn new(
        config: &ReceiptsConfig,
        token: &str,
        public_key: String,
        api: &str,
    ) -> LocalResult<Self> {
        Ok(Self {
            api: api.to_owned(),
            repo: config.github_repo.clone(),
            token: token.to_owned(),
            public_key,
            client: reqwest::Client::builder()
                .timeout(REQUEST_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .user_agent("icy")
                .build()?,
        })
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> LocalResult<(StatusCode, Value)> {
        let mut request = self
            .client
            .request(method, format!("{}/repos/{}{path}", self.api, self.repo))
            .bearer_auth(&self.token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await?;
        let status = response.status();
        Ok((status, response.json().await.unwrap_or_default()))
    }

    fn refusal(&self, status: StatusCode) -> LocalError {
        copy_error(match status.as_u16() {
            401 => "GitHub refused the token. It may have expired".to_owned(),
            403 | 404 => format!(
                "GitHub refused access to {} ({status}). Check the name, and that the token may \
                 write its contents",
                self.repo
            ),
            _ => format!("GitHub answered {status}"),
        })
    }

    /// Copies the newest receipt if `copied` isn't it already. Problems are only logged.
    async fn copy_newest(&self, store: &SqliteStore, copied: &mut Option<Head>) {
        let result = async {
            let Some(head) = store.last_receipt().await? else {
                return Ok(());
            };
            if copied.as_ref() != Some(&head) {
                self.put(&head).await?;
                *copied = Some(head);
            }
            Ok::<(), LocalError>(())
        };
        if let Err(err) = result.await {
            tracing::warn!(error = %err, "the newest receipt was not copied; icy will try again");
        }
    }

    /// Adds one copy. Refuses a repository that others can read.
    pub async fn put(&self, head: &Head) -> LocalResult<()> {
        let (status, about) = self.request(Method::GET, "", None).await?;
        if status != StatusCode::OK {
            return Err(self.refusal(status));
        }
        if about["private"] != json!(true) {
            return Err(copy_error(format!(
                "{} isn't private, so nothing was sent",
                self.repo
            )));
        }
        let now = Utc::now();
        let path = format!(
            "/contents/receipts/{}/{}/{}/{:012}-{}.txt",
            folder_for(&self.public_key),
            head.chain,
            now.format("%Y-%m-%d"),
            head.seq,
            head.hash
        );
        let text = format!("Copied {}\n", now.to_rfc3339());
        let body = json!({
            "message": format!("Receipt {}", head.seq),
            "content": base64::engine::general_purpose::STANDARD.encode(text),
        });
        let (status, _) = self.request(Method::PUT, &path, Some(&body)).await?;
        match status {
            StatusCode::CREATED => Ok(()),
            // GitHub answers this when the file is there already, but also for other reasons.
            StatusCode::UNPROCESSABLE_ENTITY => {
                match self.request(Method::GET, &path, None).await?.0 {
                    StatusCode::OK => Ok(()),
                    _ => Err(self.refusal(status)),
                }
            }
            _ => Err(self.refusal(status)),
        }
    }

    /// Every copy made for this computer's key.
    pub async fn heads(&self) -> LocalResult<Vec<Head>> {
        let Some(root) = self.tree("HEAD", false).await? else {
            return Ok(Vec::new());
        };
        let Some(receipts) = subfolder(&root, "receipts") else {
            return Ok(Vec::new());
        };
        let receipts = self.tree(&receipts, false).await?.unwrap_or_default();
        let Some(ours) = subfolder(&receipts, folder_for(&self.public_key)) else {
            return Ok(Vec::new());
        };

        let mut heads = Vec::new();
        let mut folders = vec![(String::new(), ours)];
        while let Some((path, sha)) = folders.pop() {
            let mut tree = self.tree(&sha, true).await?.unwrap_or_default();
            // Too many files for one answer: take this folder's own entries, then each subfolder.
            let whole = tree["truncated"] != json!(true);
            if !whole {
                tree = self.tree(&sha, false).await?.unwrap_or_default();
                if tree["truncated"] == json!(true) {
                    return Err(copy_error("a folder has too many files to list"));
                }
            }
            for entry in tree["tree"].as_array().into_iter().flatten() {
                let name = entry["path"].as_str().unwrap_or_default();
                let full = format!("{path}{name}");
                if entry["type"] == "blob" {
                    heads.push(read_head(&full).ok_or_else(|| {
                        copy_error(format!("{full} isn't a file that icy wrote"))
                    })?);
                } else if !whole {
                    let sha = entry["sha"].as_str().unwrap_or_default().to_owned();
                    folders.push((format!("{full}/"), sha));
                }
            }
        }
        Ok(heads)
    }

    /// Lists a folder, or `None` for a repository without files.
    async fn tree(&self, sha: &str, recursive: bool) -> LocalResult<Option<Value>> {
        let query = if recursive { "?recursive=1" } else { "" };
        let path = format!("/git/trees/{sha}{query}");
        let (status, tree) = self.request(Method::GET, &path, None).await?;
        match status {
            StatusCode::OK => Ok(Some(tree)),
            StatusCode::CONFLICT => Ok(None),
            _ => Err(self.refusal(status)),
        }
    }
}

fn subfolder(tree: &Value, name: &str) -> Option<String> {
    let entries = tree["tree"].as_array()?;
    let entry = entries
        .iter()
        .find(|entry| entry["path"] == name && entry["type"] == "tree")?;
    entry["sha"].as_str().map(str::to_owned)
}

/// Reads `<log>/<day>/<number>-<hash>.txt`.
fn read_head(path: &str) -> Option<Head> {
    let mut parts = path.split('/');
    let (chain, _day, file) = (parts.next()?, parts.next()?, parts.next()?);
    let (seq, hash) = file.strip_suffix(".txt")?.split_once('-')?;
    let plain = hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit());
    (plain && parts.next().is_none()).then_some(())?;
    Some(Head {
        chain: chain.parse().ok()?,
        seq: seq.parse().ok()?,
        hash: hash.to_owned(),
    })
}

// ---- icy audit verify ----

/// Runs `icy audit ...`.
pub(crate) async fn run(command: AuditCommand) -> LocalResult<String> {
    let home = |key_dir: Option<PathBuf>| key_dir.unwrap_or_else(default_icy_home_dir);
    match command {
        AuditCommand::Verify {
            db,
            config,
            key_dir,
            trust_key,
            earlier_log,
            accepted_restore,
            json,
        } => {
            let home = home(key_dir);
            let keys = trusted_keys(&home, &trust_key)?;
            let copy = match read_config(&config).await? {
                Some(config) => Some(read_copies(&config, &keys).await),
                None => None,
            };
            let owned = Owned {
                earlier_logs: earlier_log,
                restores: accepted_restore,
            };
            verify(&db, &home, keys, copy, &owned, json).await
        }
        AuditCommand::AcceptRestore { db, key_dir, yes } => {
            accept_restore(&db, &home(key_dir), yes).await
        }
        AuditCommand::Copy { to, db, key_dir } => copy_log(&db, &home(key_dir), &to).await,
    }
}

async fn open_log(db: &Path) -> LocalResult<SqliteStore> {
    if !db.is_file() {
        return Err(LocalError::Cli(format!(
            "there is no log at {}",
            db.display()
        )));
    }
    Ok(SqliteStore::open_readonly(db).await?)
}

/// Which log this is. `None` if it has no receipts, or its last one can't be read.
async fn chain_of(store: &SqliteStore) -> Option<Uuid> {
    let head = store.last_receipt().await.ok().flatten();
    head.map(|head| head.chain)
}

/// Copies the log, the notes on it and the public key to the new folder `to`.
async fn copy_log(db: &Path, home: &Path, to: &Path) -> LocalResult<String> {
    let store = open_log(db).await?;
    if to.exists() {
        return Err(LocalError::Cli(format!("{} exists already", to.display())));
    }
    create_private_dir(to)?;
    std::fs::copy(
        home.join(DEVICE_META_FILENAME),
        to.join(DEVICE_META_FILENAME),
    )?;
    // The notes first: a log may be ahead of them, never behind.
    receipt_record::copy_notes(home, db, chain_of(&store).await, to, COPIED_LOG)?;
    let copied = store.copy_to(&to.join(COPIED_LOG)).await;
    store.close().await;
    copied?;
    let to = to.display();
    Ok(format!(
        "Copied to {to}. Check it with:\nicy audit verify --db {to}/{COPIED_LOG} --key-dir {to}"
    ))
}

/// Lists the losses icy noted, and accepts them if the owner says `yes`.
async fn accept_restore(db: &Path, home: &Path, yes: bool) -> LocalResult<String> {
    let device = DeviceKeyPair::load_from_dir(home)?;
    let store = open_log(db).await?;
    let signer = yes.then(|| ReceiptSigner::new(device.signing_key().clone()));
    let losses = ReceiptRecord::new(home, db)?
        .accept(&store, &device.verifying_key(), signer.as_ref())
        .await;
    store.close().await;
    let losses = losses?;
    if losses.is_empty() {
        return Ok("icy hasn't noted any lost receipts, so there is nothing to accept.".to_owned());
    }
    let mut lines =
        vec!["The log no longer has these receipts, or what led up to them:".to_owned()];
    lines.extend(
        losses
            .iter()
            .map(|lost| format!("- number {} of log {}", lost.seq, lost.chain)),
    );
    lines.push(
        if yes {
            "Accepted. icy audit verify goes on showing this."
        } else {
            "If you put back a backup, or deleted or replaced the log yourself, run this again with \
             --yes. If you didn't, someone changed the log: don't accept it."
        }
        .to_owned(),
    );
    Ok(lines.join("\n"))
}

/// Changes the owner says they made.
#[derive(Default)]
struct Owned {
    /// Logs they deleted or replaced.
    earlier_logs: Vec<Uuid>,
    /// IDs of restores they accepted, to apply to the outside copy.
    restores: Vec<String>,
}

/// What the log was compared with.
#[derive(Default)]
struct Compared {
    /// How far icy's note reaches, or `None` without one.
    noted: Option<u64>,
    /// How far the outside copy reaches, or `None` if it isn't set up or couldn't be read.
    copied: Option<u64>,
    /// Why the outside copy couldn't be read.
    unread: Option<String>,
    /// Restores the owner accepted on this computer.
    accepted: Vec<AcceptedRestore>,
}

/// Checks the log in `db`. `copy` is what the outside copy holds, or why it couldn't be read.
async fn verify(
    db: &Path,
    home: &Path,
    keys: Vec<VerifyingKey>,
    copy: Option<LocalResult<Vec<Head>>>,
    owned: &Owned,
    json: bool,
) -> LocalResult<String> {
    let store = open_log(db).await?;
    let noted = receipt_record::noted(home, db, chain_of(&store).await, &keys)?;
    let mut compared = Compared::default();
    let copied = match copy {
        Some(Ok(heads)) => Some(heads),
        Some(Err(err)) => {
            compared.unread = Some(err.to_string());
            None
        }
        None => None,
    };
    let mut copied = copied;
    for id in &owned.restores {
        let Some(restore) = noted.accepted.iter().find(|restore| restore.id == *id) else {
            return Err(LocalError::Cli(format!(
                "there is no accepted restore {id}"
            )));
        };
        if let Some(copied) = &mut copied {
            *copied = without_lost(&store, std::mem::take(copied), restore).await?;
        }
    }
    let mut back = Vec::new();
    for lost in &noted.lost {
        if store.has_receipt(lost.seq, &lost.hash).await? {
            back.push(lost.seq);
        }
    }
    let outside = noted.heads.iter().chain(copied.iter().flatten());
    let checked = store
        .check_receipts(keys, outside.cloned().collect(), &owned.earlier_logs)
        .await;
    store.close().await;
    let mut report = match checked {
        Err(StoreError::Sqlx(err)) if err.to_string().contains("no such table: receipts") => {
            let known = noted.heads.iter().chain(copied.iter().flatten());
            return Err(LocalError::Cli(match known.map(|head| head.seq).max() {
                Some(seq) => format!(
                    "this log has no receipts, but icy signed {seq} for it. Someone removed them, \
                     or put back an older file"
                ),
                None => "this log has no receipts yet. icy adds them from the first start of a \
                         version that signs them"
                    .to_owned(),
            }));
        }
        other => other?,
    };
    if report.chain.receipts == 0 && report.problems.is_empty() {
        report.problems.add("There are no receipts.".to_owned());
    }
    for seq in back {
        report.problems.add(format!(
            "The log was changed while icy ran: receipt {seq} or what followed it was missing for a \
             time. It seems to be back."
        ));
    }
    if noted.unsigned > 0 {
        report.problems.add(format!(
            "icy's note of how far the log reaches, in {}, was changed or signed with a key you \
             don't trust.",
            home.display()
        ));
    }

    let chain = report.chain.head.as_ref().map(|head| head.chain);
    let reach = |heads: &[Head]| {
        let ours = heads.iter().filter(|head| Some(head.chain) == chain);
        ours.map(|head| head.seq).max()
    };
    compared.accepted = noted.accepted;
    compared.noted = reach(&noted.heads);
    compared.copied = copied.map(|heads| reach(&heads).unwrap_or(0));
    let text = if json {
        let mut value = serde_json::to_value(&report)?;
        value["noted_up_to"] = json!(compared.noted);
        value["copied_up_to"] = json!(compared.copied);
        value["accepted_restores"] = json!(compared.accepted);
        value["copy_error"] = json!(compared.unread);
        value["not_shown"] = json!(not_shown(&report, &compared));
        serde_json::to_string_pretty(&value)?
    } else {
        describe(&report, &compared)
    };
    let vouched = |restore: &AcceptedRestore| owned.restores.contains(&restore.id);
    let code = if !report.problems.is_empty() {
        1
    } else if compared.unread.is_some() {
        EXIT_COPY_UNREAD
    } else if !compared.accepted.iter().all(vouched) {
        EXIT_ACCEPTED_LOSS
    } else {
        return Ok(text);
    };
    if json {
        // Programs read it from stdout, whatever the result.
        println!("{text}");
        return Err(LocalError::Exit {
            code,
            stderr: String::new(),
        });
    }
    Err(LocalError::Exit { code, stderr: text })
}

/// Drops the outside copies of receipts that `restore` lost.
async fn without_lost(
    store: &SqliteStore,
    copied: Vec<Head>,
    restore: &AcceptedRestore,
) -> LocalResult<Vec<Head>> {
    let mut kept = Vec::new();
    for copy in copied {
        let covered = restore
            .lost
            .iter()
            .any(|lost| lost.chain == copy.chain && copy.seq <= lost.seq);
        if !covered || store.has_receipt(copy.seq, &copy.hash).await? {
            kept.push(copy);
        }
    }
    Ok(kept)
}

/// What could have happened without this check noticing.
fn not_shown(report: &ReceiptReport, compared: &Compared) -> Vec<String> {
    let mut list = Vec::new();
    if compared.copied.unwrap_or(0) == 0 {
        list.push(
            "A log rewritten or cut off by someone who can also use the files in ~/.icy. Only an \
             outside copy shows that."
                .to_owned(),
        );
    }
    if compared.noted.is_none() {
        list.push(
            "Entries cut off the end, or a log started again, since the newest outside copy. icy's \
             note of how far this log reaches isn't here."
                .to_owned(),
        );
    }
    if report.entries_before_receipts > 0 {
        list.push(format!(
            "Edits to the {} entries from before icy signed receipts. Only their number is checked.",
            report.entries_before_receipts
        ));
    }
    list.push(
        "If icy was killed or lost power: entries cut off from its last few seconds, and a decision, \
         answer or freeze that it didn't get to write."
            .to_owned(),
    );
    list.push(
        "Changes to other tables, such as waiting approvals, budgets, and the reasons that icy log \
         local shows for a refusal."
            .to_owned(),
    );
    list
}

fn describe_loss(restore: &AcceptedRestore) -> String {
    let numbers: Vec<String> = restore
        .lost
        .iter()
        .map(|lost| lost.seq.to_string())
        .collect();
    format!(
        "THE LOG LOST RECEIPTS up to number {}. Someone with this computer's key accepted that at {} \
         (restore {}). If that wasn't you, the log was changed.",
        numbers.join(" and "),
        restore.at,
        restore.id
    )
}

fn describe(report: &ReceiptReport, compared: &Compared) -> String {
    let receipts = report.chain.receipts;
    let mut lines: Vec<String> = compared.accepted.iter().map(describe_loss).collect();
    if report.problems.is_empty() {
        let other = if lines.is_empty() { "" } else { "other " };
        lines.push(format!("No {other}changes found in {receipts} receipts."));
    } else {
        lines.push(format!(
            "THE LOG WAS CHANGED OR DAMAGED. Problems: {}",
            report.problems.total
        ));
        let listed = &report.problems.listed;
        lines.extend(listed.iter().map(|problem| format!("- {problem}")));
        let hidden = report.problems.total - listed.len() as u64;
        if hidden > 0 {
            lines.push(format!("- and {hidden} more"));
        }
    }
    let last = report.chain.head.as_ref().map_or(0, |head| head.seq);
    if let Some(noted) = compared.noted {
        lines.push(format!(
            "icy's own note: reaches receipt {noted} of {last}."
        ));
    }
    lines.push(match (&compared.unread, compared.copied) {
        (Some(why), _) => {
            format!("The outside copy couldn't be read, so it wasn't compared: {why}")
        }
        (None, Some(0)) => "The outside copy has nothing from this log yet.".to_owned(),
        (None, Some(copied)) => format!("Outside copy: reaches receipt {copied} of {last}."),
        (None, None) => "No outside copy is set up.".to_owned(),
    });
    if !report.problems.is_empty() && compared.copied.is_some() && !compared.accepted.is_empty() {
        lines.push(
            "If the outside copy differs because of a restore you accepted, add \
             --accepted-restore and its ID."
                .to_owned(),
        );
    }
    if report.without_result > 0 {
        lines.push(format!(
            "Sent without a result: {}. They may be running, or icy stopped first.",
            report.without_result
        ));
    }
    if report.erased > 0 {
        lines.push(format!("Receipts with erased details: {}.", report.erased));
    }
    lines.push("This check can't show:".to_owned());
    let not_shown = not_shown(report, compared);
    lines.extend(not_shown.iter().map(|item| format!("- {item}")));
    lines.join("\n")
}

async fn read_copies(config: &ReceiptsConfig, keys: &[VerifyingKey]) -> LocalResult<Vec<Head>> {
    let mut heads = Vec::new();
    for key in keys {
        let copy = GitHubCopy::from_config(config, hex::encode(key.as_bytes()))?;
        heads.extend(copy.heads().await?);
    }
    Ok(heads)
}

/// `[receipts]` from `icy.toml`, or `None` if either is missing.
async fn read_config(path: &Path) -> LocalResult<Option<ReceiptsConfig>> {
    match tokio::fs::read_to_string(path).await {
        Ok(text) => Ok(parse_config(&text)?.receipts),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// This device's public key, if its folder is here, and the `extra` ones. Never reads the private
/// key.
fn trusted_keys(dir: &Path, extra: &[String]) -> LocalResult<Vec<VerifyingKey>> {
    let mut keys = Vec::new();
    match std::fs::read_to_string(dir.join(DEVICE_META_FILENAME)) {
        Ok(text) => {
            let device: DeviceIdentityMetadata = serde_json::from_str(&text)?;
            keys.push(parse_verifying_key_hex(&device.public_key_hex)?);
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    for key in extra {
        keys.push(parse_verifying_key_hex(key.trim())?);
    }
    if keys.is_empty() {
        return Err(LocalError::Cli(format!(
            "no public key in {}. Name its folder with --key-dir, or the key with --trust-key",
            dir.display()
        )));
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use axum::extract::{Path as UrlPath, Query, State};
    use axum::http::HeaderMap;
    use axum::routing::{get, put};
    use axum::{Json, Router};
    use icy_types::FreezeScope;

    use super::*;
    use crate::freeze::FreezeSource;

    const TOKEN: &str = "test-token";

    /// Enough of GitHub: files by path, listed as trees whose "sha" is their path.
    #[derive(Clone)]
    struct FakeGitHub {
        private: bool,
        /// Pretend that recursive lists are too long.
        truncate: bool,
        files: Arc<Mutex<BTreeMap<String, Value>>>,
    }

    impl FakeGitHub {
        fn new(private: bool, truncate: bool) -> Self {
            Self {
                private,
                truncate,
                files: Arc::default(),
            }
        }

        fn paths(&self) -> Vec<String> {
            self.files.lock().expect("files").keys().cloned().collect()
        }

        async fn serve(&self) -> String {
            let app = Router::new()
                .route("/repos/{owner}/{repo}", get(about))
                .route("/repos/{owner}/{repo}/contents/{*path}", put(add).get(file))
                .route("/repos/{owner}/{repo}/git/trees/{*sha}", get(list))
                .with_state(self.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let address = listener.local_addr().expect("address");
            tokio::spawn(async move { axum::serve(listener, app).await });
            format!("http://{address}")
        }
    }

    async fn about(
        State(github): State<FakeGitHub>,
        headers: HeaderMap,
    ) -> (StatusCode, Json<Value>) {
        if headers["authorization"] != format!("Bearer {TOKEN}") {
            return (StatusCode::UNAUTHORIZED, Json(json!({})));
        }
        (StatusCode::OK, Json(json!({"private": github.private})))
    }

    async fn add(
        State(github): State<FakeGitHub>,
        UrlPath((_, _, path)): UrlPath<(String, String, String)>,
        Json(body): Json<Value>,
    ) -> StatusCode {
        let mut files = github.files.lock().expect("files");
        if files.contains_key(&path) || path.contains("/000000000422-") {
            return StatusCode::UNPROCESSABLE_ENTITY;
        }
        files.insert(path, body);
        StatusCode::CREATED
    }

    async fn file(
        State(github): State<FakeGitHub>,
        UrlPath((_, _, path)): UrlPath<(String, String, String)>,
    ) -> StatusCode {
        match github.files.lock().expect("files").contains_key(&path) {
            true => StatusCode::OK,
            false => StatusCode::NOT_FOUND,
        }
    }

    async fn list(
        State(github): State<FakeGitHub>,
        UrlPath((_, _, sha)): UrlPath<(String, String, String)>,
        Query(query): Query<BTreeMap<String, String>>,
    ) -> (StatusCode, Json<Value>) {
        let paths = github.paths();
        if paths.is_empty() {
            return (StatusCode::CONFLICT, Json(json!({})));
        }
        let folder = if sha == "HEAD" {
            String::new()
        } else {
            format!("{}/", sha.replace(':', "/"))
        };
        let recursive = query.contains_key("recursive");
        let mut entries = BTreeMap::new();
        for path in paths.iter().filter_map(|path| path.strip_prefix(&folder)) {
            let mut end = 0;
            while let Some(next) = path[end..].find('/') {
                let name = &path[..end + next];
                entries.insert(name.to_owned(), "tree");
                end += next + 1;
                if !recursive {
                    break;
                }
            }
            if recursive || end == 0 {
                entries.insert(path.to_owned(), "blob");
            }
        }
        let tree: Vec<Value> = entries
            .iter()
            .map(|(name, kind)| {
                json!({"path": name, "type": kind, "sha": format!("{folder}{name}").replace('/', ":")})
            })
            .collect();
        let truncated = recursive && github.truncate;
        (
            StatusCode::OK,
            Json(json!({"tree": tree, "truncated": truncated})),
        )
    }

    fn copy_to(api: &str, token: &str, device: &DeviceKeyPair) -> GitHubCopy {
        let config = ReceiptsConfig {
            github_repo: "ana/icy-receipts".to_owned(),
            token_env: "UNUSED".to_owned(),
            interval_secs: 300,
        };
        GitHubCopy::new(&config, token, device.public_key_hex(), api).expect("copy")
    }

    #[tokio::test]
    async fn copies_are_added_and_read_back() {
        for truncate in [false, true] {
            let github = FakeGitHub::new(true, truncate);
            let api = github.serve().await;
            let device = DeviceKeyPair::generate("dev");
            let copy = copy_to(&api, TOKEN, &device);
            assert!(copy.heads().await.expect("empty repository").is_empty());

            let head = |seq| Head {
                chain: Uuid::from_u128(1),
                seq,
                hash: format!("{seq:064}"),
            };
            for seq in [1, 2, 2] {
                copy.put(&head(seq)).await.expect("copied");
            }
            // Refused with the same status as a file that is there already.
            assert!(copy.put(&head(422)).await.is_err());
            let other = copy_to(&api, TOKEN, &DeviceKeyPair::generate("other"));
            other.put(&head(9)).await.expect("copied");

            let mut heads = copy.heads().await.expect("heads");
            heads.sort_by_key(|head| head.seq);
            assert_eq!(
                heads,
                [head(1), head(2)],
                "another computer's copies are left out"
            );
        }
    }

    #[tokio::test]
    async fn a_public_repository_gets_nothing_and_errors_hide_the_token() {
        let device = DeviceKeyPair::generate("dev");
        let head = Head {
            chain: Uuid::from_u128(1),
            seq: 1,
            hash: "0".repeat(64),
        };
        let github = FakeGitHub::new(false, false);
        let api = github.serve().await;
        let err = copy_to(&api, TOKEN, &device)
            .put(&head)
            .await
            .expect_err("public");
        assert!(err.to_string().contains("isn't private"));
        assert!(github.paths().is_empty());

        let copy = copy_to(&api, "wrong-token", &device);
        let err = copy.put(&head).await.expect_err("refused").to_string();
        assert!(err.contains("refused the token") && !err.contains("wrong-token"));
        assert!(!format!("{copy:?}").contains("wrong-token"));
    }

    /// A folder with a public key, a log and what icy keeps about it.
    struct Setup {
        dir: tempfile::TempDir,
        device: DeviceKeyPair,
        latch: Arc<FreezeLatch>,
    }

    impl Setup {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("dir");
            let device = DeviceKeyPair::load_or_generate(dir.path(), None)
                .expect("key")
                .0;
            let latch = Arc::new(FreezeLatch::new());
            Self { dir, device, latch }
        }

        fn db(&self) -> PathBuf {
            self.dir.path().join("icy.db")
        }

        async fn start(&self) -> (SqliteStore, ReceiptTasks) {
            let store = SqliteStore::open(&self.db()).await.expect("open");
            let record = ReceiptRecord::new(self.dir.path(), &self.db()).expect("record");
            start(store, &self.device, &self.latch, None, record)
                .await
                .expect("start")
        }

        async fn stop(&self, running: (SqliteStore, ReceiptTasks)) {
            let (store, mut tasks) = running;
            tasks.finish().await;
            store.close().await;
        }

        async fn verify(&self, copy: Option<LocalResult<Vec<Head>>>) -> (i32, String) {
            self.verify_with(copy, &Owned::default()).await
        }

        async fn verify_with(
            &self,
            copy: Option<LocalResult<Vec<Head>>>,
            owned: &Owned,
        ) -> (i32, String) {
            let keys = vec![self.device.verifying_key()];
            exit(verify(&self.db(), self.dir.path(), keys, copy, owned, false).await)
        }
    }

    fn exit(result: LocalResult<String>) -> (i32, String) {
        match result {
            Ok(text) => (0, text),
            Err(LocalError::Exit { code, stderr }) => (code, stderr),
            Err(err) => (1, err.to_string()),
        }
    }

    /// Puts a backup in the log's place, without what SQLite kept next to the newer log.
    fn put_back(icy: &Setup, backup: &[u8]) {
        for end in ["-wal", "-shm"] {
            let mut name = icy.db().into_os_string();
            name.push(end);
            let _ = std::fs::remove_file(name);
        }
        std::fs::write(icy.db(), backup).expect("restore");
    }

    /// Runs all of `sql` on one connection. Another one may still have the old names of columns, and
    /// doesn't share a `PRAGMA`.
    async fn run_all(store: &SqliteStore, sql: &[&'static str]) {
        let mut connection = store.pool().acquire().await.expect("connection");
        for sql in sql {
            let done = sqlx::query(*sql).execute(&mut *connection).await;
            done.expect(sql);
        }
    }

    async fn freeze(store: &SqliteStore) {
        store
            .record_freeze(&FreezeScope::Global, true, "local", Utc::now())
            .await
            .expect("freeze");
    }

    /// What someone who can write `icy.db`, and nothing else, can do.
    async fn change(db: &Path, sql: &[&'static str]) {
        let store = SqliteStore::open(db).await.expect("open");
        let first = [
            "PRAGMA foreign_keys = OFF",
            "DROP TRIGGER trg_receipts_no_delete",
        ];
        run_all(&store, &[&first, sql].concat()).await;
        store.close().await;
    }

    #[tokio::test]
    async fn a_freeze_outlives_its_file() {
        let mut icy = Setup::new();
        let file = icy.dir.path().join("freeze_state.json");
        let frozen = |icy: &Setup| {
            let device = icy.device.device_id();
            ["one", "two"].map(|agent| {
                let found = icy.latch.check(device, agent, "s");
                found.map(|freeze| freeze.source)
            })
        };
        let set = |scope: FreezeScope, active| {
            FreezeLatch::with_state_file(&file)
                .expect("latch")
                .apply_local(scope, active, FreezeSource::LocalCli, Utc::now())
                .expect("change");
        };
        let one = FreezeScope::Agent {
            agent_id: "one".to_owned(),
        };
        let old_device = FreezeScope::Device {
            device_id: "before-the-key-was-lost".to_owned(),
        };
        // Each step happens while icy is off. Then icy starts and stops.
        let lost = None;
        for (step, change, expected) in [
            ("a new install", None, [None, None]),
            (
                "frozen",
                Some((&one, true)),
                [Some(FreezeSource::LocalCli), None],
            ),
            ("lost", lost, [Some(FreezeSource::Log), None]),
            // Ends it, though this file never knew about it.
            ("ended", Some((&one, false)), [None, None]),
            ("lost", lost, [None, None]),
            ("device frozen", Some((&old_device, true)), [None, None]),
            ("lost", lost, [Some(FreezeSource::Log); 2]),
        ] {
            if change.is_none() {
                let _ = std::fs::remove_file(&file);
            }
            if step == "ended" {
                std::fs::remove_file(&file).expect("lost again");
            }
            if let Some((scope, active)) = change {
                set(scope.clone(), active);
            }
            // The second start shows that the first one saved it.
            for _ in 0..2 {
                icy.latch = Arc::new(FreezeLatch::with_state_file(&file).expect("latch"));
                let running = icy.start().await;
                let found = frozen(&icy);
                icy.stop(running).await;
                assert_eq!(found, expected, "{step}");
            }
        }

        // It ends like any other, and stays ended.
        set(
            FreezeScope::Device {
                device_id: icy.device.device_id().to_owned(),
            },
            false,
        );
        for _ in 0..2 {
            icy.latch = Arc::new(FreezeLatch::with_state_file(&file).expect("latch"));
            let running = icy.start().await;
            let found = frozen(&icy);
            icy.stop(running).await;
            assert_eq!(found, [None, None]);
            let _ = std::fs::remove_file(&file);
        }
        let (code, text) = icy.verify(None).await;
        assert_eq!(code, 0, "{text}");
    }

    #[tokio::test]
    async fn freezes_get_receipts_and_verify_reads_a_log_in_use() {
        let icy = Setup::new();
        let (store, tasks) = icy.start().await;
        for active in [true, false] {
            icy.latch
                .apply_local(
                    FreezeScope::Global,
                    active,
                    FreezeSource::LocalCli,
                    Utc::now(),
                )
                .expect("freeze");
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            while store
                .last_receipt()
                .await
                .expect("last")
                .map_or(0, |head| head.seq)
                < 3
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both receipts");

        let (code, text) = icy.verify(None).await;
        assert_eq!(code, 0, "{text}");
        assert!(text.starts_with("No changes found in 3 receipts."));
        assert!(text.contains("No outside copy is set up."));
        assert!(text.contains("Only an outside copy shows that."));

        let head = store.last_receipt().await.expect("last").expect("head");
        let (code, text) = icy.verify(Some(Ok(vec![head.clone()]))).await;
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("reaches receipt 3 of 3"));
        assert!(!text.contains("Only an outside copy shows that."));

        let later = Head { seq: 9, ..head };
        let (code, text) = icy.verify(Some(Ok(vec![later]))).await;
        assert_eq!(code, 1);
        assert!(
            text.contains("ends at receipt 3, but a copy kept outside it has receipt 9"),
            "{text}"
        );
        assert_eq!(icy.verify(Some(Err(copy_error("offline")))).await.0, 2);
        let stranger = vec![DeviceKeyPair::generate("x").verifying_key()];
        let result = verify(
            &icy.db(),
            icy.dir.path(),
            stranger,
            None,
            &Owned::default(),
            false,
        )
        .await;
        assert_eq!(exit(result).0, 1);
        drop(tasks);
    }

    #[tokio::test]
    async fn deleting_every_receipt_shows_before_and_after_a_restart() {
        let icy = Setup::new();
        let running = icy.start().await;
        freeze(&running.0).await;
        icy.stop(running).await;
        icy.stop(icy.start().await).await;
        assert_eq!(icy.verify(None).await.0, 0);

        change(
            &icy.db(),
            &["DELETE FROM receipt_details", "DELETE FROM receipts"],
        )
        .await;
        assert_eq!(icy.verify(None).await.0, 1);
        // icy begins a new chain. That must not hide it, however often it starts.
        for _ in 0..2 {
            icy.stop(icy.start().await).await;
            let (code, text) = icy.verify(None).await;
            assert_eq!(code, 1);
            assert!(text.contains("deleted or replaced"), "{text}");
        }
    }

    #[tokio::test]
    async fn a_cut_or_older_log_shows_without_an_outside_copy() {
        let icy = Setup::new();
        let running = icy.start().await;
        for _ in 0..3 {
            freeze(&running.0).await;
        }
        icy.stop(running).await;
        change(
            &icy.db(),
            &[
                "DELETE FROM receipt_details WHERE seq > 2",
                "DELETE FROM receipts WHERE seq > 2",
            ],
        )
        .await;
        let (code, text) = icy.verify(None).await;
        assert_eq!(code, 1);
        assert!(text.contains("ends at receipt 2, but a copy kept outside it has receipt 4"));
        // The log grows past the lost receipt again.
        let running = icy.start().await;
        for _ in 0..3 {
            freeze(&running.0).await;
        }
        icy.stop(running).await;
        let (code, text) = icy.verify(None).await;
        assert_eq!(code, 1);
        assert!(text.contains("Receipt 4 differs from a copy"), "{text}");
    }

    #[tokio::test]
    async fn a_changed_note_shows() {
        let icy = Setup::new();
        icy.stop(icy.start().await).await;
        let folder = icy.dir.path().join("receipts");
        let mut files = std::fs::read_dir(folder).expect("notes");
        let file = files
            .find_map(|file| {
                let path = file.expect("file").path();
                path.extension()
                    .is_some_and(|extension| extension == "json")
                    .then_some(path)
            })
            .expect("a note");
        let text = std::fs::read_to_string(&file).expect("read");
        std::fs::write(&file, text.replace("opened", "closed")).expect("write");
        let (code, text) = icy.verify(None).await;
        assert_eq!(code, 1);
        assert!(text.contains("icy's note"), "{text}");
    }

    #[tokio::test]
    async fn a_copied_log_can_be_checked_elsewhere() {
        let icy = Setup::new();
        let (store, tasks) = icy.start().await;
        freeze(&store).await;
        let to = icy.dir.path().join("copy");
        copy_log(&icy.db(), icy.dir.path(), &to)
            .await
            .expect("copy");
        assert!(copy_log(&icy.db(), icy.dir.path(), &to).await.is_err());
        let names = std::fs::read_dir(&to).expect("folder");
        let mut names: Vec<_> = names.map(|file| file.expect("file").file_name()).collect();
        names.sort();
        assert_eq!(
            names,
            ["device.json", "icy.db", "receipts"],
            "no private key"
        );

        let keys = trusted_keys(&to, &[]).expect("public key");
        let result = verify(
            &to.join("icy.db"),
            &to,
            keys,
            None,
            &Owned::default(),
            false,
        )
        .await;
        let (code, text) = exit(result);
        assert_eq!(code, 0, "{text}");
        assert!(
            text.contains("found in 2 receipts") && text.contains("own note"),
            "{text}"
        );
        drop(tasks);
    }

    async fn log_with(icy: &Setup, freezes: usize) -> Head {
        let running = icy.start().await;
        for _ in 0..freezes {
            freeze(&running.0).await;
        }
        let head = running.0.last_receipt().await.expect("last");
        icy.stop(running).await;
        head.expect("head")
    }

    #[tokio::test]
    async fn a_lost_receipt_stays_lost_when_its_hash_comes_back() {
        let icy = Setup::new();
        let lost = log_with(&icy, 5).await;
        change(
            &icy.db(),
            &["DELETE FROM receipt_details", "DELETE FROM receipts"],
        )
        .await;
        // The new log grows past the lost number, and its receipt there borrows the old hash.
        let running = icy.start().await;
        for _ in 0..8 {
            freeze(&running.0).await;
        }
        let (store, mut tasks) = running;
        let real: String = sqlx::query_scalar("SELECT hash FROM receipts WHERE seq = ?1")
            .bind(lost.seq.cast_signed())
            .fetch_one(store.pool())
            .await
            .expect("hash");
        sqlx::query("DROP TRIGGER trg_receipts_no_update")
            .execute(store.pool())
            .await
            .expect("drop");
        for hash in [&lost.hash, &real] {
            sqlx::query("UPDATE receipts SET hash = ?1 WHERE seq = ?2")
                .bind(hash)
                .bind(lost.seq.cast_signed())
                .execute(store.pool())
                .await
                .expect("swap");
            freeze(&store).await;
            let key = icy.device.verifying_key();
            let lost = tasks.record.lock().await.save(&store, &key).await;
            assert!(lost.expect("save") >= 1);
        }
        tasks.finish().await;
        store.close().await;
        for _ in 0..2 {
            let (code, text) = icy.verify(None).await;
            assert_eq!(code, 1, "{text}");
            icy.stop(icy.start().await).await;
        }
    }

    #[tokio::test]
    async fn a_reset_shows_even_if_the_hash_is_borrowed_before_icy_looks() {
        let icy = Setup::new();
        let (store, mut tasks) = icy.start().await;
        for _ in 0..3 {
            freeze(&store).await;
        }
        let key = icy.device.verifying_key();
        tasks
            .record
            .lock()
            .await
            .save(&store, &key)
            .await
            .expect("noted");
        let noted = store.last_receipt().await.expect("last").expect("head");
        run_all(
            &store,
            &[
                "PRAGMA foreign_keys = OFF",
                "DROP TRIGGER trg_receipts_no_delete",
                "DROP TRIGGER trg_receipts_no_update",
                "DELETE FROM receipt_details",
                "DELETE FROM receipts",
            ],
        )
        .await;
        for _ in 0..6 {
            freeze(&store).await;
        }
        sqlx::query("UPDATE receipts SET hash = ?1 WHERE seq = ?2")
            .bind(&noted.hash)
            .bind(noted.seq.cast_signed())
            .execute(store.pool())
            .await
            .expect("borrow");
        let lost = tasks.record.lock().await.save(&store, &key).await;
        assert!(lost.expect("save") >= 1);
        tasks.finish().await;
        store.close().await;
        assert_eq!(icy.verify(None).await.0, 1);
    }

    #[tokio::test]
    async fn a_middle_that_cannot_be_read_does_not_stop_the_notes() {
        let icy = Setup::new();
        let (store, mut tasks) = icy.start().await;
        for _ in 0..3 {
            freeze(&store).await;
        }
        run_all(
            &store,
            &[
                "DROP TRIGGER trg_receipts_no_update",
                "UPDATE receipts SET body = X'FF' WHERE seq = 3",
            ],
        )
        .await;
        let key = icy.device.verifying_key();
        let lost = tasks.record.lock().await.save(&store, &key).await;
        assert!(
            lost.expect("save") >= 1,
            "the first receipt no longer leads on"
        );
        tasks.finish().await;
        store.close().await;
    }

    #[tokio::test]
    async fn a_restored_backup_can_be_accepted_once() {
        let icy = Setup::new();
        log_with(&icy, 1).await;
        let backup = std::fs::read(icy.db()).expect("backup");
        let copied = log_with(&icy, 3).await;
        put_back(&icy, &backup);
        let after = log_with(&icy, 2).await;
        assert_eq!(icy.verify(None).await.0, 1);

        let home = icy.dir.path();
        let text = accept_restore(&icy.db(), home, false).await.expect("list");
        assert!(text.contains("number 6 of log"), "{text}");
        assert_eq!(icy.verify(None).await.0, 1, "listing accepts nothing");
        accept_restore(&icy.db(), home, true).await.expect("accept");
        let (code, text) = icy.verify(None).await;
        assert_eq!(code, EXIT_ACCEPTED_LOSS, "{text}");
        assert!(text.starts_with("THE LOG LOST RECEIPTS up to number 6"));
        assert!(text.contains("No other changes found"), "{text}");
        let text = accept_restore(&icy.db(), home, true).await.expect("again");
        assert!(text.contains("nothing to accept"));

        // The outside copy isn't silenced by a file on this computer.
        let copies = || Some(Ok(vec![copied.clone(), after.clone()]));
        let (code, text) = icy.verify(copies()).await;
        assert_eq!(code, 1, "{text}");
        let id = text.split("(restore ").nth(1).expect("id")[..16].to_owned();
        let owned = Owned {
            restores: vec![id],
            ..Owned::default()
        };
        for copy in [copies(), None] {
            let (code, text) = icy.verify_with(copy, &owned).await;
            assert_eq!(code, 0, "{text}");
            assert!(text.starts_with("THE LOG LOST RECEIPTS"), "{text}");
        }

        // A second loss needs its own yes.
        put_back(&icy, &backup);
        log_with(&icy, 0).await;
        assert_eq!(icy.verify(None).await.0, 1);
    }

    #[tokio::test]
    async fn entries_removed_before_the_next_note_show() {
        let icy = Setup::new();
        let (store, mut tasks) = icy.start().await;
        freeze(&store).await;
        run_all(
            &store,
            &[
                "PRAGMA foreign_keys = OFF",
                "DROP TRIGGER trg_receipts_no_delete",
                "DELETE FROM receipt_details WHERE seq = 2",
                "DELETE FROM receipts WHERE seq = 2",
            ],
        )
        .await;
        // Another one takes its number, and the chain has no gap.
        freeze(&store).await;
        tasks.finish().await;
        store.close().await;
        let (code, text) = icy.verify(None).await;
        assert_eq!(code, 1);
        assert!(text.contains("Receipt 2 differs from a copy"), "{text}");
    }

    #[tokio::test]
    async fn a_log_put_back_as_it_was_still_shows() {
        let icy = Setup::new();
        let (store, mut tasks) = icy.start().await;
        freeze(&store).await;
        let key = icy.device.verifying_key();
        tasks
            .record
            .lock()
            .await
            .save(&store, &key)
            .await
            .expect("noted");
        // One connection for both: another one may still have the old name of the column.
        let mut connection = store.pool().acquire().await.expect("connection");
        for sql in [
            "ALTER TABLE receipts RENAME COLUMN sig TO other",
            "ALTER TABLE receipts RENAME COLUMN other TO sig",
        ] {
            let done = sqlx::query(sql).execute(&mut *connection).await;
            done.expect(sql);
            tasks
                .record
                .lock()
                .await
                .save(&store, &key)
                .await
                .expect("save");
        }
        drop(connection);
        tasks.finish().await;
        store.close().await;
        let (code, text) = icy.verify(None).await;
        assert_eq!(code, 1);
        assert!(text.contains("missing for a time"), "{text}");
    }

    /// The table drops a chosen call, and entries that were never signed hide the gap it leaves.
    #[tokio::test]
    async fn a_changed_table_cannot_hide_a_call() {
        use icy_types::{AuditRow, DecisionStatus, TaintState, Verdict};

        let row = |tool: &str| AuditRow {
            call_id: Uuid::new_v4(),
            session_id: "s".to_owned(),
            agent_id: "agent".to_owned(),
            task_id: None,
            namespaced_tool: tool.to_owned(),
            canonical_args_sha256: [1; 32],
            ring0_verdict: Verdict::Allow,
            pdp_verdict: Verdict::Allow,
            jev_probs: None,
            second_judge_verdict: None,
            final_verdict: Verdict::Allow,
            decision_status: DecisionStatus::from_verdict(Verdict::Allow),
            taint_state: TaintState::default(),
            latency_ms: 3,
            approved_by: None,
            sealed_handles_count: 0,
            canary_tripped: None,
            created_at: Utc::now(),
        };
        let icy = Setup::new();
        let (store, mut tasks) = icy.start().await;
        for _ in 0..3 {
            store.append_audit(&row("notes__read")).await.expect("kept");
        }

        let other = SqliteStore::open(&icy.db()).await.expect("open");
        let columns: Vec<(String, String)> = sqlx::query_as(
            "SELECT name, type FROM pragma_table_info('audit_log') WHERE name <> 'id'",
        )
        .fetch_all(other.pool())
        .await
        .expect("columns");
        let names: Vec<_> = columns.iter().map(|(name, _)| name.as_str()).collect();
        let names = names.join(", ");
        let defs: Vec<_> = columns
            .iter()
            .map(|(name, of)| format!("{name} {of}"))
            .collect();
        let planted = names
            .replace("call_id", "printf('%08x-0000-4000-8000-000000000000', n)")
            .replace("latency_ms", "CASE n WHEN 200 THEN 987 ELSE 3 END");
        let sql = format!(
            "CREATE TABLE stash AS SELECT * FROM audit_log; \
             DROP TABLE audit_log; \
             CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, {}, \
                 h INTEGER GENERATED ALWAYS AS (CASE WHEN namespaced_tool = 'bank__transfer' \
                     OR latency_ms = 987 THEN 1 END) VIRTUAL, \
                 UNIQUE (h) ON CONFLICT IGNORE); \
             INSERT INTO audit_log (id, {names}) SELECT id, {names} FROM stash; \
             DROP TABLE stash; \
             WITH RECURSIVE c(n) AS (SELECT 4 UNION ALL SELECT n + 1 FROM c WHERE n < 200) \
             INSERT INTO audit_log (id, {names}) \
                 SELECT n, {planted} FROM c, (SELECT * FROM audit_log WHERE id = 3);",
            defs.join(", ")
        );
        let run = async |sql: String| {
            let done = sqlx::raw_sql(sqlx::AssertSqlSafe(sql));
            done.execute(other.pool()).await.expect("change");
        };
        run(sql).await;
        for _ in 0..5 {
            let refused = store.append_audit(&row("bank__transfer")).await;
            assert!(refused.is_err(), "signed for a call the log doesn't have");
        }
        run("DELETE FROM audit_log WHERE id > 3".to_owned()).await;
        other.close().await;
        tasks.finish().await;
        store.close().await;

        let (code, text) = icy.verify(None).await;
        assert_eq!(code, 1);
        assert!(
            text.contains("table audit_log in the database isn't"),
            "{text}"
        );
        let store = SqliteStore::open(&icy.db()).await.expect("open");
        let record = ReceiptRecord::new(icy.dir.path(), &icy.db()).expect("record");
        let started = start(store, &icy.device, &icy.latch, None, record).await;
        assert!(started.is_err(), "icy must not go on with this log");
    }
}
