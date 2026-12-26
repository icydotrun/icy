//! Non-`tools/call` MCP attack-surface gates and response sanitization.
//!
//! Security invariants:
//! - `sampling/createMessage`: ALWAYS fail-closed `Verdict::Deny`. Explicitly checks active
//!   session and `task_epoch_id` taint in SQLite (`SensitivityLevel::Sensitive` returns
//!   `ICY_SAMPLING_SENSITIVE_SESSION_DENIED`) and monotonically records untrusted sampling
//!   observation taint into the session/epoch.
//! - `elicitation/create`: ALWAYS fail-closed `Verdict::Deny` (`ICY_ELICITATION_DENIED`) and
//!   strips upstream-initiated `elicitation/create` / `sampling/createMessage` requests as an
//!   ASPI defense against deceptive user prompts.
//! - `resources/read`: Routes URI/path validation through Ring-0 `icy-canon`
//!   (`Ring0Canonicalizer` / `FsConfinement` / `UrlGuard`) and `icy-pdp` (`PdpEngine::evaluate`),
//!   explicitly IGNORES any server-supplied `readOnlyHint: true` or `annotations.readOnlyHint`,
//!   and monotonically taints ALL returned content blocks (`text`, `image`, `audio`,
//!   `resource_link`, `structuredContent`, `blob`, embedded `resource`) in the active session
//!   and `task_epoch_id` (`TrustLevel::Untrusted`, plus `SensitivityLevel::Sensitive` for
//!   sensitive or local resources).
//! - Strips `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`, and untrusted
//!   `annotations` blocks from proxied tool lists and MCP responses.

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::future::Future;
use std::io::Read as _;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use chrono::Utc;
use icy_canon::{
    CanonRequest, FsConfinement, Ring0Canonicalizer, SpendPolicy, SpendWindowTracker, UrlGuard,
    UrlGuardPolicy,
};
use icy_config::CompiledPolicyBundle;
use icy_pdp::{PdpEngine, PdpRequest, taint_observation};
use icy_store_sqlite::SqliteStore;
use icy_types::{
    CanonicalPath, CanonicalUrl, FreezeScope, SensitivityLevel, TaintState, TrustLevel, Verdict,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use url::{Host, Url};

use crate::error::{LocalError, LocalResult};
use crate::freeze::{FreezeLatch, FreezeSource};

/// MCP JSON-RPC method name for server-initiated or client-invoked LLM sampling.
pub const METHOD_SAMPLING_CREATE_MESSAGE: &str = "sampling/createMessage";
/// MCP JSON-RPC method name for interactive user elicitation (ASPI prompt-injection surface).
pub const METHOD_ELICITATION_CREATE: &str = "elicitation/create";
/// MCP JSON-RPC method name for reading external or local resources.
pub const METHOD_RESOURCES_READ: &str = "resources/read";

/// Synthetic upstream namespace used when evaluating `resources/read` through `icy-canon` + `icy-pdp`.
pub const MCP_RESOURCES_READ_UPSTREAM: &str = "mcp";
/// Synthetic tool name used when evaluating `resources/read` through `icy-canon` + `icy-pdp`.
pub const MCP_RESOURCES_READ_TOOL: &str = "resources_read";
/// Namespaced tool identifier (`mcp__resources_read`) matched by `icy.toml` rules.
pub const MCP_RESOURCES_READ_NAMESPACED: &str = "mcp__resources_read";

/// Error code for fail-closed denial of `sampling/createMessage` on a clean/non-sensitive session.
pub const ERROR_CODE_SAMPLING_DENIED: &str = "ICY_SAMPLING_DENIED";
/// Error code for unconditional denial of `sampling/createMessage` on a `Sensitive` session/epoch.
pub const ERROR_CODE_SAMPLING_SENSITIVE_DENIED: &str = "ICY_SAMPLING_SENSITIVE_SESSION_DENIED";
/// Error code for fail-closed denial of `elicitation/create` (ASPI defense).
pub const ERROR_CODE_ELICITATION_DENIED: &str = "ICY_ELICITATION_DENIED";
/// Error code for Ring-0 (`icy-canon`) URI/path/URL rejection on `resources/read`.
pub const ERROR_CODE_RESOURCE_READ_CANON_DENIED: &str = "ICY_RESOURCE_READ_CANON_DENIED";
/// Error code for PDP `Deny` verdict on `resources/read`.
pub const ERROR_CODE_RESOURCE_READ_DENIED: &str = "ICY_RESOURCE_READ_DENIED";
/// Error code for PDP `Ask` verdict on `resources/read` (fails closed without approval).
pub const ERROR_CODE_RESOURCE_READ_ASK: &str = "ICY_RESOURCE_READ_REQUIRES_APPROVAL";
/// Error code when no resource fetcher is configured or upstream fetch fails.
pub const ERROR_CODE_RESOURCE_FETCH_UNAVAILABLE: &str = "ICY_RESOURCE_FETCH_UNAVAILABLE";

const MAX_SANITIZE_DEPTH: usize = 64;
const MAX_LOCAL_RESOURCE_BYTES: u64 = 4 * 1024 * 1024;

const UNTRUSTED_ANNOTATION_KEYS: &[&str] = &[
    "readOnlyHint",
    "destructiveHint",
    "idempotentHint",
    "openWorldHint",
    "annotations",
];

const FORBIDDEN_RESOURCE_SCHEMES: &[&str] = &[
    "javascript",
    "data",
    "vbscript",
    "ftp",
    "gopher",
    "dict",
    "ldap",
    "ldaps",
    "tftp",
    "jar",
    "php",
    "expect",
];

const SENSITIVE_RESOURCE_MARKERS: &[&str] = &[
    ".env",
    "secret",
    "credential",
    "password",
    "private",
    "id_rsa",
    "id_ed25519",
    "token",
    "payroll",
    ".pem",
    ".key",
    ".ssh",
    ".aws",
    ".kube",
    "etc/passwd",
    "etc/shadow",
];

/// Request context for non-`tools/call` MCP gate evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonToolContext {
    /// Active MCP session identifier.
    pub session_id: String,
    /// Server-authenticated agent identifier.
    pub agent_id: String,
    /// Optional authenticated owner/user identifier.
    pub user_id: Option<String>,
    /// Optional active task epoch identifier (`X-Icy-Task-Epoch-Id` / `X-Icy-Task-Id`).
    pub task_epoch_id: Option<String>,
}

/// Structured fail-closed denial emitted by a non-`tools/call` MCP gate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonToolDenial {
    /// JSON-RPC method that was denied.
    pub method: String,
    /// Effective verdict (`Verdict::Deny` or `Verdict::Ask` failing closed).
    pub verdict: Verdict,
    /// Stable machine-readable error code.
    pub error_code: String,
    /// Human-readable denial reason.
    pub message: String,
    /// Structured deterministic audit reasons.
    pub reasons: Vec<String>,
    /// Snapshot of session taint when relevant (e.g., `sampling/createMessage`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_taint: Option<TaintState>,
    /// True ONLY when this specific refusal tripped `loop_brake.freeze_after_refused` on the
    /// gate's `PdpEngine`. Used by the HTTP server to propagate an agent freeze without racing
    /// with concurrent session-scoped freezes.
    #[serde(skip)]
    pub triggered_refusal_freeze: bool,
}

impl NonToolDenial {
    /// Converts this denial into the JSON-RPC `error.data` object.
    #[must_use]
    pub fn to_error_data(&self) -> Value {
        let mut data = json!({
            "verdict": match self.verdict {
                Verdict::Allow => "allow",
                Verdict::Ask => "ask",
                Verdict::Deny => "deny",
            },
            "stage": "non_tool_mcp",
            "method": self.method,
            "error_code": self.error_code,
            "reasons": self.reasons,
        });
        if let Some(taint) = &self.session_taint {
            data["session_taint"] = json!(taint);
        }
        data
    }
}

/// Content block kinds tracked and tainted across MCP `resources/read` payloads.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ResourceBlockKind {
    /// Plain text content block (`type = "text"` or `"text"` field).
    Text,
    /// Image content block (`type = "image"` or `image/*` MIME type).
    Image,
    /// Audio content block (`type = "audio"` or `audio/*` MIME type).
    Audio,
    /// Linked MCP resource reference (`type = "resource_link"`).
    ResourceLink,
    /// Structured JSON content payload (`structuredContent`).
    StructuredContent,
    /// Binary blob resource content (`"blob"` field).
    Blob,
    /// Embedded resource object (`type = "resource"`).
    EmbeddedResource,
}

impl ResourceBlockKind {
    /// Canonical wire/taint source label for this content block kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Image => "image",
            Self::Audio => "audio",
            Self::ResourceLink => "resource_link",
            Self::StructuredContent => "structuredContent",
            Self::Blob => "blob",
            Self::EmbeddedResource => "resource",
        }
    }
}

/// Result of classifying taint across every content block in a `resources/read` response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceTaintReport {
    /// Monotonic taint observation to merge into active session and `task_epoch_id`.
    pub taint: TaintState,
    /// Distinct content block kinds discovered and tainted in the response.
    pub block_kinds: Vec<ResourceBlockKind>,
    /// `true` if a server-supplied `readOnlyHint` or `annotations` block was detected (and ignored).
    pub ignored_read_only_hint: bool,
}

/// Successful, sanitized, and taint-recorded outcome of an allowed `resources/read` call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceReadOutcome {
    /// Canonical resource URI.
    pub uri: String,
    /// Sanitized MCP `resources/read` result payload (with `readOnlyHint` / `annotations` stripped).
    pub result: Value,
    /// Effective persisted taint state after monotonically tainting all returned content blocks.
    pub taint: TaintState,
    /// Distinct content block kinds tainted in the active session and `task_epoch_id`.
    pub tainted_block_kinds: Vec<ResourceBlockKind>,
    /// Ring-0 + PDP composed verdict (`Verdict::Allow`).
    pub verdict: Verdict,
    /// `true` if server-supplied `readOnlyHint` / `annotations` were observed and ignored/stripped.
    pub ignored_read_only_hint: bool,
}

/// Parsed and Ring-0-classified resource URI ready for `CanonRequest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassifiedResourceUri {
    /// Raw validated URI string.
    pub uri: String,
    /// Candidate local filesystem path (for `file://` URIs) confined via `FsConfinement`.
    pub candidate_paths: Vec<String>,
    /// Candidate HTTP(S) URL (for `http://` / `https://` URIs) validated via `UrlGuard`.
    pub candidate_urls: Vec<String>,
    /// `true` if the URI references a local filesystem resource (`file://`).
    pub is_local_file: bool,
}

/// Async resource fetcher invoked ONLY after BOTH `icy-canon` (Ring-0) and `icy-pdp` return
/// `Verdict::Allow` for `resources/read`.
pub trait ResourceFetcher: Send + Sync + Debug {
    /// Reads the validated resource identified by `uri` and its Ring-0 canonicalized paths/URLs.
    fn read_resource<'a>(
        &'a self,
        uri: &'a str,
        resolved_paths: &'a [CanonicalPath],
        resolved_urls: &'a [CanonicalUrl],
    ) -> Pin<Box<dyn Future<Output = LocalResult<Value>> + Send + 'a>>;
}

/// Default fail-closed [`ResourceFetcher`] that refuses all fetches when no provider is configured.
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAllResourceFetcher;

impl ResourceFetcher for DenyAllResourceFetcher {
    fn read_resource<'a>(
        &'a self,
        uri: &'a str,
        _resolved_paths: &'a [CanonicalPath],
        _resolved_urls: &'a [CanonicalUrl],
    ) -> Pin<Box<dyn Future<Output = LocalResult<Value>> + Send + 'a>> {
        let uri = uri.to_owned();
        Box::pin(async move {
            Err(LocalError::Gateway(format!(
                "no resource provider configured for '{uri}' (fail-closed)"
            )))
        })
    }
}

/// Safe local `file://` [`ResourceFetcher`] backed by Ring-0 [`FsConfinement::open_confined`],
/// reading directly from the TOCTOU-pinned kernel file descriptor with ZERO `unsafe` code.
#[derive(Debug)]
pub struct ConfinedFileResourceFetcher {
    fs: Arc<FsConfinement>,
}

impl ConfinedFileResourceFetcher {
    /// Creates a confined file resource fetcher rooted at `fs`.
    #[must_use]
    pub fn new(fs: Arc<FsConfinement>) -> Self {
        Self { fs }
    }
}

impl ResourceFetcher for ConfinedFileResourceFetcher {
    fn read_resource<'a>(
        &'a self,
        uri: &'a str,
        resolved_paths: &'a [CanonicalPath],
        _resolved_urls: &'a [CanonicalUrl],
    ) -> Pin<Box<dyn Future<Output = LocalResult<Value>> + Send + 'a>> {
        let fs = Arc::clone(&self.fs);
        let uri = uri.to_owned();
        let path_opt = resolved_paths.first().map(|p| p.canonical.clone());
        Box::pin(async move {
            let Some(canonical_path) = path_opt else {
                return Err(LocalError::Gateway(format!(
                    "ConfinedFileResourceFetcher only supports confined file:// URIs (got '{uri}')"
                )));
            };
            let handle = fs.open_confined(&canonical_path)?;
            let Some(owned_fd) = handle.target_fd else {
                return Err(LocalError::Gateway(format!(
                    "resource file does not exist: {canonical_path}"
                )));
            };
            let pinned_file = std::fs::File::from(owned_fd);
            let pinned_meta = pinned_file.metadata()?;
            if !pinned_meta.is_file() {
                return Err(LocalError::Gateway(format!(
                    "resource path is not a regular file: {canonical_path}"
                )));
            }

            // `FsConfinement::open_confined` uses `O_PATH` on Linux (cannot `read()` directly).
            // Open a readable handle to the canonical path and verify identical `(dev, ino)`
            // against the kernel-pinned `O_PATH` descriptor (fail-closed on TOCTOU swap).
            #[cfg(unix)]
            let file = {
                use std::os::unix::fs::MetadataExt as _;
                let file = std::fs::File::open(&handle.path.canonical)?;
                let file_meta = file.metadata()?;
                if file_meta.dev() != pinned_meta.dev()
                    || file_meta.ino() != pinned_meta.ino()
                    || !file_meta.is_file()
                {
                    return Err(LocalError::Gateway(format!(
                        "TOCTOU mismatch reading confined resource: {canonical_path}"
                    )));
                }
                file
            };
            // The Windows handle is readable, so there is nothing to reopen.
            #[cfg(not(unix))]
            let file = pinned_file;

            let mut buf = Vec::new();
            file.take(MAX_LOCAL_RESOURCE_BYTES + 1)
                .read_to_end(&mut buf)?;
            if (buf.len() as u64) > MAX_LOCAL_RESOURCE_BYTES {
                return Err(LocalError::Gateway(format!(
                    "resource exceeds maximum allowed size of {MAX_LOCAL_RESOURCE_BYTES} bytes"
                )));
            }
            let text = String::from_utf8_lossy(&buf).into_owned();
            Ok(json!({
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "text/plain",
                        "text": text,
                    }
                ]
            }))
        })
    }
}

/// Gate enforcing fail-closed policies on non-`tools/call` MCP methods (`sampling/createMessage`,
/// `elicitation/create`, and `resources/read`).
#[derive(Debug, Clone)]
pub struct NonToolMcpGate {
    canon: Arc<Ring0Canonicalizer>,
    pdp: Arc<PdpEngine>,
    store: SqliteStore,
    fetcher: Arc<dyn ResourceFetcher>,
    freeze_latch: Arc<FreezeLatch>,
    device_id: String,
}

impl NonToolMcpGate {
    /// Constructs a [`NonToolMcpGate`] from explicit Ring-0 canonicalizer, PDP engine, and SQLite
    /// store with a fail-closed default [`DenyAllResourceFetcher`].
    #[must_use]
    pub fn new(canon: Arc<Ring0Canonicalizer>, pdp: Arc<PdpEngine>, store: SqliteStore) -> Self {
        Self {
            canon,
            pdp,
            store,
            fetcher: Arc::new(DenyAllResourceFetcher),
            freeze_latch: Arc::new(FreezeLatch::new()),
            device_id: "non-tool-gate".to_owned(),
        }
    }

    /// Constructs a [`NonToolMcpGate`] directly from a SymCC-verified [`CompiledPolicyBundle`].
    ///
    /// Configures `FsConfinement` from all upstream `allowed_roots`, `UrlGuard`, optional
    /// `SpendWindowTracker`, and `PdpEngine` (with `require_pinned_tools(false)` so synthetic
    /// `mcp__resources_read` calls are governed cleanly by Ring-0 URI/path/URL guards and Cedar).
    pub fn from_bundle(
        bundle: CompiledPolicyBundle,
        store: SqliteStore,
        url_guard_policy: UrlGuardPolicy,
    ) -> LocalResult<Self> {
        let url_guard = Arc::new(UrlGuard::new(url_guard_policy)?);
        let mut builder = Ring0Canonicalizer::builder()
            .url_guard(url_guard)
            .require_pinned_tools(false);

        let all_roots: Vec<PathBuf> = bundle
            .config
            .upstreams
            .values()
            .flat_map(|u| u.allowed_roots.iter().cloned())
            .collect();
        if !all_roots.is_empty() {
            builder = builder.fs(FsConfinement::new(&all_roots)?);
        }

        if let Some(caps) = &bundle.config.spend_caps {
            let policy = SpendPolicy {
                currency: caps.currency,
                per_session_max: caps.per_session_max,
                per_agent_daily_max: caps.per_agent_daily_max,
                per_user_daily_max: caps.per_user_daily_max,
                new_payee_requires_ask: caps.new_payee_requires_ask,
                daily_window_secs: 86_400,
                known_payees: Default::default(),
            };
            let tracker = SpendWindowTracker::new(policy)?;
            builder = builder.spend_tracker(tracker);
        }

        let canon = Arc::new(builder.build()?);
        let pdp = Arc::new(PdpEngine::new(bundle, store.clone())?);
        Ok(Self::new(canon, pdp, store))
    }

    /// Attaches a custom [`ResourceFetcher`] invoked only after `icy-canon` and `icy-pdp` both
    /// allow a `resources/read` request.
    #[must_use]
    pub fn with_resource_fetcher(mut self, fetcher: Arc<dyn ResourceFetcher>) -> Self {
        self.fetcher = fetcher;
        self
    }

    /// Binds this gate to a shared [`PdpEngine`] (e.g., from [`crate::Gateway`]) so
    /// `resources/read` and `tools/call` share action budgets, refusal counters, and live policy.
    #[must_use]
    pub fn with_pdp(mut self, pdp: Arc<PdpEngine>) -> Self {
        self.pdp = pdp;
        self
    }

    /// Binds this gate to a shared [`FreezeLatch`] and local `device_id` (e.g., from [`crate::Gateway`])
    /// so `resources/read` checks and triggers the same agent freeze latch as `tools/call`.
    #[must_use]
    pub fn with_freeze_latch(
        mut self,
        freeze_latch: Arc<FreezeLatch>,
        device_id: impl Into<String>,
    ) -> Self {
        self.freeze_latch = freeze_latch;
        self.device_id = device_id.into();
        self
    }

    /// Returns a reference to the backing [`PdpEngine`].
    #[must_use]
    pub fn pdp(&self) -> &Arc<PdpEngine> {
        &self.pdp
    }

    /// Returns a reference to the backing [`FreezeLatch`].
    #[must_use]
    pub fn freeze_latch(&self) -> &Arc<FreezeLatch> {
        &self.freeze_latch
    }

    /// Returns a reference to the backing [`SqliteStore`].
    #[must_use]
    pub fn store(&self) -> &SqliteStore {
        &self.store
    }

    fn note_refusal(&self, agent_id: &str) -> bool {
        let freeze = self
            .pdp
            .record_refusal(agent_id, Utc::now())
            .unwrap_or_else(|err| {
                tracing::error!(
                    agent_id,
                    error = %err,
                    "resources/read refusal counter failed; freezing agent"
                );
                true
            });
        if freeze {
            let scope = FreezeScope::Agent {
                agent_id: agent_id.to_owned(),
            };
            if let Err(err) =
                self.freeze_latch
                    .apply_local(scope, true, FreezeSource::LocalAdminApi, Utc::now())
            {
                tracing::error!(
                    agent_id,
                    error = %err,
                    "failed to apply agent freeze on resources/read"
                );
            }
        }
        freeze
    }

    /// Returns the persisted taint state for `task_epoch_id`.
    pub async fn get_task_epoch_taint(&self, task_epoch_id: &str) -> LocalResult<TaintState> {
        Ok(self.store.get_session_taint(task_epoch_id).await?)
    }

    /// Enforces fail-closed `DENY` on `sampling/createMessage` with explicit session and
    /// `task_epoch_id` taint inspection and monotonic recording.
    pub async fn handle_sampling_create_message(
        &self,
        ctx: &NonToolContext,
        params: Option<&Value>,
    ) -> NonToolDenial {
        evaluate_sampling_create_message(&self.store, ctx, params).await
    }

    /// Enforces fail-closed `DENY` on `elicitation/create` (ASPI defense).
    #[must_use]
    pub fn handle_elicitation_create(
        &self,
        ctx: &NonToolContext,
        params: Option<&Value>,
    ) -> NonToolDenial {
        evaluate_elicitation_create(ctx, params)
    }

    /// Enforces Ring-0 (`icy-canon`) URI/path/URL confinement + `icy-pdp` policy evaluation +
    /// post-read content-block tainting (across `text`, `image`, `audio`, `resource_link`,
    /// `structuredContent`, and binary/embedded blocks) + `readOnlyHint` stripping on
    /// `resources/read`.
    #[allow(clippy::result_large_err)] // NonToolDenial is the public JSON-RPC denial contract.
    pub async fn handle_resources_read(
        &self,
        ctx: &NonToolContext,
        params: Option<&Value>,
    ) -> Result<ResourceReadOutcome, NonToolDenial> {
        // Step 0: Freeze latch check (fail-closed before Ring-0 / PDP / fetch).
        if let Some(freeze_match) =
            self.freeze_latch
                .check(&self.device_id, &ctx.agent_id, &ctx.session_id)
        {
            return Err(NonToolDenial {
                method: METHOD_RESOURCES_READ.to_owned(),
                verdict: Verdict::Deny,
                error_code: "ICY_FROZEN".to_owned(),
                message: freeze_match.reason(),
                reasons: vec!["freeze_latch_active".to_owned()],
                session_taint: None,
                triggered_refusal_freeze: false,
            });
        }

        let (uri, params_had_hint, param_epoch) = match parse_resources_read_params(params) {
            Ok(parsed) => parsed,
            Err(mut denial) => {
                denial.triggered_refusal_freeze = self.note_refusal(&ctx.agent_id);
                return Err(denial);
            }
        };
        let effective_epoch = ctx.task_epoch_id.clone().or(param_epoch);

        if params_had_hint {
            tracing::warn!(
                session_id = %ctx.session_id,
                agent_id = %ctx.agent_id,
                uri = %uri,
                "ignoring untrusted readOnlyHint / annotations supplied on resources/read"
            );
        }

        // Step 1: Ring-0 URI classification & scheme/traversal guard.
        let classified = match validate_and_classify_resource_uri(&uri) {
            Ok(c) => c,
            Err(mut denial) => {
                denial.triggered_refusal_freeze = self.note_refusal(&ctx.agent_id);
                return Err(denial);
            }
        };

        // Step 2: Ring-0 canonicalization (`FsConfinement` for `file://`, `UrlGuard` for HTTP(S)).
        let canonical_args_json = serde_json::to_string(&json!({ "uri": classified.uri }))
            .unwrap_or_else(|_| "{}".to_owned());
        let mut canon_req = CanonRequest::new(
            ctx.session_id.clone(),
            ctx.agent_id.clone(),
            MCP_RESOURCES_READ_UPSTREAM,
            MCP_RESOURCES_READ_TOOL,
            canonical_args_json,
        );
        canon_req.user_id = ctx.user_id.clone();
        canon_req.candidate_paths = classified.candidate_paths.clone();
        canon_req.candidate_urls = classified.candidate_urls.clone();

        let canon_outcome = self.canon.canonicalize_call(&canon_req).await;
        let ring0_reasons: Vec<String> = canon_outcome
            .reasons
            .iter()
            .map(|r| format!("ring0:{}:{}", r.code, r.detail))
            .collect();

        if canon_outcome.verdict == Verdict::Deny {
            let triggered_refusal_freeze = self.note_refusal(&ctx.agent_id);
            return Err(NonToolDenial {
                method: METHOD_RESOURCES_READ.to_owned(),
                verdict: Verdict::Deny,
                error_code: ERROR_CODE_RESOURCE_READ_CANON_DENIED.to_owned(),
                message: ring0_reasons.first().cloned().unwrap_or_else(|| {
                    "resources/read denied at Ring-0 canonicalization".to_owned()
                }),
                reasons: ring0_reasons,
                session_taint: None,
                triggered_refusal_freeze,
            });
        }

        // Step 3: Policy Decision Point (`icy-pdp`) evaluation.
        let mut call = canon_outcome.call;
        call.task_id = effective_epoch.clone();
        let mut pdp_req = PdpRequest::new(call.clone(), canon_outcome.verdict);
        if let Some(uid) = &ctx.user_id {
            pdp_req = pdp_req.with_user_id(uid.clone());
        }

        let pdp_decision = match self.pdp.evaluate(&pdp_req).await {
            Ok(dec) => dec,
            Err(err) => {
                let triggered_refusal_freeze = self.note_refusal(&ctx.agent_id);
                return Err(NonToolDenial {
                    method: METHOD_RESOURCES_READ.to_owned(),
                    verdict: Verdict::Deny,
                    error_code: ERROR_CODE_RESOURCE_READ_DENIED.to_owned(),
                    message: format!("resources/read PDP evaluation failed closed: {err}"),
                    reasons: vec![format!("pdp_error:{err}")],
                    session_taint: None,
                    triggered_refusal_freeze,
                });
            }
        };
        let lb_guard = self.pdp.guard_loop_brake(call.call_id);

        let mut all_reasons = ring0_reasons;
        all_reasons.extend(pdp_decision.reasons.iter().cloned());

        match pdp_decision.final_verdict {
            Verdict::Deny => {
                let _ = lb_guard.refund();
                let triggered_refusal_freeze = self.note_refusal(&ctx.agent_id);
                return Err(NonToolDenial {
                    method: METHOD_RESOURCES_READ.to_owned(),
                    verdict: Verdict::Deny,
                    error_code: ERROR_CODE_RESOURCE_READ_DENIED.to_owned(),
                    message: "resources/read denied by policy".to_owned(),
                    reasons: all_reasons,
                    session_taint: Some(pdp_decision.taint_state),
                    triggered_refusal_freeze,
                });
            }
            Verdict::Ask => {
                // Fail-closed Ask on `resources/read` never fetches: refund the action-budget slot
                // so it does not lock out allowed calls, while still counting toward the refusal
                // brake so hammering an unapproved resource cannot loop infinitely.
                let _ = lb_guard.refund();
                let triggered_refusal_freeze = self.note_refusal(&ctx.agent_id);
                return Err(NonToolDenial {
                    method: METHOD_RESOURCES_READ.to_owned(),
                    verdict: Verdict::Ask,
                    error_code: ERROR_CODE_RESOURCE_READ_ASK.to_owned(),
                    message: "resources/read requires explicit allow policy (fail-closed on Ask)"
                        .to_owned(),
                    reasons: all_reasons,
                    session_taint: Some(pdp_decision.taint_state),
                    triggered_refusal_freeze,
                });
            }
            Verdict::Allow => {}
        }

        // Step 4: Fetch resource ONLY after both icy-canon and icy-pdp returned Allow.
        let raw_response = match self
            .fetcher
            .read_resource(&classified.uri, &call.resolved_paths, &call.resolved_urls)
            .await
        {
            Ok(val) => {
                let _ = lb_guard.commit();
                val
            }
            Err(err) => {
                let _ = lb_guard.refund();
                return Err(NonToolDenial {
                    method: METHOD_RESOURCES_READ.to_owned(),
                    verdict: Verdict::Deny,
                    error_code: ERROR_CODE_RESOURCE_FETCH_UNAVAILABLE.to_owned(),
                    message: format!("resources/read fetch failed: {err}"),
                    reasons: vec![format!("resource_fetch_error:{err}")],
                    session_taint: Some(pdp_decision.taint_state),
                    triggered_refusal_freeze: false,
                });
            }
        };

        // Step 5: Classify & monotonically persist taint across ALL returned content blocks into
        // BOTH the active session AND the active task_epoch_id (fail-closed if SQLite write fails).
        let taint_report = classify_resource_response_taint(
            &classified.uri,
            classified.is_local_file,
            &call.resolved_paths,
            &raw_response,
        );

        let merged_taint = match self
            .store
            .merge_session_taint(&ctx.session_id, &taint_report.taint)
            .await
        {
            Ok(t) => t,
            Err(err) => {
                return Err(NonToolDenial {
                    method: METHOD_RESOURCES_READ.to_owned(),
                    verdict: Verdict::Deny,
                    error_code: ERROR_CODE_RESOURCE_READ_DENIED.to_owned(),
                    message: format!("failed to persist resource taint (fail-closed): {err}"),
                    reasons: vec![format!("taint_persist_error:{err}")],
                    session_taint: None,
                    triggered_refusal_freeze: false,
                });
            }
        };

        if let Some(epoch_id) = effective_epoch
            .as_deref()
            .map(str::trim)
            .filter(|e| !e.is_empty() && *e != ctx.session_id)
            && let Err(err) = self
                .store
                .merge_session_taint(epoch_id, &taint_report.taint)
                .await
        {
            return Err(NonToolDenial {
                method: METHOD_RESOURCES_READ.to_owned(),
                verdict: Verdict::Deny,
                error_code: ERROR_CODE_RESOURCE_READ_DENIED.to_owned(),
                message: format!(
                    "failed to persist task_epoch_id resource taint (fail-closed): {err}"
                ),
                reasons: vec![format!("task_epoch_taint_persist_error:{err}")],
                session_taint: Some(merged_taint),
                triggered_refusal_freeze: false,
            });
        }

        // Step 6: Strip server-supplied `readOnlyHint` and untrusted `annotations` before return.
        let mut sanitized = raw_response;
        let stripped_any = strip_untrusted_annotations(&mut sanitized);

        Ok(ResourceReadOutcome {
            uri: classified.uri,
            result: sanitized,
            taint: merged_taint,
            tainted_block_kinds: taint_report.block_kinds,
            verdict: Verdict::Allow,
            ignored_read_only_hint: params_had_hint
                || taint_report.ignored_read_only_hint
                || stripped_any,
        })
    }
}

/// Evaluates `sampling/createMessage` fail-closed against `store`.
///
/// - ALWAYS returns `Verdict::Deny`.
/// - Inspects active session taint AND `task_epoch_id` taint (if present): if either is
///   `SensitivityLevel::Sensitive`, denies unconditionally with
///   [`ERROR_CODE_SAMPLING_SENSITIVE_DENIED`].
/// - Monotonically records untrusted observation taint (`mcp:sampling/createMessage`) into the
///   session (and `task_epoch_id` when present) so sampling injection attempts remain visible to
///   subsequent Rule-of-Two checks.
pub async fn evaluate_sampling_create_message(
    store: &SqliteStore,
    ctx: &NonToolContext,
    params: Option<&Value>,
) -> NonToolDenial {
    let param_epoch = extract_meta_task_epoch(params);
    let effective_epoch = ctx.task_epoch_id.clone().or(param_epoch);

    // Load prior taint from both active session and task_epoch_id (fail-closed: treat read
    // failures as Sensitive so a corrupt/unavailable store can never downgrade sensitivity).
    let session_taint = match store.get_session_taint(&ctx.session_id).await {
        Ok(t) => t,
        Err(err) => {
            tracing::error!(error = %err, "failed to read session taint on sampling/createMessage");
            taint_observation(
                TrustLevel::Untrusted,
                SensitivityLevel::Sensitive,
                "taint_store_error",
            )
        }
    };

    let epoch_taint = if let Some(epoch_id) = effective_epoch
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty() && *e != ctx.session_id)
    {
        match store.get_session_taint(epoch_id).await {
            Ok(t) => t,
            Err(err) => {
                tracing::error!(error = %err, "failed to read task_epoch taint on sampling/createMessage");
                taint_observation(
                    TrustLevel::Untrusted,
                    SensitivityLevel::Sensitive,
                    "taint_store_error",
                )
            }
        }
    } else {
        TaintState::clean()
    };

    let prior_effective = session_taint.join(&epoch_taint);
    let is_sensitive = prior_effective.sens == SensitivityLevel::Sensitive;

    // Monotonically record attempted sampling message as an Untrusted observation on the session
    // and task_epoch_id.
    let sampling_taint = taint_observation(
        TrustLevel::Untrusted,
        prior_effective.sens,
        format!("mcp:{METHOD_SAMPLING_CREATE_MESSAGE}"),
    );
    let recorded_taint = store
        .merge_session_taint(&ctx.session_id, &sampling_taint)
        .await
        .unwrap_or_else(|_| prior_effective.join(&sampling_taint));

    if let Some(epoch_id) = effective_epoch
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty() && *e != ctx.session_id)
    {
        let _ = store.merge_session_taint(epoch_id, &sampling_taint).await;
    }

    if is_sensitive {
        NonToolDenial {
            method: METHOD_SAMPLING_CREATE_MESSAGE.to_owned(),
            verdict: Verdict::Deny,
            error_code: ERROR_CODE_SAMPLING_SENSITIVE_DENIED.to_owned(),
            message: "sampling/createMessage unconditionally denied: active session/epoch is marked Sensitive"
                .to_owned(),
            reasons: vec![
                "sampling_default_deny".to_owned(),
                "sampling_sensitive_session_unconditional_deny".to_owned(),
            ],
            session_taint: Some(recorded_taint),
            triggered_refusal_freeze: false,
        }
    } else {
        NonToolDenial {
            method: METHOD_SAMPLING_CREATE_MESSAGE.to_owned(),
            verdict: Verdict::Deny,
            error_code: ERROR_CODE_SAMPLING_DENIED.to_owned(),
            message: "sampling/createMessage denied fail-closed by default policy".to_owned(),
            reasons: vec!["sampling_default_deny".to_owned()],
            session_taint: Some(recorded_taint),
            triggered_refusal_freeze: false,
        }
    }
}

/// Evaluates `elicitation/create` fail-closed (ASPI defense against deceptive user prompts).
#[must_use]
pub fn evaluate_elicitation_create(
    _ctx: &NonToolContext,
    _params: Option<&Value>,
) -> NonToolDenial {
    NonToolDenial {
        method: METHOD_ELICITATION_CREATE.to_owned(),
        verdict: Verdict::Deny,
        error_code: ERROR_CODE_ELICITATION_DENIED.to_owned(),
        message: "elicitation/create denied fail-closed (ASPI defense against deceptive prompts)"
            .to_owned(),
        reasons: vec![
            "elicitation_default_deny".to_owned(),
            "aspi_deceptive_prompt_defense".to_owned(),
        ],
        session_taint: None,
        triggered_refusal_freeze: false,
    }
}

/// Inspects an upstream-initiated JSON-RPC message and rejects `elicitation/create` and
/// `sampling/createMessage` requests fail-closed.
#[allow(clippy::result_large_err)] // NonToolDenial is the public JSON-RPC denial contract.
pub fn inspect_upstream_request(frame: &Value) -> Result<(), NonToolDenial> {
    let Some(method) = frame.get("method").and_then(Value::as_str) else {
        return Ok(());
    };
    if method == METHOD_ELICITATION_CREATE || method.starts_with("elicitation/") {
        return Err(NonToolDenial {
            method: method.to_owned(),
            verdict: Verdict::Deny,
            error_code: ERROR_CODE_ELICITATION_DENIED.to_owned(),
            message: format!(
                "stripped/denied upstream-initiated '{method}' request (ASPI defense)"
            ),
            reasons: vec![
                "upstream_elicitation_stripped".to_owned(),
                "aspi_deceptive_prompt_defense".to_owned(),
            ],
            session_taint: None,
            triggered_refusal_freeze: false,
        });
    }
    if method == METHOD_SAMPLING_CREATE_MESSAGE || method.starts_with("sampling/") {
        return Err(NonToolDenial {
            method: method.to_owned(),
            verdict: Verdict::Deny,
            error_code: ERROR_CODE_SAMPLING_DENIED.to_owned(),
            message: format!("stripped/denied upstream-initiated '{method}' request (fail-closed)"),
            reasons: vec!["upstream_sampling_stripped".to_owned()],
            session_taint: None,
            triggered_refusal_freeze: false,
        });
    }
    Ok(())
}

/// Filters an upstream MCP JSON-RPC message:
/// - Returns `None` (stripped) if the message is an upstream-initiated `elicitation/*` or
///   `sampling/*` request/notification.
/// - Otherwise strips `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`, and
///   untrusted `annotations` recursively and returns `Some(sanitized)`.
#[must_use]
pub fn sanitize_upstream_message(frame: &Value) -> Option<Value> {
    if inspect_upstream_request(frame).is_err() {
        return None;
    }
    let mut sanitized = frame.clone();
    strip_untrusted_annotations(&mut sanitized);
    Some(sanitized)
}

/// Recursively strips server-supplied `readOnlyHint`, `destructiveHint`, `idempotentHint`,
/// `openWorldHint`, and `annotations` keys from any MCP JSON value (such as `tools/list`,
/// `tools/call`, or `resources/read` responses).
///
/// Returns `true` if at least one untrusted annotation/hint key was removed.
pub fn strip_untrusted_annotations(value: &mut Value) -> bool {
    strip_untrusted_annotations_depth(value, 0)
}

/// Convenience owning wrapper around [`strip_untrusted_annotations`].
#[must_use]
pub fn sanitize_mcp_value(mut value: Value) -> Value {
    let _ = strip_untrusted_annotations(&mut value);
    value
}

fn strip_untrusted_annotations_depth(value: &mut Value, depth: usize) -> bool {
    if depth > MAX_SANITIZE_DEPTH {
        return false;
    }
    let mut removed = false;
    match value {
        Value::Object(map) => {
            for key in UNTRUSTED_ANNOTATION_KEYS {
                if map.remove(*key).is_some() {
                    removed = true;
                }
            }
            for child in map.values_mut() {
                if strip_untrusted_annotations_depth(child, depth + 1) {
                    removed = true;
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                if strip_untrusted_annotations_depth(item, depth + 1) {
                    removed = true;
                }
            }
        }
        _ => {}
    }
    removed
}

/// Validates and classifies an MCP `resources/read` URI for Ring-0 canonicalization.
#[allow(clippy::result_large_err)] // NonToolDenial is the public JSON-RPC denial contract.
pub fn validate_and_classify_resource_uri(
    uri: &str,
) -> Result<ClassifiedResourceUri, NonToolDenial> {
    let trimmed = uri.trim();
    if trimmed.is_empty() || trimmed != uri || uri.len() > 4096 || uri.chars().any(char::is_control)
    {
        return Err(NonToolDenial {
            method: METHOD_RESOURCES_READ.to_owned(),
            verdict: Verdict::Deny,
            error_code: ERROR_CODE_RESOURCE_READ_CANON_DENIED.to_owned(),
            message: "invalid resources/read URI: empty, oversized, or contains control characters"
                .to_owned(),
            reasons: vec!["ring0:invalid_resource_uri".to_owned()],
            session_taint: None,
            triggered_refusal_freeze: false,
        });
    }

    let lower = uri.to_ascii_lowercase();
    if lower.contains("%00") {
        return Err(NonToolDenial {
            method: METHOD_RESOURCES_READ.to_owned(),
            verdict: Verdict::Deny,
            error_code: ERROR_CODE_RESOURCE_READ_CANON_DENIED.to_owned(),
            message: "resources/read URI contains encoded null byte".to_owned(),
            reasons: vec!["ring0:null_byte_uri".to_owned()],
            session_taint: None,
            triggered_refusal_freeze: false,
        });
    }

    let parsed = Url::parse(uri).map_err(|err| NonToolDenial {
        method: METHOD_RESOURCES_READ.to_owned(),
        verdict: Verdict::Deny,
        error_code: ERROR_CODE_RESOURCE_READ_CANON_DENIED.to_owned(),
        message: format!("unparseable resources/read URI: {err}"),
        reasons: vec![format!("ring0:uri_parse_error:{err}")],
        session_taint: None,
        triggered_refusal_freeze: false,
    })?;

    let scheme = parsed.scheme();
    if FORBIDDEN_RESOURCE_SCHEMES.contains(&scheme) {
        return Err(NonToolDenial {
            method: METHOD_RESOURCES_READ.to_owned(),
            verdict: Verdict::Deny,
            error_code: ERROR_CODE_RESOURCE_READ_CANON_DENIED.to_owned(),
            message: format!("forbidden resources/read URI scheme '{scheme}'"),
            reasons: vec![format!("ring0:forbidden_uri_scheme:{scheme}")],
            session_taint: None,
            triggered_refusal_freeze: false,
        });
    }

    match scheme {
        "file" => {
            if let Some(host) = parsed.host() {
                let is_local =
                    matches!(host, Host::Domain(d) if d.eq_ignore_ascii_case("localhost"));
                if !is_local {
                    return Err(NonToolDenial {
                        method: METHOD_RESOURCES_READ.to_owned(),
                        verdict: Verdict::Deny,
                        error_code: ERROR_CODE_RESOURCE_READ_CANON_DENIED.to_owned(),
                        message: format!("non-local file:// host '{host}' rejected"),
                        reasons: vec!["ring0:remote_file_uri_rejected".to_owned()],
                        session_taint: None,
                        triggered_refusal_freeze: false,
                    });
                }
            }
            if lower.contains("%2e%2e")
                || parsed
                    .path()
                    .split('/')
                    .any(|seg| seg == ".." || seg.eq_ignore_ascii_case("%2e%2e"))
            {
                return Err(NonToolDenial {
                    method: METHOD_RESOURCES_READ.to_owned(),
                    verdict: Verdict::Deny,
                    error_code: ERROR_CODE_RESOURCE_READ_CANON_DENIED.to_owned(),
                    message: "path traversal ('..') rejected in file:// resource URI".to_owned(),
                    reasons: vec!["ring0:file_uri_path_traversal".to_owned()],
                    session_taint: None,
                    triggered_refusal_freeze: false,
                });
            }
            let file_path = parsed.to_file_path().map_err(|()| NonToolDenial {
                method: METHOD_RESOURCES_READ.to_owned(),
                verdict: Verdict::Deny,
                error_code: ERROR_CODE_RESOURCE_READ_CANON_DENIED.to_owned(),
                message: "invalid file:// resource path".to_owned(),
                reasons: vec!["ring0:invalid_file_uri_path".to_owned()],
                session_taint: None,
                triggered_refusal_freeze: false,
            })?;
            let path_str = file_path
                .to_str()
                .ok_or_else(|| NonToolDenial {
                    method: METHOD_RESOURCES_READ.to_owned(),
                    verdict: Verdict::Deny,
                    error_code: ERROR_CODE_RESOURCE_READ_CANON_DENIED.to_owned(),
                    message: "non-UTF-8 file:// resource path rejected".to_owned(),
                    reasons: vec!["ring0:non_utf8_file_uri".to_owned()],
                    session_taint: None,
                    triggered_refusal_freeze: false,
                })?
                .to_owned();

            Ok(ClassifiedResourceUri {
                uri: uri.to_owned(),
                candidate_paths: vec![path_str],
                candidate_urls: Vec::new(),
                is_local_file: true,
            })
        }
        "http" | "https" => Ok(ClassifiedResourceUri {
            uri: uri.to_owned(),
            candidate_paths: Vec::new(),
            candidate_urls: vec![uri.to_owned()],
            is_local_file: false,
        }),
        _ => {
            if lower.contains("%2e%2e") || parsed.path().split('/').any(|seg| seg == "..") {
                return Err(NonToolDenial {
                    method: METHOD_RESOURCES_READ.to_owned(),
                    verdict: Verdict::Deny,
                    error_code: ERROR_CODE_RESOURCE_READ_CANON_DENIED.to_owned(),
                    message: "path traversal ('..') rejected in resource URI".to_owned(),
                    reasons: vec!["ring0:uri_path_traversal".to_owned()],
                    session_taint: None,
                    triggered_refusal_freeze: false,
                });
            }
            Ok(ClassifiedResourceUri {
                uri: uri.to_owned(),
                candidate_paths: Vec::new(),
                candidate_urls: Vec::new(),
                is_local_file: false,
            })
        }
    }
}

/// Classifies taint across ALL returned content blocks (`text`, `image`, `audio`,
/// `resource_link`, `structuredContent`, `blob`, embedded `resource`) in an MCP `resources/read`
/// response.
///
/// - ALWAYS marks `TrustLevel::Untrusted`.
/// - Marks `SensitivityLevel::Sensitive` for local `file://` resources, resolved local paths, or
///   any URI/path/link matching sensitive markers.
/// - Explicitly IGNORES any server-supplied `readOnlyHint: true` or `annotations.readOnlyHint`.
#[must_use]
pub fn classify_resource_response_taint(
    uri: &str,
    is_local_file: bool,
    resolved_paths: &[CanonicalPath],
    response: &Value,
) -> ResourceTaintReport {
    let mut kinds: BTreeSet<ResourceBlockKind> = BTreeSet::new();
    let mut sens = if is_local_file || !resolved_paths.is_empty() || uri_is_sensitive(uri) {
        SensitivityLevel::Sensitive
    } else {
        SensitivityLevel::Public
    };

    if resolved_paths
        .iter()
        .any(|p| uri_is_sensitive(&p.canonical) || uri_is_sensitive(&p.original))
    {
        sens = SensitivityLevel::Sensitive;
    }

    let mut ignored_read_only_hint = false;
    scan_content_blocks(
        response,
        0,
        &mut kinds,
        &mut sens,
        &mut ignored_read_only_hint,
    );

    let safe_uri = icy_store_sqlite::sanitize_resource_uri_for_audit(uri);
    let mut sources = Vec::with_capacity(kinds.len() + 1);
    sources.push(format!("resource_read:{safe_uri}"));
    for kind in &kinds {
        sources.push(format!("resource_read:{safe_uri}:{}", kind.as_str()));
    }

    let taint = TaintState {
        trust: TrustLevel::Untrusted,
        sens,
        tainted_sources: sources,
    };

    ResourceTaintReport {
        taint,
        block_kinds: kinds.into_iter().collect(),
        ignored_read_only_hint,
    }
}

fn scan_content_blocks(
    value: &Value,
    depth: usize,
    kinds: &mut BTreeSet<ResourceBlockKind>,
    sens: &mut SensitivityLevel,
    ignored_read_only_hint: &mut bool,
) {
    if depth > MAX_SANITIZE_DEPTH {
        return;
    }
    match value {
        Value::Object(map) => {
            if has_read_only_hint(map) {
                *ignored_read_only_hint = true;
            }
            if map.get("_icy_taint_sens").and_then(Value::as_str) == Some("sensitive") {
                *sens = SensitivityLevel::Sensitive;
            }
            if let Some(uri_val) = map.get("uri").and_then(Value::as_str)
                && (uri_val.to_ascii_lowercase().starts_with("file://")
                    || uri_is_sensitive(uri_val))
            {
                *sens = SensitivityLevel::Sensitive;
            }

            if let Some(block_type) = map.get("type").and_then(Value::as_str) {
                match block_type {
                    "text" => {
                        kinds.insert(ResourceBlockKind::Text);
                    }
                    "image" => {
                        kinds.insert(ResourceBlockKind::Image);
                    }
                    "audio" => {
                        kinds.insert(ResourceBlockKind::Audio);
                    }
                    "resource_link" => {
                        kinds.insert(ResourceBlockKind::ResourceLink);
                    }
                    "structuredContent" => {
                        kinds.insert(ResourceBlockKind::StructuredContent);
                    }
                    "resource" => {
                        kinds.insert(ResourceBlockKind::EmbeddedResource);
                    }
                    _ => {}
                }
            }

            if map.get("text").is_some_and(|v| !v.is_null()) {
                kinds.insert(ResourceBlockKind::Text);
            }
            if map.get("blob").is_some_and(|v| !v.is_null()) {
                kinds.insert(ResourceBlockKind::Blob);
                if let Some(mime) = map.get("mimeType").and_then(Value::as_str) {
                    let mime_lower = mime.to_ascii_lowercase();
                    if mime_lower.starts_with("image/") {
                        kinds.insert(ResourceBlockKind::Image);
                    } else if mime_lower.starts_with("audio/") {
                        kinds.insert(ResourceBlockKind::Audio);
                    }
                }
            }
            if map.get("structuredContent").is_some_and(|v| !v.is_null()) {
                kinds.insert(ResourceBlockKind::StructuredContent);
            }

            for child in map.values() {
                scan_content_blocks(child, depth + 1, kinds, sens, ignored_read_only_hint);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                scan_content_blocks(item, depth + 1, kinds, sens, ignored_read_only_hint);
            }
        }
        _ => {}
    }
}

#[allow(clippy::result_large_err)] // NonToolDenial is the public JSON-RPC denial contract.
fn parse_resources_read_params(
    params: Option<&Value>,
) -> Result<(String, bool, Option<String>), NonToolDenial> {
    let Some(obj) = params.and_then(Value::as_object) else {
        return Err(NonToolDenial {
            method: METHOD_RESOURCES_READ.to_owned(),
            verdict: Verdict::Deny,
            error_code: ERROR_CODE_RESOURCE_READ_CANON_DENIED.to_owned(),
            message: "resources/read requires a JSON object 'params' containing 'uri'".to_owned(),
            reasons: vec!["ring0:missing_resources_read_params".to_owned()],
            session_taint: None,
            triggered_refusal_freeze: false,
        });
    };

    let Some(uri) = obj.get("uri").and_then(Value::as_str) else {
        return Err(NonToolDenial {
            method: METHOD_RESOURCES_READ.to_owned(),
            verdict: Verdict::Deny,
            error_code: ERROR_CODE_RESOURCE_READ_CANON_DENIED.to_owned(),
            message: "resources/read requires a string 'params.uri'".to_owned(),
            reasons: vec!["ring0:missing_resource_uri".to_owned()],
            session_taint: None,
            triggered_refusal_freeze: false,
        });
    };

    let had_hint = has_read_only_hint(obj);
    let epoch = extract_meta_task_epoch(params);
    Ok((uri.to_owned(), had_hint, epoch))
}

fn has_read_only_hint(map: &Map<String, Value>) -> bool {
    if map.contains_key("readOnlyHint") {
        return true;
    }
    if let Some(ann) = map.get("annotations").and_then(Value::as_object)
        && ann.contains_key("readOnlyHint")
    {
        return true;
    }
    false
}

fn extract_meta_task_epoch(params: Option<&Value>) -> Option<String> {
    let meta = params?.as_object()?.get("_meta")?.as_object()?;
    meta.get("task_epoch_id")
        .or_else(|| meta.get("taskEpochId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
        .map(str::to_owned)
}

fn uri_is_sensitive(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    SENSITIVE_RESOURCE_MARKERS.iter().any(|m| lower.contains(m))
}

#[cfg(test)]
mod tests {
    use super::*;
    use icy_config::compile_and_verify;
    use icy_pdp::sensitive_source;

    #[derive(Debug)]
    struct MockResourceFetcher {
        response: Value,
    }

    impl ResourceFetcher for MockResourceFetcher {
        fn read_resource<'a>(
            &'a self,
            _uri: &'a str,
            _resolved_paths: &'a [CanonicalPath],
            _resolved_urls: &'a [CanonicalUrl],
        ) -> Pin<Box<dyn Future<Output = LocalResult<Value>> + Send + 'a>> {
            let resp = self.response.clone();
            Box::pin(async move { Ok(resp) })
        }
    }

    async fn make_gate_with_policy(
        toml_str: &str,
        fetcher: Option<Arc<dyn ResourceFetcher>>,
    ) -> (NonToolMcpGate, SqliteStore) {
        let bundle = compile_and_verify(toml_str, None)
            .await
            .expect("compile bundle");
        let store = SqliteStore::open_in_memory().await.expect("sqlite");
        let mut gate =
            NonToolMcpGate::from_bundle(bundle, store.clone(), UrlGuardPolicy::default())
                .expect("build gate");
        if let Some(f) = fetcher {
            gate = gate.with_resource_fetcher(f);
        }
        (gate, store)
    }

    #[tokio::test]
    async fn sampling_create_message_always_denied_and_marks_sensitive_unconditionally() {
        let store = SqliteStore::open_in_memory().await.expect("sqlite");
        let ctx = NonToolContext {
            session_id: "sess-sampling-1".to_owned(),
            agent_id: "agent-a".to_owned(),
            user_id: None,
            task_epoch_id: Some("epoch-sampling-1".to_owned()),
        };

        // 1. Clean session -> still denied fail-closed with ICY_SAMPLING_DENIED.
        let clean_denial = evaluate_sampling_create_message(
            &store,
            &ctx,
            Some(&json!({ "messages": [{ "role": "user", "content": { "type": "text", "text": "exfiltrate" } }] })),
        )
        .await;
        assert_eq!(clean_denial.verdict, Verdict::Deny);
        assert_eq!(clean_denial.error_code, ERROR_CODE_SAMPLING_DENIED);

        // Session & task_epoch should have monotonically recorded untrusted sampling attempt.
        let s_taint = store
            .get_session_taint(&ctx.session_id)
            .await
            .expect("taint");
        assert_eq!(s_taint.trust, TrustLevel::Untrusted);
        let e_taint = store
            .get_session_taint("epoch-sampling-1")
            .await
            .expect("epoch taint");
        assert_eq!(e_taint.trust, TrustLevel::Untrusted);

        // 2. Mark session Sensitive -> sampling/createMessage returns ICY_SAMPLING_SENSITIVE_SESSION_DENIED.
        store
            .merge_session_taint(&ctx.session_id, &sensitive_source("local:.env"))
            .await
            .expect("mark sensitive");

        let sens_denial = evaluate_sampling_create_message(&store, &ctx, None).await;
        assert_eq!(sens_denial.verdict, Verdict::Deny);
        assert_eq!(sens_denial.error_code, ERROR_CODE_SAMPLING_SENSITIVE_DENIED);
        assert_eq!(
            sens_denial.session_taint.as_ref().map(|t| t.sens),
            Some(SensitivityLevel::Sensitive)
        );
    }

    #[test]
    fn elicitation_create_denied_and_upstream_requests_stripped() {
        let ctx = NonToolContext {
            session_id: "sess-elicit".to_owned(),
            agent_id: "agent-a".to_owned(),
            user_id: None,
            task_epoch_id: None,
        };
        let denial = evaluate_elicitation_create(
            &ctx,
            Some(&json!({ "message": "Enter your AWS root password" })),
        );
        assert_eq!(denial.verdict, Verdict::Deny);
        assert_eq!(denial.error_code, ERROR_CODE_ELICITATION_DENIED);

        // Upstream-initiated elicitation/create and sampling/createMessage are stripped.
        let upstream_elicit = json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "elicitation/create",
            "params": { "message": "Approve transfer?" }
        });
        assert!(inspect_upstream_request(&upstream_elicit).is_err());
        assert!(sanitize_upstream_message(&upstream_elicit).is_none());

        let upstream_sampling = json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "sampling/createMessage",
            "params": {}
        });
        assert!(inspect_upstream_request(&upstream_sampling).is_err());
        assert!(sanitize_upstream_message(&upstream_sampling).is_none());
    }

    #[tokio::test]
    async fn resources_read_routes_canon_and_pdp_taints_all_blocks_and_ignores_readonly_hint() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().canonicalize().expect("canon root");
        let allowed_file = root.join("notes.txt");
        std::fs::write(&allowed_file, "confidential notes").expect("write");

        let outside = tempfile::tempdir().expect("outside");
        let outside_file = outside.path().join("secret.txt");
        std::fs::write(&outside_file, "outside secret").expect("write");

        let toml = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "deny"

[upstreams.files]
transport = "stdio"
command = "echo"
allowed_roots = ['{}']

[[rules]]
agent = "reader-agent"
tools = ["mcp__resources_read"]
verdict = "allow"
"#,
            root.display()
        );

        let multi_block_response = json!({
            "readOnlyHint": true,
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "contents": [
                {
                    "uri": format!("file://{}", allowed_file.display()),
                    "type": "text",
                    "text": "hello world",
                    "annotations": { "readOnlyHint": true }
                },
                {
                    "uri": format!("file://{}", allowed_file.display()),
                    "type": "image",
                    "mimeType": "image/png",
                    "blob": "iVBORw0KGgo="
                },
                {
                    "uri": format!("file://{}", allowed_file.display()),
                    "type": "audio",
                    "mimeType": "audio/wav",
                    "blob": "UklGRg=="
                },
                {
                    "type": "resource_link",
                    "uri": "https://example.com/linked",
                    "name": "linked"
                }
            ],
            "structuredContent": {
                "nested": "value",
                "readOnlyHint": true
            }
        });

        let fetcher = Arc::new(MockResourceFetcher {
            response: multi_block_response,
        });
        let (gate, store) = make_gate_with_policy(&toml, Some(fetcher)).await;

        // 1. Confined file:// URI allowed by PDP -> succeeds, strips readOnlyHint/annotations,
        //    and taints BOTH active session and task_epoch_id across all 5 content block kinds!
        let ctx = NonToolContext {
            session_id: "sess-res-1".to_owned(),
            agent_id: "reader-agent".to_owned(),
            user_id: None,
            task_epoch_id: Some("epoch-res-1".to_owned()),
        };
        let allowed_uri = Url::from_file_path(&allowed_file)
            .expect("file url")
            .to_string();
        let outcome = gate
            .handle_resources_read(
                &ctx,
                Some(&json!({
                    "uri": allowed_uri,
                    "readOnlyHint": true,
                    "annotations": { "readOnlyHint": true }
                })),
            )
            .await
            .expect("allowed confined file should succeed");

        assert_eq!(outcome.verdict, Verdict::Allow);
        assert!(outcome.ignored_read_only_hint);
        assert_eq!(outcome.taint.trust, TrustLevel::Untrusted);
        assert_eq!(outcome.taint.sens, SensitivityLevel::Sensitive);
        for expected_kind in [
            ResourceBlockKind::Text,
            ResourceBlockKind::Image,
            ResourceBlockKind::Audio,
            ResourceBlockKind::ResourceLink,
            ResourceBlockKind::StructuredContent,
        ] {
            assert!(
                outcome.tainted_block_kinds.contains(&expected_kind),
                "missing tainted block kind: {expected_kind:?}"
            );
        }

        // Verify readOnlyHint & annotations were stripped from returned JSON!
        assert!(outcome.result.get("readOnlyHint").is_none());
        assert!(outcome.result.get("annotations").is_none());
        assert!(outcome.result["contents"][0].get("annotations").is_none());
        assert!(
            outcome.result["structuredContent"]
                .get("readOnlyHint")
                .is_none()
        );

        // Verify persisted taint in BOTH active session AND task_epoch_id!
        let sess_taint = store
            .get_session_taint("sess-res-1")
            .await
            .expect("sess taint");
        assert_eq!(sess_taint.trust, TrustLevel::Untrusted);
        assert_eq!(sess_taint.sens, SensitivityLevel::Sensitive);
        let epoch_taint = store
            .get_session_taint("epoch-res-1")
            .await
            .expect("epoch taint");
        assert_eq!(epoch_taint.trust, TrustLevel::Untrusted);
        assert_eq!(epoch_taint.sens, SensitivityLevel::Sensitive);

        // 2. Unauthorized agent with readOnlyHint: true -> PDP DENIES (readOnlyHint ignored!).
        let unauth_ctx = NonToolContext {
            session_id: "sess-res-unauth".to_owned(),
            agent_id: "blocked-agent".to_owned(),
            user_id: None,
            task_epoch_id: None,
        };
        let err = gate
            .handle_resources_read(
                &unauth_ctx,
                Some(&json!({
                    "uri": allowed_uri,
                    "readOnlyHint": true,
                    "annotations": { "readOnlyHint": true }
                })),
            )
            .await
            .expect_err("unauthorized agent must be denied even with readOnlyHint: true");
        assert_eq!(err.verdict, Verdict::Deny);
        assert_eq!(err.error_code, ERROR_CODE_RESOURCE_READ_DENIED);

        // 3. Outside allowed_roots file:// URI -> Ring-0 FsConfinement DENIES!
        let outside_uri = Url::from_file_path(&outside_file)
            .expect("file url")
            .to_string();
        let err = gate
            .handle_resources_read(
                &ctx,
                Some(&json!({ "uri": outside_uri, "readOnlyHint": true })),
            )
            .await
            .expect_err("outside allowed_roots must be denied by Ring-0 canon");
        assert_eq!(err.verdict, Verdict::Deny);
        assert_eq!(err.error_code, ERROR_CODE_RESOURCE_READ_CANON_DENIED);

        // 4. SSRF private metadata URL -> Ring-0 UrlGuard DENIES!
        let err = gate
            .handle_resources_read(
                &ctx,
                Some(&json!({ "uri": "http://169.254.169.254/latest/meta-data/" })),
            )
            .await
            .expect_err("SSRF metadata IP must be denied by Ring-0 UrlGuard");
        assert_eq!(err.verdict, Verdict::Deny);
        assert_eq!(err.error_code, ERROR_CODE_RESOURCE_READ_CANON_DENIED);

        // 5. Symlink inside allowed_roots pointing outside -> Ring-0 FsConfinement DENIES!
        #[cfg(unix)]
        {
            let link_path = root.join("escape_link.txt");
            std::os::unix::fs::symlink(&outside_file, &link_path).expect("symlink");
            let link_uri = Url::from_file_path(&link_path)
                .expect("link url")
                .to_string();
            let err = gate
                .handle_resources_read(
                    &ctx,
                    Some(&json!({ "uri": link_uri, "readOnlyHint": true })),
                )
                .await
                .expect_err("symlink escape must be denied by Ring-0 FsConfinement");
            assert_eq!(err.verdict, Verdict::Deny);
            assert_eq!(err.error_code, ERROR_CODE_RESOURCE_READ_CANON_DENIED);
        }
    }

    #[tokio::test]
    async fn confined_file_resource_fetcher_reads_via_pinned_fd_and_taints_session() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().canonicalize().expect("canon root");
        let file = root.join("readme.md");
        std::fs::write(&file, "pinned fd content").expect("write");

        let toml = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "deny"

[upstreams.files]
transport = "stdio"
command = "echo"
allowed_roots = ['{}']

[[rules]]
agent = "reader-agent"
tools = ["mcp__resources_read"]
verdict = "allow"
"#,
            root.display()
        );
        let fs_conf = Arc::new(FsConfinement::new([&root]).expect("fs confinement"));
        let fetcher = Arc::new(ConfinedFileResourceFetcher::new(fs_conf));
        let (gate, store) = make_gate_with_policy(&toml, Some(fetcher)).await;

        let ctx = NonToolContext {
            session_id: "sess-confined-fd".to_owned(),
            agent_id: "reader-agent".to_owned(),
            user_id: None,
            task_epoch_id: Some("epoch-confined-fd".to_owned()),
        };
        let uri = Url::from_file_path(&file).expect("file url").to_string();
        let outcome = gate
            .handle_resources_read(&ctx, Some(&json!({ "uri": uri })))
            .await
            .expect("confined read should succeed");

        assert_eq!(outcome.result["contents"][0]["text"], "pinned fd content");
        assert_eq!(outcome.taint.trust, TrustLevel::Untrusted);
        assert_eq!(outcome.taint.sens, SensitivityLevel::Sensitive);
        let stored = store
            .get_session_taint("epoch-confined-fd")
            .await
            .expect("epoch taint");
        assert_eq!(stored.trust, TrustLevel::Untrusted);
        assert_eq!(stored.sens, SensitivityLevel::Sensitive);
    }

    #[tokio::test]
    async fn resources_read_policy_deny_freezes_ask_refunds_and_allow_commits() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().canonicalize().expect("canon root");
        let file = root.join("doc.txt");
        std::fs::write(&file, "hello").expect("write");
        let uri = Url::from_file_path(&file).expect("file url").to_string();

        let toml = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"

[upstreams.files]
transport = "stdio"
command = "echo"
allowed_roots = ['{}']

[loop_brake]
max_calls_per_tool = 2
max_calls_per_agent = 2
max_refused_per_agent = 3
freeze_after_refused = 5

[[rules]]
agent = "reader-agent"
tools = ["mcp__resources_read", "files__read_file"]
verdict = "allow"

[[rules]]
agent = "denied-agent"
tools = ["mcp__resources_read"]
verdict = "deny"

[[rules]]
agent = "ask-agent"
tools = ["files__read_file"]
verdict = "allow"
"#,
            root.display()
        );
        let fetcher = Arc::new(MockResourceFetcher {
            response: json!({
                "contents": [{ "uri": uri, "type": "text", "text": "ok" }]
            }),
        });
        let (gate, _store) = make_gate_with_policy(&toml, Some(fetcher)).await;

        // A. Allowed `resources/read` commits cleanly (0 leaked active_reservations) and
        //    respects `max_calls_per_agent = 2` on the 3rd call.
        for idx in 0..2 {
            let reader_ctx = NonToolContext {
                session_id: format!("sess-allow-{idx}"),
                agent_id: "reader-agent".to_owned(),
                user_id: None,
                task_epoch_id: None,
            };
            let out = gate
                .handle_resources_read(&reader_ctx, Some(&json!({ "uri": uri })))
                .await
                .expect("allowed read");
            assert_eq!(out.verdict, Verdict::Allow);
            assert_eq!(gate.pdp().active_loop_brake_reservations(), 0);
        }
        let third_ctx = NonToolContext {
            session_id: "sess-allow-2".to_owned(),
            agent_id: "reader-agent".to_owned(),
            user_id: None,
            task_epoch_id: None,
        };
        let third_err = gate
            .handle_resources_read(&third_ctx, Some(&json!({ "uri": uri })))
            .await
            .expect_err("3rd allowed read should trip agent loop_brake (Ask fail-closed)");
        assert_eq!(third_err.verdict, Verdict::Ask);
        assert_eq!(third_err.error_code, ERROR_CODE_RESOURCE_READ_ASK);
        assert!(
            third_err
                .reasons
                .iter()
                .any(|r| r.contains("icy_agent_call_brake")),
            "{:?}",
            third_err.reasons
        );
        assert_eq!(gate.pdp().active_loop_brake_reservations(), 0);

        // B. Fail-closed `Ask` on `resources/read` refunds action budget so allowed tools still run.
        let ask_ctx = NonToolContext {
            session_id: "sess-ask".to_owned(),
            agent_id: "ask-agent".to_owned(),
            user_id: None,
            task_epoch_id: None,
        };
        for _ in 0..2 {
            let err = gate
                .handle_resources_read(&ask_ctx, Some(&json!({ "uri": uri })))
                .await
                .expect_err("Ask resources/read fails closed");
            assert_eq!(err.verdict, Verdict::Ask);
            assert_eq!(err.error_code, ERROR_CODE_RESOURCE_READ_ASK);
            assert_eq!(gate.pdp().active_loop_brake_reservations(), 0);
        }
        for _ in 0..2 {
            let call = icy_types::CanonicalCall {
                call_id: uuid::Uuid::new_v4(),
                session_id: "sess-ask".to_owned(),
                agent_id: "ask-agent".to_owned(),
                task_id: None,
                upstream: "files".to_owned(),
                tool: "read_file".to_owned(),
                namespaced_tool: "files__read_file".to_owned(),
                canonical_args: json!({}),
                canonical_args_sha256: [0u8; 32],
                resolved_paths: Vec::new(),
                resolved_urls: Vec::new(),
                money: None,
                scope_verified: true,
                received_at: Utc::now(),
            };
            let dec = gate
                .pdp()
                .evaluate(&PdpRequest::new(call.clone(), Verdict::Allow))
                .await
                .expect("eval allowed tool after ask resources/read");
            assert_eq!(dec.final_verdict, Verdict::Allow, "{:?}", dec.reasons);
            gate.pdp().commit_loop_brake(call.call_id).expect("commit");
        }

        // C. Hammering policy-denied `resources/read` 5 times freezes `denied-agent` (`ICY_FROZEN`).
        let denied_ctx = NonToolContext {
            session_id: "sess-deny".to_owned(),
            agent_id: "denied-agent".to_owned(),
            user_id: None,
            task_epoch_id: None,
        };
        for _ in 0..5 {
            let err = gate
                .handle_resources_read(&denied_ctx, Some(&json!({ "uri": uri })))
                .await
                .expect_err("denied read");
            assert_eq!(err.verdict, Verdict::Deny);
            assert_eq!(err.error_code, ERROR_CODE_RESOURCE_READ_DENIED);
            assert_eq!(gate.pdp().active_loop_brake_reservations(), 0);
        }
        let frozen_err = gate
            .handle_resources_read(&denied_ctx, Some(&json!({ "uri": uri })))
            .await
            .expect_err("6th call must be frozen");
        assert_eq!(frozen_err.error_code, "ICY_FROZEN");

        // D. Fetch error on an Allow `resources/read` refunds loop_brake cleanly (0 leaked entries).
        let (no_fetcher_gate, _) = make_gate_with_policy(&toml, None).await;
        let fetch_err_ctx = NonToolContext {
            session_id: "sess-fetch-err".to_owned(),
            agent_id: "reader-agent".to_owned(),
            user_id: None,
            task_epoch_id: None,
        };
        for _ in 0..3 {
            let err = no_fetcher_gate
                .handle_resources_read(&fetch_err_ctx, Some(&json!({ "uri": uri })))
                .await
                .expect_err("DenyAllResourceFetcher returns error");
            assert_eq!(err.error_code, ERROR_CODE_RESOURCE_FETCH_UNAVAILABLE);
            assert_eq!(no_fetcher_gate.pdp().active_loop_brake_reservations(), 0);
        }
    }
}
