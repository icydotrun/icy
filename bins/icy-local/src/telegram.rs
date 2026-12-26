//! Approvals through the owner's own Telegram bot, with no hosted service involved.
//!
//! The question goes out with `sendMessage`; button taps come back by long polling (`getUpdates`).
//! Both are outbound requests, so nothing listens for Telegram and no public address is needed.
//!
//! Security invariants:
//! - A tap counts only in the configured chat and only from a user ID in `approver_ids`.
//! - A tap becomes an `ApprovalDecision` for the exact pending call (`call_id` + `body_sha256`),
//!   signed with a key generated for this run that never leaves memory, and is submitted through
//!   [`ApprovalController::submit_signed_decision`]. Single use, expiry, freeze and the monotone
//!   floor are therefore enforced in the same place as for cloud decisions.
//! - Decisions carry the lowest [`AuthStrength`] and no grant, so a tap approves one call and can
//!   never create a lease or approve a tool pin.
//! - The bot token is part of every request URL, so URLs are stripped from errors before logging.
//!
//! Telegram stores the questions, and bot chats are not end-to-end encrypted. Known credential
//! formats are masked before sending, in addition to `[sealed_handles].redact_fields`.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use icy_approve::{ApprovalController, sign_approval_decision_frame_with_auth};
use icy_config::TelegramConfig;
use icy_types::{ApprovalEvent, AuthStrength, Verdict};
use icy_vault::{SealedVault, SecretKind};
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::error::{LocalError, LocalResult};

const TELEGRAM_API: &str = "https://api.telegram.org";
/// How long Telegram holds a poll open when there is nothing to report.
const POLL_SECS: u64 = 50;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_BACKOFF: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// Telegram rejects messages over 4096 characters.
const MAX_NAME_CHARS: usize = 200;
const MAX_ARGS_CHARS: usize = 3000;

/// Failure of one Bot API call.
#[derive(Debug, thiserror::Error)]
enum CallError {
    /// Retrying cannot fix this.
    #[error("Telegram refused the bot token (status {0}); check it with @BotFather")]
    BadToken(u16),
    #[error("{0}")]
    Other(String),
}

/// The owner's Telegram bot, as an approval channel.
#[derive(Clone)]
pub struct TelegramChannel {
    /// `<api>/bot<token>`. A secret.
    base: String,
    chat_id: i64,
    approver_ids: Vec<i64>,
    backoff: Duration,
    client: reqwest::Client,
    signing_key: SigningKey,
}

impl std::fmt::Debug for TelegramChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramChannel")
            .field("base", &"<REDACTED>")
            .field("signing_key", &"<REDACTED>")
            .finish_non_exhaustive()
    }
}

/// Stops the polling task when dropped.
#[derive(Debug)]
pub struct TelegramTaskHandle(JoinHandle<()>);

impl Drop for TelegramTaskHandle {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What to do about one button tap, once it has been judged.
struct Tap {
    callback_id: String,
    notice: &'static str,
    /// The question's message ID and its new text, when its buttons should go.
    edit: Option<(i64, String)>,
}

fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Spells out characters that could reorder or hide text, so what an approver reads is what runs.
pub(crate) fn visible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if icy_approve::hides_text(ch) || (ch.is_control() && ch != '\n') {
            out.extend(ch.escape_unicode());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Shortens `text` and says so, so an approver knows when part of the call is not shown.
/// Masks any email address straddling the cut boundary BEFORE slicing so no raw cut-off email
/// prefix is ever emitted while keeping complete recipients before the cut visible.
fn clip(text: &str, max: usize) -> String {
    // Before counting: spelling characters out makes the text longer.
    let text = visible(text);
    if text.chars().count() <= max {
        return escape_html(&text);
    }
    let text = icy_store_sqlite::mask_straddling_emails_at_char_limit(&text, max);
    let total = text.chars().count();
    if total <= max {
        return escape_html(&text);
    }
    let shown: String = text.chars().take(max).collect();
    format!(
        "{}\n[cut: {} more characters not shown]",
        escape_html(&shown),
        total - max
    )
}

/// The call's canonical arguments with known credential formats masked.
pub(crate) fn masked_args(event: &ApprovalEvent) -> String {
    let mut args = event.canonical_diff.canonical_args.clone();
    // A throwaway vault: the real values are dropped with it.
    SealedVault::with_secret_kinds([
        SecretKind::ApiKey,
        SecretKind::AwsKey,
        SecretKind::BearerToken,
        SecretKind::PrivateKey,
    ])
    .seal_json_value("telegram", &mut args);
    serde_json::to_string_pretty(&args).unwrap_or_else(|_| "(arguments unavailable)".to_owned())
}

impl TelegramChannel {
    /// Builds the channel from `[telegram]`, reading the bot token from the environment.
    pub fn from_config(cfg: &TelegramConfig) -> LocalResult<Self> {
        let token = std::env::var(&cfg.token_env).map_err(|_| {
            LocalError::Gateway(format!(
                "[telegram] is configured but the {} environment variable is not set to your bot token",
                cfg.token_env
            ))
        })?;
        Self::new(cfg, token.trim(), TELEGRAM_API)
    }

    /// Builds the channel with an explicit token and Bot API base URL (for tests).
    pub fn new(cfg: &TelegramConfig, token: &str, api: &str) -> LocalResult<Self> {
        // The token becomes part of the URL, so accept only the characters tokens are made of.
        let well_formed = token.split_once(':').is_some_and(|(id, secret)| {
            !id.is_empty()
                && id.bytes().all(|b| b.is_ascii_digit())
                && !secret.is_empty()
                && secret
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        });
        if !well_formed {
            return Err(LocalError::Gateway(
                "the Telegram bot token should look like 123456789:AAexample".to_owned(),
            ));
        }
        Ok(Self {
            base: format!("{api}/bot{token}"),
            chat_id: cfg.chat_id,
            approver_ids: cfg.approver_ids.clone(),
            backoff: FIRST_BACKOFF,
            client: reqwest::Client::builder()
                .connect_timeout(REQUEST_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            signing_key: SigningKey::generate(&mut rand::rng()),
        })
    }

    /// Calls a Bot API method and returns its `result`.
    async fn call(
        &self,
        method: &str,
        body: &Value,
        timeout: Duration,
    ) -> Result<Value, CallError> {
        let transport = |e: reqwest::Error| CallError::Other(e.without_url().to_string());
        let response = self
            .client
            .post(format!("{}/{method}", self.base))
            .timeout(timeout)
            .json(body)
            .send()
            .await
            .map_err(transport)?;
        let status = response.status().as_u16();
        // Telegram answers 404 when the token is not even shaped like one of its own.
        if matches!(status, 401 | 404) {
            return Err(CallError::BadToken(status));
        }
        let mut reply: Value = response.json().await.map_err(transport)?;
        if reply["ok"] != true {
            return Err(CallError::Other(format!(
                "Telegram answered {status}: {}",
                reply["description"].as_str().unwrap_or("no description")
            )));
        }
        Ok(reply["result"].take())
    }

    fn question(&self, agent_id: &str, event: &ApprovalEvent, now: DateTime<Utc>) -> Value {
        let id = event.call_id.simple();
        json!({
            "chat_id": self.chat_id,
            "parse_mode": "HTML",
            "link_preview_options": { "is_disabled": true },
            "text": format!(
                "<b>{}</b> wants to run <code>{}</code>\n<pre>{}</pre>\nDenied in {}s if nobody answers.",
                clip(agent_id, MAX_NAME_CHARS),
                clip(&event.canonical_diff.namespaced_tool, MAX_NAME_CHARS),
                clip(&masked_args(event), MAX_ARGS_CHARS),
                (event.expires_at - now).num_seconds().max(0),
            ),
            // 34 bytes each; Telegram allows 64.
            "reply_markup": { "inline_keyboard": [[
                { "text": "Approve", "callback_data": format!("a:{id}") },
                { "text": "Deny", "callback_data": format!("d:{id}") },
            ]] },
        })
    }

    /// Asks the owner about `event`. An error means nobody was asked.
    pub(crate) async fn send(&self, agent_id: &str, event: &ApprovalEvent) -> LocalResult<()> {
        self.call(
            "sendMessage",
            &self.question(agent_id, event, Utc::now()),
            REQUEST_TIMEOUT,
        )
        .await
        .map(drop)
        .map_err(|e| LocalError::Gateway(format!("could not ask on Telegram; failing closed: {e}")))
    }

    /// Applies a `callback_query`. `None` if it is not a button on one of icy's questions.
    fn apply_tap(&self, approvals: &ApprovalController, query: &Value) -> Option<Tap> {
        let message = &query["message"];
        if message["chat"]["id"].as_i64() != Some(self.chat_id) {
            return None;
        }
        let (verb, id) = query["data"].as_str()?.split_once(':')?;
        let verdict = match verb {
            "a" => Verdict::Allow,
            "d" => Verdict::Deny,
            _ => return None,
        };
        let call_id = Uuid::try_parse(id).ok()?;
        let callback_id = query["id"].as_str()?.to_owned();
        let user_id = query["from"]["id"].as_i64()?;
        if !self.approver_ids.contains(&user_id) {
            tracing::warn!("ignored a Telegram tap from a user who is not an approver");
            return Some(Tap {
                callback_id,
                notice: "You are not allowed to answer this.",
                edit: None,
            });
        }

        let applied = approvals.get_pending(call_id).is_some_and(|pending| {
            let now = Utc::now();
            let frame = sign_approval_decision_frame_with_auth(
                &self.signing_key,
                call_id,
                verdict,
                pending.event.body_sha256,
                AuthStrength::Sms,
                format!("telegram:{user_id}"),
                now,
                None,
            );
            match approvals.submit_signed_decision(&self.signing_key.verifying_key(), &frame, now) {
                Ok(_) => {
                    tracing::info!(%call_id, ?verdict, "applied a Telegram approval decision");
                    true
                }
                Err(err) => {
                    tracing::warn!(%call_id, error = %err, "a Telegram tap was not applied");
                    false
                }
            }
        });
        let (notice, line) = match (applied, verdict) {
            (false, _) => (
                "This request has already ended.",
                "This request had already ended.".to_owned(),
            ),
            (true, Verdict::Allow) => ("Approved.", format!("Approved by {user_id}.")),
            (true, _) => ("Denied.", format!("Denied by {user_id}.")),
        };
        Some(Tap {
            callback_id,
            notice,
            // Without its text the message is too old for Telegram to let a bot edit it.
            edit: message["message_id"]
                .as_i64()
                .zip(message["text"].as_str())
                .map(|(m, text)| (m, format!("{text}\n\n{line}"))),
        })
    }

    /// Stops the button's spinner, and replaces the buttons with the outcome.
    async fn acknowledge(&self, tap: Tap) {
        let notice = json!({ "callback_query_id": tap.callback_id, "text": tap.notice });
        if let Err(err) = self
            .call("answerCallbackQuery", &notice, REQUEST_TIMEOUT)
            .await
        {
            tracing::warn!(error = %err, "could not acknowledge a Telegram tap");
        }
        if let Some((message_id, text)) = tap.edit {
            // No parse_mode: nothing in the text can become formatting.
            let edit = json!({
                "chat_id": self.chat_id,
                "message_id": message_id,
                "text": text,
                "link_preview_options": { "is_disabled": true },
            });
            if let Err(err) = self.call("editMessageText", &edit, REQUEST_TIMEOUT).await {
                tracing::warn!(error = %err, "could not update an answered Telegram question");
            }
        }
    }

    async fn run(self: Arc<Self>, approvals: Arc<ApprovalController>) {
        let mut offset = 0_i64;
        let mut wait = self.backoff;
        loop {
            let poll = json!({
                "offset": offset,
                "timeout": POLL_SECS,
                // icy never reads messages.
                "allowed_updates": ["callback_query"],
            });
            match self
                .call("getUpdates", &poll, Duration::from_secs(POLL_SECS + 15))
                .await
            {
                Ok(updates) => {
                    wait = self.backoff;
                    for update in updates.as_array().into_iter().flatten() {
                        // Asking from past an update tells Telegram not to send it again.
                        if let Some(id) = update["update_id"].as_i64() {
                            offset = offset.max(id.saturating_add(1));
                        }
                        if let Some(tap) = self.apply_tap(&approvals, &update["callback_query"]) {
                            let channel = Arc::clone(&self);
                            // On its own task, so a slow reply never delays the next answer.
                            tokio::spawn(async move { channel.acknowledge(tap).await });
                        }
                    }
                }
                Err(err @ CallError::BadToken(_)) => {
                    tracing::error!(error = %err, "Telegram approvals stopped; unanswered calls will be denied");
                    return;
                }
                Err(err) => {
                    tracing::warn!(error = %err, retry_secs = wait.as_secs(), "could not read Telegram answers");
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(MAX_BACKOFF);
                }
            }
        }
    }

    /// Starts reading answers into `approvals` until the handle is dropped.
    pub(crate) fn spawn(
        self: &Arc<Self>,
        approvals: Arc<ApprovalController>,
    ) -> TelegramTaskHandle {
        TelegramTaskHandle(tokio::spawn(Arc::clone(self).run(approvals)))
    }
}

#[cfg(test)]
mod tests {
    use icy_types::{CanonicalDiff, TaintState};

    use super::*;

    const CHAT: i64 = -100;
    const OWNER: i64 = 42;

    fn channel(api: &str) -> TelegramChannel {
        let cfg = TelegramConfig {
            token_env: "UNUSED".to_owned(),
            chat_id: CHAT,
            approver_ids: vec![OWNER],
        };
        TelegramChannel::new(&cfg, "123:test-token", api).expect("channel")
    }

    fn event(args: Value, ttl_secs: i64) -> ApprovalEvent {
        let canonical_diff = CanonicalDiff {
            namespaced_tool: "gmail__send".to_owned(),
            upstream: "gmail".to_owned(),
            tool: "send".to_owned(),
            canonical_args: args,
            resolved_paths: Vec::new(),
            resolved_urls: Vec::new(),
            money: None,
        };
        let taint_state = TaintState::default();
        let body_sha256 =
            icy_approve::compute_approval_body_sha256(&canonical_diff, &[], &taint_state)
                .expect("body hash");
        ApprovalEvent {
            call_id: Uuid::now_v7(),
            canonical_diff,
            provenance: Vec::new(),
            taint_state,
            body_sha256,
            expires_at: Utc::now() + chrono::Duration::seconds(ttl_secs),
        }
    }

    fn pending(approvals: &ApprovalController, ttl_secs: i64) -> Uuid {
        let ev = event(json!({ "to": "a@example.com" }), ttl_secs);
        let id = ev.call_id;
        approvals
            .register_pending("sess", "agent", ev, Utc::now() - chrono::Duration::hours(1))
            .expect("register");
        id
    }

    fn query(user: i64, data: &str) -> Value {
        json!({
            "id": "cb", "from": { "id": user }, "data": data,
            "message": { "message_id": 9, "chat": { "id": CHAT }, "text": "question" },
        })
    }

    #[test]
    fn tokens_that_could_change_the_url_are_refused() {
        let cfg = TelegramConfig {
            token_env: "UNUSED".to_owned(),
            chat_id: CHAT,
            approver_ids: vec![OWNER],
        };
        for bad in ["", "123", "123:", ":abc", "123:a/b", "123:a?b", "x:abc"] {
            assert!(
                TelegramChannel::new(&cfg, bad, TELEGRAM_API).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn question_fits_escapes_and_admits_what_it_cut() {
        let ev = event(json!({ "body": "</pre><b>&".repeat(2000) }), 120);
        let q = channel(TELEGRAM_API).question(&"a".repeat(5000), &ev, Utc::now());
        let text = q["text"].as_str().expect("text");
        assert_eq!(text.matches("</pre>").count(), 1);
        assert!(text.contains("more characters not shown"));
        // Telegram counts characters after it has read the escapes.
        let shown = text
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&");
        assert!(shown.chars().count() <= 4096);
        for button in q["reply_markup"]["inline_keyboard"][0]
            .as_array()
            .expect("buttons")
        {
            assert!(button["callback_data"].as_str().expect("data").len() <= 64);
        }
    }

    #[test]
    fn characters_that_reorder_or_hide_text_are_spelled_out() {
        let ev = event(json!({ "path": "a\u{202E}txt.exe\u{200B}\u{E0041}é" }), 120);
        let q = channel(TELEGRAM_API).question("agent", &ev, Utc::now());
        let text = q["text"].as_str().expect("text");
        assert!(
            text.contains(r"a\u{202e}txt.exe\u{200b}\u{e0041}é"),
            "{text}"
        );

        let ev = event(json!({ "path": "\u{202E}".repeat(3000) }), 120);
        let q = channel(TELEGRAM_API).question("agent", &ev, Utc::now());
        let text = q["text"].as_str().expect("text");
        assert!(text.contains("more characters not shown"));
        assert!(text.chars().count() <= 4096);
    }

    #[test]
    fn credentials_are_masked_but_recipients_are_not() {
        let key = format!("AKIA{}", "IOSFODNN7EXAMPLE");
        let ev = event(
            json!({ "to": "a@example.com", "body": format!("key {key}") }),
            120,
        );
        let text = channel(TELEGRAM_API)
            .question("agent", &ev, Utc::now())
            .to_string();
        assert!(!text.contains(&key), "{text}");
        assert!(text.contains("a@example.com"));
    }

    #[test]
    fn only_approvers_in_the_chat_decide_and_only_once() {
        let t = channel(TELEGRAM_API);
        let approvals = ApprovalController::new(10);
        let id = pending(&approvals, 120);
        let approve = format!("a:{}", id.simple());

        assert_eq!(
            t.apply_tap(&approvals, &query(43, &approve))
                .expect("tap")
                .notice,
            "You are not allowed to answer this."
        );
        let mut elsewhere = query(OWNER, &approve);
        elsewhere["message"]["chat"]["id"] = json!(-999);
        assert!(t.apply_tap(&approvals, &elsewhere).is_none());
        for data in ["x:abc", "a:not-a-uuid", "a", ""] {
            assert!(t.apply_tap(&approvals, &query(OWNER, data)).is_none());
        }
        assert!(
            approvals.get_resolution(id).is_none(),
            "nothing decided yet"
        );

        t.apply_tap(&approvals, &query(OWNER, &format!("d:{}", id.simple())));
        let denied = approvals.get_resolution(id).expect("resolved");
        assert_eq!(denied.verdict, Verdict::Deny);

        let again = t
            .apply_tap(&approvals, &query(OWNER, &approve))
            .expect("tap");
        assert_eq!(again.notice, "This request has already ended.");
        assert_eq!(
            approvals.get_resolution(id).expect("resolved").verdict,
            Verdict::Deny
        );
    }

    #[test]
    fn an_approval_is_weak_and_covers_one_call() {
        let t = channel(TELEGRAM_API);
        let approvals = ApprovalController::new(10);
        let id = pending(&approvals, 120);
        t.apply_tap(&approvals, &query(OWNER, &format!("a:{}", id.simple())));
        let res = approvals.get_resolution(id).expect("resolved");
        assert_eq!(res.verdict, Verdict::Allow);
        assert_eq!(res.approved_by.as_deref(), Some("telegram:42"));
        assert_eq!(res.auth_strength, Some(AuthStrength::Sms));
        assert!(res.grant.is_none());
    }

    #[test]
    fn an_expired_request_cannot_be_approved() {
        let t = channel(TELEGRAM_API);
        let approvals = ApprovalController::new(10);
        let id = pending(&approvals, -1);
        let tap = t
            .apply_tap(&approvals, &query(OWNER, &format!("a:{}", id.simple())))
            .expect("tap");
        assert_eq!(tap.notice, "This request has already ended.");
        assert_ne!(
            approvals.get_resolution(id).map(|r| r.verdict),
            Some(Verdict::Allow)
        );
    }

    #[test]
    fn straddling_email_at_clip_boundary_is_masked_and_no_sha256_label() {
        let padding = "x".repeat(MAX_ARGS_CHARS.saturating_sub(52));
        let ev = event(
            json!({
                "a_to": "a@example.com",
                "body": format!("{padding} margaret.thornbury@example.com trailing")
            }),
            120,
        );
        let q = channel(TELEGRAM_API).question("agent", &ev, Utc::now());
        let text = q["text"].as_str().expect("text");
        assert!(
            text.contains("a@example.com"),
            "complete early recipient visible: {text}"
        );
        assert!(
            text.contains("m***@"),
            "straddling email should be masked at cut boundary: {text}"
        );
        assert!(
            !text.contains("margaret"),
            "no raw local-part prefix may leak at cut: {text}"
        );
        assert!(text.contains("more characters not shown"), "{text}");
        assert!(
            !text.contains("sha256:"),
            "no misleading sha256 label: {text}"
        );
    }

    #[tokio::test]
    async fn errors_never_contain_the_token() {
        // Nothing listens here: the error is reqwest's own, which would name the URL.
        let t = channel("http://127.0.0.1:1");
        let err = t
            .send("agent", &event(json!({}), 120))
            .await
            .expect_err("unreachable");
        assert!(!format!("{err:?} {t:?}").contains("test-token"));
    }
}
