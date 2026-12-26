//! Approvals through the owner's own Slack app, with no hosted service involved.
//!
//! The question goes out with `chat.postMessage`; button taps come back over Socket Mode, a
//! WebSocket this process opens to Slack. Both are outbound, so nothing listens for Slack and no
//! public address is needed.
//!
//! Security invariants:
//! - A tap counts only in the configured channel and only from a user ID in `approver_ids`.
//! - A tap becomes an `ApprovalDecision` for the exact pending call (`call_id` + `body_sha256`),
//!   signed with a key generated for this run that never leaves memory, and is submitted through
//!   [`ApprovalController::submit_signed_decision`]. Single use, expiry, freeze and the monotone
//!   floor are therefore enforced in the same place as for cloud decisions.
//! - Decisions carry the lowest [`AuthStrength`] and no grant, so a tap approves one call and can
//!   never create a lease or approve a tool pin.
//! - Agent-supplied text is sent only as raw `rich_text` elements, which Slack never parses for
//!   mentions, links or formatting.
//! - No question is posted unless the socket that carries the answer is open.
//!
//! Slack stores the questions, and everyone in the channel can read them. Known credential formats
//! are masked before sending, in addition to `[sealed_handles].redact_fields`.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use icy_approve::{ApprovalController, ResolutionReason, sign_approval_decision_frame_with_auth};
use icy_config::SlackConfig;
use icy_types::{ApprovalEvent, AuthStrength, Verdict};
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

use crate::error::{LocalError, LocalResult};
use crate::telegram::{masked_args, visible};

const SLACK_API: &str = "https://slack.com/api";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_BACKOFF: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
const PING_EVERY: Duration = Duration::from_secs(30);
/// A socket that has been silent this long, despite our pings, is dead.
const SILENCE_LIMIT: Duration = Duration::from_secs(90);
const MAX_NAME_CHARS: usize = 200;
const MAX_ARGS_CHARS: usize = 2800;
const ACTION_APPROVE: &str = "icy_approve";
const ACTION_DENY: &str = "icy_deny";

/// Failure of one Web API call or socket session.
#[derive(Debug, thiserror::Error)]
enum SlackError {
    /// Retrying cannot fix this.
    #[error("Slack refused icy's app ({0}); check its tokens and that Socket Mode is on")]
    Refused(String),
    #[error("{0}")]
    Other(String),
}

/// Whether answers can reach us right now.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Link {
    Connecting,
    Open,
    /// Slack refused the app, so there will be no more attempts.
    Stopped,
}

/// The owner's Slack app, as an approval channel.
#[derive(Clone)]
pub struct SlackChannel {
    api: String,
    /// `xoxb-...`: posts questions. A secret.
    bot_token: String,
    /// `xapp-...`: opens the socket. A secret.
    app_token: String,
    channel_id: String,
    approver_ids: Vec<String>,
    client: reqwest::Client,
    signing_key: SigningKey,
    link: watch::Sender<Link>,
}

impl std::fmt::Debug for SlackChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlackChannel")
            .field("bot_token", &"<REDACTED>")
            .field("app_token", &"<REDACTED>")
            .field("signing_key", &"<REDACTED>")
            .finish_non_exhaustive()
    }
}

/// Stops the socket task when dropped.
#[derive(Debug)]
pub struct SlackTaskHandle(JoinHandle<()>);

impl Drop for SlackTaskHandle {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What to tell Slack about one button tap, once it has been judged.
struct Tap {
    user_id: String,
    /// A reply only the person who tapped can see.
    whisper: Option<&'static str>,
    /// The question's timestamp and its new content, when its buttons should go.
    edit: Option<(String, Value)>,
}

/// Shortens `text` and says so, with characters that could reorder or hide text spelled out.
/// Masks any email address straddling the cut boundary BEFORE slicing so no raw cut-off email
/// prefix is ever emitted while keeping complete recipients before the cut visible.
fn clip(text: &str, max: usize) -> String {
    // Before counting: spelling characters out makes the text longer.
    let text = visible(text);
    if text.chars().count() <= max {
        return text;
    }
    let text = icy_store_sqlite::mask_straddling_emails_at_char_limit(&text, max);
    let total = text.chars().count();
    if total <= max {
        return text;
    }
    let shown: String = text.chars().take(max).collect();
    format!("{shown}\n[cut: {} more characters not shown]", total - max)
}

fn text(text: impl Into<String>) -> Value {
    json!({ "type": "text", "text": text.into() })
}

fn line(elements: Vec<Value>) -> Value {
    json!({ "type": "rich_text", "elements": [{ "type": "rich_text_section", "elements": elements }] })
}

/// Reads a token from the environment and checks it is the right one of the two.
fn token_from_env(var: &str, prefix: &str) -> LocalResult<String> {
    let token = std::env::var(var).map_err(|_| {
        LocalError::Gateway(format!(
            "[slack] is configured but the {var} environment variable is not set (it should hold the token that starts with {prefix})"
        ))
    })?;
    Ok(token.trim().to_owned())
}

impl SlackChannel {
    /// Builds the channel from `[slack]`, reading both tokens from the environment.
    pub fn from_config(cfg: &SlackConfig) -> LocalResult<Self> {
        Self::new(
            cfg,
            &token_from_env(&cfg.bot_token_env, "xoxb-")?,
            &token_from_env(&cfg.app_token_env, "xapp-")?,
            SLACK_API,
        )
    }

    /// Builds the channel with explicit tokens and Web API base URL (for tests).
    pub fn new(
        cfg: &SlackConfig,
        bot_token: &str,
        app_token: &str,
        api: &str,
    ) -> LocalResult<Self> {
        for (token, prefix, what) in [
            (bot_token, "xoxb-", "bot"),
            (app_token, "xapp-", "app-level"),
        ] {
            // The value is not echoed.
            if !token.starts_with(prefix) || !token.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(LocalError::Gateway(format!(
                    "the Slack {what} token should start with {prefix}"
                )));
            }
        }
        Ok(Self {
            api: api.to_owned(),
            bot_token: bot_token.to_owned(),
            app_token: app_token.to_owned(),
            channel_id: cfg.channel_id.clone(),
            approver_ids: cfg.approver_ids.clone(),
            client: reqwest::Client::builder()
                .connect_timeout(REQUEST_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            signing_key: SigningKey::generate(&mut rand::rng()),
            link: watch::Sender::new(Link::Connecting),
        })
    }

    /// Calls a Web API method and returns the whole reply.
    async fn call(&self, method: &str, token: &str, body: &Value) -> Result<Value, SlackError> {
        let transport = |e: reqwest::Error| SlackError::Other(e.to_string());
        let response = self
            .client
            .post(format!("{}/{method}", self.api))
            .timeout(REQUEST_TIMEOUT)
            .bearer_auth(token)
            .json(body)
            .send()
            .await
            .map_err(transport)?;
        let status = response.status();
        if !status.is_success() {
            return Err(SlackError::Other(format!("Slack answered {status}")));
        }
        let reply: Value = response.json().await.map_err(transport)?;
        if reply["ok"] == true {
            return Ok(reply);
        }
        let error = reply["error"].as_str().unwrap_or("no reason given");
        Err(match error {
            "invalid_auth"
            | "not_authed"
            | "account_inactive"
            | "token_revoked"
            | "token_expired"
            | "not_allowed_token_type"
            | "missing_scope" => SlackError::Refused(error.to_owned()),
            _ => SlackError::Other(format!("Slack answered {error}")),
        })
    }

    fn question(&self, agent_id: &str, event: &ApprovalEvent) -> Value {
        let tool = clip(&event.canonical_diff.namespaced_tool, MAX_NAME_CHARS);
        let seconds = (event.expires_at - Utc::now()).num_seconds().max(0);
        let mut heading: Vec<Value> = Vec::new();
        for id in &self.approver_ids {
            heading.push(json!({ "type": "user", "user_id": id }));
            heading.push(text(" "));
        }
        heading.push(json!({
            "type": "text", "text": clip(agent_id, MAX_NAME_CHARS), "style": { "bold": true },
        }));
        heading.push(text(" wants to run "));
        heading.push(json!({ "type": "text", "text": tool, "style": { "code": true } }));
        let button = |label: &str, style: &str, action: &str| {
            json!({
                "type": "button",
                "text": { "type": "plain_text", "text": label },
                "style": style,
                "action_id": action,
                "value": event.call_id.simple().to_string(),
            })
        };
        json!({
            "channel": self.channel_id,
            // Shown in notifications. Fixed, because Slack does parse this field.
            "text": "An agent is asking for approval",
            "unfurl_links": false,
            "unfurl_media": false,
            "blocks": [
                line(heading),
                { "type": "rich_text", "elements": [{
                    "type": "rich_text_preformatted",
                    "elements": [text(clip(&masked_args(event), MAX_ARGS_CHARS))],
                }] },
                line(vec![text(format!("Denied in {seconds}s if nobody answers."))]),
                { "type": "actions", "elements": [
                    button("Approve", "primary", ACTION_APPROVE),
                    button("Deny", "danger", ACTION_DENY),
                ] },
            ],
        })
    }

    /// Asks the owner about `event`. An error means nobody was asked.
    pub(crate) async fn send(&self, agent_id: &str, event: &ApprovalEvent) -> LocalResult<()> {
        let failed = |why: String| {
            LocalError::Gateway(format!("could not ask on Slack; failing closed: {why}"))
        };
        // Slack refreshes the socket now and then, so allow it a moment to come back.
        let mut link = self.link.subscribe();
        let open = tokio::time::timeout(
            REQUEST_TIMEOUT,
            link.wait_for(|state| *state != Link::Connecting),
        )
        .await
        .is_ok_and(|state| state.is_ok_and(|state| *state == Link::Open));
        if !open {
            return Err(failed("not connected to Slack".to_owned()));
        }
        self.call(
            "chat.postMessage",
            &self.bot_token,
            &self.question(agent_id, event),
        )
        .await
        .map(drop)
        .map_err(|e| failed(e.to_string()))
    }

    /// Applies a `block_actions` payload. `None` if it is not a button on one of icy's questions.
    fn apply_tap(&self, approvals: &ApprovalController, payload: &Value) -> Option<Tap> {
        if payload["type"] != "block_actions"
            || payload["channel"]["id"].as_str() != Some(&self.channel_id)
        {
            return None;
        }
        let action = &payload["actions"][0];
        let verdict = match action["action_id"].as_str()? {
            ACTION_APPROVE => Verdict::Allow,
            ACTION_DENY => Verdict::Deny,
            _ => return None,
        };
        let call_id = Uuid::try_parse(action["value"].as_str()?).ok()?;
        let user_id = payload["user"]["id"].as_str()?.to_owned();
        if !self.approver_ids.contains(&user_id) {
            tracing::warn!("ignored a Slack tap from a user who is not an approver");
            return Some(Tap {
                user_id,
                whisper: Some("You are not allowed to answer this."),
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
                format!("slack:{user_id}"),
                now,
                None,
            );
            match approvals.submit_signed_decision(&self.signing_key.verifying_key(), &frame, now) {
                Ok(_) => {
                    tracing::info!(%call_id, ?verdict, "applied a Slack approval decision");
                    true
                }
                Err(err) => {
                    tracing::warn!(%call_id, error = %err, "a Slack tap was not applied");
                    false
                }
            }
        });
        // When another tap got there first, the message already says who answered.
        let answered = !applied
            && approvals.get_resolution(call_id).is_some_and(|r| {
                matches!(
                    r.reason,
                    ResolutionReason::OwnerApproved | ResolutionReason::OwnerDenied
                )
            });
        let outcome = match (applied, verdict) {
            (false, _) => vec![text("This request had already ended.")],
            (true, verdict) => vec![
                text(if verdict == Verdict::Allow {
                    "Approved by "
                } else {
                    "Denied by "
                }),
                json!({ "type": "user", "user_id": user_id }),
            ],
        };
        let edit = payload["message"]["ts"]
            .as_str()
            .filter(|_| !answered)
            .map(|ts| {
                let mut blocks: Vec<Value> = payload["message"]["blocks"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|block| block["type"] != "actions")
                    .cloned()
                    .collect();
                blocks.push(line(outcome));
                (ts.to_owned(), Value::Array(blocks))
            });
        Some(Tap {
            user_id,
            whisper: (!applied).then_some("This request has already ended."),
            edit,
        })
    }

    /// Replaces the buttons with the outcome, and answers a tap that did not count.
    async fn report(&self, tap: Tap) {
        if let Some(whisper) = tap.whisper {
            let body = json!({ "channel": self.channel_id, "user": tap.user_id, "text": whisper });
            if let Err(err) = self
                .call("chat.postEphemeral", &self.bot_token, &body)
                .await
            {
                tracing::warn!(error = %err, "could not answer a Slack tap");
            }
        }
        if let Some((ts, blocks)) = tap.edit {
            let body = json!({
                "channel": self.channel_id,
                "ts": ts,
                "text": "This approval request has ended",
                "blocks": blocks,
            });
            if let Err(err) = self.call("chat.update", &self.bot_token, &body).await {
                tracing::warn!(error = %err, "could not update an answered Slack question");
            }
        }
    }

    /// One socket, from opening it until it closes. `Ok` means Slack asked for a new one.
    async fn session(
        self: &Arc<Self>,
        approvals: &ApprovalController,
        opened: &mut bool,
    ) -> Result<(), SlackError> {
        let reply = self
            .call("apps.connections.open", &self.app_token, &json!({}))
            .await?;
        // The URL carries a ticket for the socket, so it stays out of every error and log.
        let url = reply["url"].as_str().unwrap_or_default();
        if !is_slack_socket(url, &self.api) {
            return Err(SlackError::Other(
                "Slack gave no usable socket address".to_owned(),
            ));
        }
        let lost = |why: &str| SlackError::Other(format!("the Slack socket {why}"));
        let (mut ws, _) = tokio::time::timeout(REQUEST_TIMEOUT, connect_async(url))
            .await
            .map_err(|_| lost("timed out while connecting"))?
            .map_err(|_| lost("could not be opened"))?;
        let mut ping = tokio::time::interval_at(Instant::now() + PING_EVERY, PING_EVERY);
        let mut heard = Instant::now();
        loop {
            let message = tokio::select! {
                _ = ping.tick() => {
                    if heard.elapsed() > SILENCE_LIMIT {
                        return Err(lost("went silent"));
                    }
                    ws.send(Message::Ping(Vec::new().into()))
                        .await
                        .map_err(|_| lost("broke"))?;
                    continue;
                }
                message = ws.next() => message,
            };
            heard = Instant::now();
            let frame = match message {
                Some(Ok(Message::Text(frame))) => frame,
                Some(Ok(Message::Close(_))) | None => return Err(lost("closed")),
                Some(Ok(_)) => continue,
                Some(Err(_)) => return Err(lost("broke")),
            };
            let Ok(envelope) = serde_json::from_str::<Value>(frame.as_str()) else {
                continue;
            };
            // Slack shows the person an error unless every envelope is acknowledged in 3 seconds.
            if let Some(id) = envelope["envelope_id"].as_str() {
                ws.send(Message::text(json!({ "envelope_id": id }).to_string()))
                    .await
                    .map_err(|_| lost("broke"))?;
            }
            match envelope["type"].as_str() {
                Some("hello") => {
                    *opened = true;
                    self.link.send_replace(Link::Open);
                    tracing::info!("listening for Slack approvals");
                }
                Some("disconnect") if envelope["reason"] == "link_disabled" => {
                    return Err(SlackError::Refused("Socket Mode is off".to_owned()));
                }
                Some("disconnect") => return Ok(()),
                Some("interactive") => {
                    if let Some(tap) = self.apply_tap(approvals, &envelope["payload"]) {
                        let channel = Arc::clone(self);
                        // On its own task, so a slow reply never delays the next answer.
                        tokio::spawn(async move { channel.report(tap).await });
                    }
                }
                _ => {}
            }
        }
    }

    async fn run(self: Arc<Self>, approvals: Arc<ApprovalController>) {
        let mut wait = FIRST_BACKOFF;
        loop {
            let mut opened = false;
            let ended = self.session(&approvals, &mut opened).await;
            self.link.send_replace(Link::Connecting);
            if opened {
                wait = FIRST_BACKOFF;
            }
            match ended {
                // A routine refresh. Only a socket that worked earns an immediate retry.
                Ok(()) if opened => continue,
                Ok(()) => tracing::warn!("Slack closed the socket before it was ready"),
                Err(err @ SlackError::Refused(_)) => {
                    self.link.send_replace(Link::Stopped);
                    tracing::error!(error = %err, "Slack approvals stopped; unanswered calls will be denied");
                    return;
                }
                Err(err) => {
                    tracing::warn!(error = %err, retry_secs = wait.as_secs(), "could not read Slack answers");
                }
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(MAX_BACKOFF);
        }
    }

    /// Starts reading answers into `approvals` until the handle is dropped.
    pub(crate) fn spawn(self: &Arc<Self>, approvals: Arc<ApprovalController>) -> SlackTaskHandle {
        SlackTaskHandle(tokio::spawn(Arc::clone(self).run(approvals)))
    }
}

/// Accepts Slack's own `wss://` hosts, and loopback only when the Web API is loopback too (tests).
fn is_slack_socket(url: &str, api: &str) -> bool {
    let Ok(url) = url::Url::parse(url) else {
        return false;
    };
    let host = url.host_str().unwrap_or_default();
    match url.scheme() {
        "wss" => host == "slack.com" || host.ends_with(".slack.com"),
        "ws" => host == "127.0.0.1" && api.starts_with("http://127.0.0.1:"),
        _ => false,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use icy_types::{CanonicalDiff, TaintState};

    use super::*;

    const CHANNEL: &str = "C100";
    const OWNER: &str = "U42";
    const STRANGER: &str = "U43";

    fn config() -> SlackConfig {
        SlackConfig {
            bot_token_env: "UNUSED".to_owned(),
            app_token_env: "UNUSED".to_owned(),
            channel_id: CHANNEL.to_owned(),
            approver_ids: vec![OWNER.to_owned()],
        }
    }

    fn channel(api: &str) -> SlackChannel {
        SlackChannel::new(&config(), "xoxb-test-secret", "xapp-test-secret", api).expect("channel")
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

    fn payload(user: &str, action: &str, value: &str) -> Value {
        json!({
            "type": "block_actions",
            "user": { "id": user },
            "channel": { "id": CHANNEL },
            "message": { "ts": "1.2", "blocks": [
                { "type": "rich_text", "elements": [] }, { "type": "actions", "elements": [] },
            ] },
            "actions": [{ "action_id": action, "value": value }],
        })
    }

    /// Plays Slack: answers every question with `taps` (`user`, `action`), then stays quiet.
    /// The first socket closes for a routine refresh, as real ones do. Returns the API's address
    /// and every Web API call it received.
    pub(crate) async fn spawn_fake_slack(
        taps: Vec<(&'static str, &'static str)>,
    ) -> (String, Arc<Mutex<Vec<(String, Value)>>>) {
        let sockets = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let socket_url = format!("ws://{}", sockets.local_addr().expect("addr"));
        let (ask, _) = tokio::sync::broadcast::channel::<String>(8);
        let asked = ask.clone();
        tokio::spawn(async move {
            let mut first = true;
            while let Ok((stream, _)) = sockets.accept().await {
                let mut asked = asked.subscribe();
                let mut ws = tokio_tungstenite::accept_async(stream)
                    .await
                    .expect("accept");
                let send = |v: Value| Message::text(v.to_string());
                ws.send(send(json!({ "type": "hello" })))
                    .await
                    .expect("hello");
                if std::mem::take(&mut first) {
                    let refresh = json!({ "type": "disconnect", "reason": "refresh_requested" });
                    ws.send(send(refresh)).await.expect("refresh");
                    continue;
                }
                let taps = taps.clone();
                tokio::spawn(async move {
                    while let Ok(value) = asked.recv().await {
                        for (n, (user, action)) in taps.iter().enumerate() {
                            let id = format!("envelope-{n}");
                            let envelope = json!({
                                "envelope_id": id, "type": "interactive",
                                "payload": payload(user, action, &value),
                            });
                            ws.send(send(envelope)).await.expect("tap");
                            let ack = ws.next().await.expect("ack").expect("ack");
                            let ack: Value =
                                serde_json::from_str(ack.to_text().expect("text")).expect("json");
                            assert_eq!(ack, json!({ "envelope_id": id }));
                        }
                    }
                });
            }
        });

        let calls: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
        let seen = Arc::clone(&calls);
        let app = axum::Router::new().fallback(
            move |uri: axum::http::Uri, headers: axum::http::HeaderMap, body: String| {
                let (seen, ask, socket_url) = (Arc::clone(&seen), ask.clone(), socket_url.clone());
                async move {
                    let body: Value = serde_json::from_str(&body).expect("json body");
                    let method = uri.path().trim_start_matches('/').to_owned();
                    let token = if method == "apps.connections.open" {
                        "Bearer xapp-test-secret"
                    } else {
                        "Bearer xoxb-test-secret"
                    };
                    assert_eq!(headers["authorization"], token, "{method}");
                    if method == "chat.postMessage" {
                        let buttons = &body["blocks"][3]["elements"];
                        let value = buttons[0]["value"].as_str().expect("value").to_owned();
                        ask.send(value).expect("a socket is open");
                    }
                    seen.lock().expect("lock").push((method, body));
                    json!({ "ok": true, "url": socket_url }).to_string()
                }
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let api = format!("http://{}", listener.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(listener, app).await });
        (api, calls)
    }

    #[test]
    fn the_wrong_or_malformed_tokens_are_refused_without_repeating_them() {
        for (bot, app) in [
            ("", ""),
            ("xapp-secret", "xoxb-secret"),
            ("xoxb-secret", "xoxb-secret"),
            ("xoxb-sec\nret", "xapp-secret"),
        ] {
            let err = SlackChannel::new(&config(), bot, app, SLACK_API).expect_err("refused");
            assert!(!err.to_string().contains("secret"), "{err}");
        }
    }

    #[test]
    fn only_slacks_own_socket_addresses_are_used() {
        assert!(is_slack_socket(
            "wss://wss-primary.slack.com/link/?ticket=x",
            SLACK_API
        ));
        for bad in [
            "",
            "ws://wss-primary.slack.com/",
            "wss://slack.com.example.com/",
            "wss://evilslack.com/",
            "ws://127.0.0.1:1/",
        ] {
            assert!(!is_slack_socket(bad, SLACK_API), "{bad}");
        }
    }

    #[test]
    fn agent_text_stays_raw_and_cuts_are_admitted() {
        let hostile = "<!channel> *x* \u{202E}".repeat(400);
        let ev = event(json!({ "body": hostile }), 120);
        let q = channel(SLACK_API).question("<!here>", &ev);
        assert_eq!(q["text"], "An agent is asking for approval");
        let blocks = q["blocks"].as_array().expect("blocks");
        assert!(blocks[..3].iter().all(|b| b["type"] == "rich_text"));
        let args = blocks[1]["elements"][0]["elements"][0]["text"]
            .as_str()
            .expect("args");
        assert!(args.contains("more characters not shown"));
        assert!(
            !args.contains('\u{202E}'),
            "text direction cannot be flipped"
        );
        assert_eq!(blocks[0]["elements"][0]["elements"][0]["user_id"], OWNER);
    }

    #[test]
    fn spelling_out_hidden_characters_keeps_the_question_short() {
        let ev = event(json!({ "path": "\u{202E}".repeat(3000) }), 120);
        let q = channel(SLACK_API).question("agent", &ev);
        let args = q["blocks"][1]["elements"][0]["elements"][0]["text"]
            .as_str()
            .expect("args");
        assert!(args.contains(r"\u{202e}"), "{args}");
        assert!(args.contains("more characters not shown"));
        assert!(args.chars().count() < MAX_ARGS_CHARS + 100);
    }

    #[test]
    fn credentials_are_masked_but_recipients_are_not() {
        let key = format!("AKIA{}", "IOSFODNN7EXAMPLE");
        let ev = event(
            json!({ "to": "a@example.com", "body": format!("key {key}") }),
            120,
        );
        let q = channel(SLACK_API).question("agent", &ev).to_string();
        assert!(!q.contains(&key), "{q}");
        assert!(q.contains("a@example.com"));
    }

    #[test]
    fn only_approvers_in_the_channel_decide_and_only_once() {
        let s = channel(SLACK_API);
        let approvals = ApprovalController::new(10);
        let id = pending(&approvals, 120);
        let value = id.simple().to_string();

        let refused = s
            .apply_tap(&approvals, &payload(STRANGER, ACTION_APPROVE, &value))
            .expect("tap");
        assert_eq!(refused.whisper, Some("You are not allowed to answer this."));
        assert!(refused.edit.is_none(), "the buttons stay for the owner");
        let mut elsewhere = payload(OWNER, ACTION_APPROVE, &value);
        elsewhere["channel"]["id"] = json!("C999");
        assert!(s.apply_tap(&approvals, &elsewhere).is_none());
        for (action, value) in [("other", value.as_str()), (ACTION_APPROVE, "not-a-uuid")] {
            assert!(
                s.apply_tap(&approvals, &payload(OWNER, action, value))
                    .is_none()
            );
        }
        assert!(
            approvals.get_resolution(id).is_none(),
            "nothing decided yet"
        );

        let denied = s
            .apply_tap(&approvals, &payload(OWNER, ACTION_DENY, &value))
            .expect("tap");
        let (ts, blocks) = denied.edit.expect("edit");
        assert_eq!(ts, "1.2");
        assert!(!blocks.to_string().contains("actions"), "buttons are gone");
        assert!(blocks.to_string().contains("Denied by "));

        let again = s
            .apply_tap(&approvals, &payload(OWNER, ACTION_APPROVE, &value))
            .expect("tap");
        assert!(again.whisper.is_some());
        assert!(again.edit.is_none(), "the recorded answer is not replaced");
        assert_eq!(
            approvals.get_resolution(id).expect("resolved").verdict,
            Verdict::Deny
        );
    }

    #[test]
    fn an_approval_is_weak_and_covers_one_call() {
        let s = channel(SLACK_API);
        let approvals = ApprovalController::new(10);
        let id = pending(&approvals, 120);
        let value = id.simple().to_string();
        s.apply_tap(&approvals, &payload(OWNER, ACTION_APPROVE, &value));
        let res = approvals.get_resolution(id).expect("resolved");
        assert_eq!(res.verdict, Verdict::Allow);
        assert_eq!(res.approved_by.as_deref(), Some("slack:U42"));
        assert_eq!(res.auth_strength, Some(AuthStrength::Sms));
        assert!(res.grant.is_none());
    }

    #[test]
    fn an_expired_request_cannot_be_approved() {
        let s = channel(SLACK_API);
        let approvals = ApprovalController::new(10);
        let id = pending(&approvals, -1);
        let value = id.simple().to_string();
        let tap = s
            .apply_tap(&approvals, &payload(OWNER, ACTION_APPROVE, &value))
            .expect("tap");
        assert_eq!(tap.whisper, Some("This request has already ended."));
        let (_, blocks) = tap.edit.expect("dead buttons are removed");
        assert!(blocks.to_string().contains("already ended"));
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
        let q = channel(SLACK_API).question("agent", &ev);
        let rendered = q.to_string();
        assert!(
            rendered.contains("a@example.com"),
            "complete early recipient visible: {rendered}"
        );
        assert!(
            rendered.contains("m***@"),
            "straddling email should be masked at cut boundary: {rendered}"
        );
        assert!(
            !rendered.contains("margaret"),
            "no raw local-part prefix may leak at cut: {rendered}"
        );
        assert!(rendered.contains("more characters not shown"), "{rendered}");
        assert!(
            !rendered.contains("sha256:"),
            "no misleading sha256 label: {rendered}"
        );
    }

    #[tokio::test]
    async fn a_refused_app_stops_for_good_and_nothing_is_posted() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&calls);
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            seen.lock().expect("lock").push(uri.path().to_owned());
            async { json!({ "ok": false, "error": "invalid_auth" }).to_string() }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let api = format!("http://{}", listener.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(listener, app).await });

        let s = Arc::new(channel(&api));
        let task = s.spawn(Arc::new(ApprovalController::new(10)));
        let err = s
            .send("agent", &event(json!({}), 120))
            .await
            .expect_err("not connected");
        assert!(!format!("{err:?} {s:?}").contains("test-secret"));
        assert_eq!(*calls.lock().expect("lock"), ["/apps.connections.open"]);
        drop(task);
    }
}
