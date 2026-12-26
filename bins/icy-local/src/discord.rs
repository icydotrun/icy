//! Approvals through the owner's own Discord bot, with no hosted service involved.
//!
//! The question goes out over Discord's REST API; button taps come back over its gateway, a
//! WebSocket this process opens to Discord. Both are outbound, so nothing listens for Discord and
//! no public address is needed.
//!
//! Security invariants:
//! - A tap counts only in the configured channel and only from a user ID in `approver_ids`.
//! - A tap becomes an `ApprovalDecision` for the exact pending call (`call_id` + `body_sha256`),
//!   signed with a key generated for this run that never leaves memory, and is submitted through
//!   [`ApprovalController::submit_signed_decision`]. Single use, expiry, freeze and the monotone
//!   floor are therefore enforced in the same place as for cloud decisions.
//! - Decisions carry the lowest [`AuthStrength`] and no grant, so a tap approves one call and can
//!   never create a lease or approve a tool pin.
//! - Agent-supplied text is sent only inside code formatting it cannot close, and only approvers
//!   can be pinged.
//! - No question is posted unless the gateway connection that carries the answer is ready.
//!
//! Discord stores the questions, and everyone in the channel can read them. Known credential
//! formats are masked before sending, in addition to `[sealed_handles].redact_fields`.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use icy_approve::{ApprovalController, ResolutionReason, sign_approval_decision_frame_with_auth};
use icy_config::DiscordConfig;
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

const DISCORD_API: &str = "https://discord.com/api/v10";
const DISCORD_GATEWAY: &str = "wss://gateway.discord.gg/?v=10&encoding=json";
/// Discord asks bots to identify themselves in this form.
const USER_AGENT: &str = concat!(
    "DiscordBot (https://icy.run, ",
    env!("CARGO_PKG_VERSION"),
    ")"
);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Discord allows one sign-in every five seconds, and a limited number a day.
const FIRST_BACKOFF: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// Discord rejects messages over 2000 characters, and the outcome is added to the question later.
const MAX_NAME_CHARS: usize = 100;
const MAX_ARGS_CHARS: usize = 1200;
const MAX_PINGS: usize = 10;

/// Failure of one request or gateway session.
#[derive(Debug, thiserror::Error)]
enum DiscordError {
    /// Retrying cannot fix this.
    #[error("Discord refused icy's bot (close code {0}); check its token")]
    Refused(u16),
    #[error("{0}")]
    Other(String),
}

/// Whether answers can reach us right now.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Link {
    Connecting,
    Ready,
    /// Discord refused the bot, so there will be no more attempts.
    Stopped,
}

/// The owner's Discord bot, as an approval channel.
#[derive(Clone)]
pub struct DiscordChannel {
    api: String,
    gateway: String,
    /// A secret.
    token: String,
    channel_id: String,
    approver_ids: Vec<String>,
    client: reqwest::Client,
    signing_key: SigningKey,
    link: watch::Sender<Link>,
}

impl std::fmt::Debug for DiscordChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscordChannel")
            .field("token", &"<REDACTED>")
            .field("signing_key", &"<REDACTED>")
            .finish_non_exhaustive()
    }
}

/// Stops the gateway task when dropped.
#[derive(Debug)]
pub struct DiscordTaskHandle(JoinHandle<()>);

impl Drop for DiscordTaskHandle {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// How to answer one button tap, once it has been judged.
struct Tap {
    /// `/interactions/<id>/<token>/callback`. The token is a secret for 15 minutes.
    callback: String,
    reply: Value,
}

/// A reply only the person who tapped can see.
fn whisper(text: &str) -> Value {
    json!({ "type": 4, "data": { "content": text, "flags": 64 } })
}

/// Prepares `text` for code formatting: hidden characters and backticks are spelled out, so it can
/// neither mislead nor close the formatting, and a cut is admitted. Masks any email address
/// straddling the cut boundary BEFORE slicing so no raw cut-off email prefix is ever emitted.
fn clip(text: &str, max: usize) -> String {
    // Before counting: spelling characters out makes the text longer.
    let text = visible(text).replace('`', r"\u{60}");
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

/// A name on one line, as inline code.
fn name(text: &str) -> String {
    format!("`{}`", clip(text, MAX_NAME_CHARS).replace('\n', " ").trim())
}

impl DiscordChannel {
    /// Builds the channel from `[discord]`, reading the bot token from the environment.
    pub fn from_config(cfg: &DiscordConfig) -> LocalResult<Self> {
        let token = std::env::var(&cfg.token_env).map_err(|_| {
            LocalError::Gateway(format!(
                "[discord] is configured but the {} environment variable is not set to your bot token",
                cfg.token_env
            ))
        })?;
        Self::new(cfg, token.trim(), DISCORD_API, DISCORD_GATEWAY)
    }

    /// Builds the channel with an explicit token and Discord addresses (for tests).
    pub fn new(cfg: &DiscordConfig, token: &str, api: &str, gateway: &str) -> LocalResult<Self> {
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(LocalError::Gateway(
                "the Discord bot token is empty or has characters no token has".to_owned(),
            ));
        }
        Ok(Self {
            api: api.to_owned(),
            gateway: gateway.to_owned(),
            token: token.to_owned(),
            channel_id: cfg.channel_id.clone(),
            approver_ids: cfg.approver_ids.clone(),
            client: reqwest::Client::builder()
                .user_agent(USER_AGENT)
                .timeout(REQUEST_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            signing_key: SigningKey::generate(&mut rand::rng()),
            link: watch::Sender::new(Link::Connecting),
        })
    }

    async fn post(&self, path: &str, body: &Value) -> Result<(), DiscordError> {
        let mut request = self.client.post(format!("{}{path}", self.api)).json(body);
        // An interaction reply is authorized by its own path and needs no bot token.
        if path.starts_with("/channels/") {
            request = request.header("Authorization", format!("Bot {}", self.token));
        }
        let response = request
            .send()
            .await
            .map_err(|e| DiscordError::Other(e.without_url().to_string()))?;
        match response.status() {
            status if status.is_success() => Ok(()),
            status => Err(DiscordError::Other(format!("Discord answered {status}"))),
        }
    }

    fn question(&self, agent_id: &str, event: &ApprovalEvent) -> Value {
        let pinged = &self.approver_ids[..self.approver_ids.len().min(MAX_PINGS)];
        let pings: String = pinged.iter().map(|id| format!("<@{id}> ")).collect();
        let button = |label: &str, style: u8, verb: &str| {
            json!({
                "type": 2,
                "style": style,
                "label": label,
                "custom_id": format!("{verb}:{}", event.call_id.simple()),
            })
        };
        json!({
            "content": format!(
                "{pings}{} wants to run {}\n```\n{}\n```\nDenied in {}s if nobody answers.",
                name(agent_id),
                name(&event.canonical_diff.namespaced_tool),
                clip(&masked_args(event), MAX_ARGS_CHARS),
                (event.expires_at - Utc::now()).num_seconds().max(0),
            ),
            "allowed_mentions": { "parse": [], "users": pinged },
            "components": [{ "type": 1, "components": [
                button("Approve", 3, "a"),
                button("Deny", 4, "d"),
            ] }],
        })
    }

    /// Asks the owner about `event`. An error means nobody was asked.
    pub(crate) async fn send(&self, agent_id: &str, event: &ApprovalEvent) -> LocalResult<()> {
        let failed = |why: String| {
            LocalError::Gateway(format!("could not ask on Discord; failing closed: {why}"))
        };
        // Discord restarts the connection now and then, so allow it a moment to come back.
        let mut link = self.link.subscribe();
        let ready = tokio::time::timeout(
            REQUEST_TIMEOUT,
            link.wait_for(|state| *state != Link::Connecting),
        )
        .await
        .is_ok_and(|state| state.is_ok_and(|state| *state == Link::Ready));
        if !ready {
            return Err(failed("not connected to Discord".to_owned()));
        }
        self.post(
            &format!("/channels/{}/messages", self.channel_id),
            &self.question(agent_id, event),
        )
        .await
        .map_err(|e| failed(e.to_string()))
    }

    /// Applies an `INTERACTION_CREATE`. `None` if it is not a button on one of icy's questions.
    fn apply_tap(&self, approvals: &ApprovalController, tap: &Value) -> Option<Tap> {
        // Type 3 is a tap on a message component.
        if tap["type"] != 3 || tap["channel_id"].as_str() != Some(&self.channel_id) {
            return None;
        }
        let (verb, id) = tap["data"]["custom_id"].as_str()?.split_once(':')?;
        let verdict = match verb {
            "a" => Verdict::Allow,
            "d" => Verdict::Deny,
            _ => return None,
        };
        let call_id = Uuid::try_parse(id).ok()?;
        // In a server the user is under `member`; in a direct message, at the top.
        let user_id = tap["member"]["user"]["id"]
            .as_str()
            .or_else(|| tap["user"]["id"].as_str())?;
        let callback = format!(
            "/interactions/{}/{}/callback",
            tap["id"].as_str()?,
            tap["token"].as_str()?
        );
        if !self.approver_ids.iter().any(|id| id == user_id) {
            tracing::warn!("ignored a Discord tap from a user who is not an approver");
            return Some(Tap {
                callback,
                reply: whisper("You are not allowed to answer this."),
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
                format!("discord:{user_id}"),
                now,
                None,
            );
            match approvals.submit_signed_decision(&self.signing_key.verifying_key(), &frame, now) {
                Ok(_) => {
                    tracing::info!(%call_id, ?verdict, "applied a Discord approval decision");
                    true
                }
                Err(err) => {
                    tracing::warn!(%call_id, error = %err, "a Discord tap was not applied");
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
            _ if answered => {
                return Some(Tap {
                    callback,
                    reply: whisper("This request has already ended."),
                });
            }
            (false, _) => "This request had already ended.".to_owned(),
            (true, Verdict::Allow) => format!("Approved by <@{user_id}>."),
            (true, _) => format!("Denied by <@{user_id}>."),
        };
        let question = tap["message"]["content"].as_str().unwrap_or_default();
        Some(Tap {
            callback,
            // Type 7 edits the question: the outcome goes in and the buttons go away.
            reply: json!({ "type": 7, "data": {
                "content": format!("{question}\n{outcome}"),
                "allowed_mentions": { "parse": [] },
                "components": [],
            } }),
        })
    }

    /// One gateway connection, from opening it until it ends.
    async fn session(
        self: &Arc<Self>,
        approvals: &ApprovalController,
        ready: &mut bool,
    ) -> Result<std::convert::Infallible, DiscordError> {
        let lost = |why: &str| DiscordError::Other(format!("the Discord connection {why}"));
        let (mut ws, _) = tokio::time::timeout(REQUEST_TIMEOUT, connect_async(&self.gateway))
            .await
            .map_err(|_| lost("timed out while opening"))?
            .map_err(|_| lost("could not be opened"))?;
        // Until Hello sets the pace, this is how long to wait for it.
        let mut every = REQUEST_TIMEOUT;
        let mut next_beat = Instant::now() + every;
        let mut acknowledged = false;
        let mut seq = Value::Null;
        loop {
            let message = tokio::select! {
                () = tokio::time::sleep_until(next_beat) => {
                    if !std::mem::take(&mut acknowledged) {
                        return Err(lost("went silent"));
                    }
                    next_beat = Instant::now() + every;
                    ws.send(heartbeat(&seq)).await.map_err(|_| lost("broke"))?;
                    continue;
                }
                message = ws.next() => message,
            };
            let frame = match message {
                Some(Ok(Message::Text(frame))) => frame,
                Some(Ok(Message::Close(frame))) => {
                    let code = frame.map_or(1000, |f| u16::from(f.code));
                    // A wrong token, or a sign-in Discord will never accept.
                    if matches!(code, 4004 | 4010..=4014) {
                        return Err(DiscordError::Refused(code));
                    }
                    return Err(lost(&format!("was closed (code {code})")));
                }
                Some(Ok(_)) => continue,
                None => return Err(lost("closed")),
                Some(Err(_)) => return Err(lost("broke")),
            };
            let Ok(event) = serde_json::from_str::<Value>(frame.as_str()) else {
                continue;
            };
            if !event["s"].is_null() {
                seq = event["s"].clone();
            }
            match event["op"].as_u64() {
                Some(10) => {
                    let pace = event["d"]["heartbeat_interval"].as_u64();
                    every = Duration::from_millis(pace.ok_or_else(|| lost("sent no pace"))?)
                        .max(Duration::from_secs(1));
                    next_beat = Instant::now() + every / 2;
                    acknowledged = true;
                    // Button taps need no intents: icy never reads messages.
                    let identify = json!({ "op": 2, "d": {
                        "token": self.token,
                        "intents": 0,
                        "properties": {
                            "os": std::env::consts::OS, "browser": "icy", "device": "icy",
                        },
                    } });
                    ws.send(Message::text(identify.to_string()))
                        .await
                        .map_err(|_| lost("broke"))?;
                }
                Some(11) => acknowledged = true,
                Some(1) => ws.send(heartbeat(&seq)).await.map_err(|_| lost("broke"))?,
                Some(7) => return Err(lost("is being restarted by Discord")),
                Some(9) => return Err(lost("lost its session")),
                Some(0) if event["t"] == "READY" => {
                    *ready = true;
                    self.link.send_replace(Link::Ready);
                    tracing::info!("listening for Discord approvals");
                }
                Some(0) if event["t"] == "INTERACTION_CREATE" => {
                    if let Some(tap) = self.apply_tap(approvals, &event["d"]) {
                        let channel = Arc::clone(self);
                        // On its own task, so a slow reply never delays the next answer.
                        tokio::spawn(async move {
                            if let Err(err) = channel.post(&tap.callback, &tap.reply).await {
                                tracing::warn!(error = %err, "could not answer a Discord tap");
                            }
                        });
                    }
                }
                _ => {}
            }
        }
    }

    async fn run(self: Arc<Self>, approvals: Arc<ApprovalController>) {
        let mut wait = FIRST_BACKOFF;
        loop {
            let mut ready = false;
            let Err(err) = self.session(&approvals, &mut ready).await;
            self.link.send_replace(Link::Connecting);
            if ready {
                wait = FIRST_BACKOFF;
            }
            if let DiscordError::Refused(_) = err {
                self.link.send_replace(Link::Stopped);
                tracing::error!(error = %err, "Discord approvals stopped; unanswered calls will be denied");
                return;
            }
            tracing::warn!(error = %err, retry_secs = wait.as_secs(), "could not read Discord answers");
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(MAX_BACKOFF);
        }
    }

    /// Starts reading answers into `approvals` until the handle is dropped.
    pub(crate) fn spawn(self: &Arc<Self>, approvals: Arc<ApprovalController>) -> DiscordTaskHandle {
        DiscordTaskHandle(tokio::spawn(Arc::clone(self).run(approvals)))
    }
}

fn heartbeat(seq: &Value) -> Message {
    Message::text(json!({ "op": 1, "d": seq }).to_string())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use icy_types::{CanonicalDiff, TaintState};
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;

    use super::*;

    const CHANNEL: &str = "100";
    const OWNER: &str = "42";
    const STRANGER: &str = "43";

    fn config() -> DiscordConfig {
        DiscordConfig {
            token_env: "UNUSED".to_owned(),
            channel_id: CHANNEL.to_owned(),
            approver_ids: vec![OWNER.to_owned()],
        }
    }

    fn channel(api: &str, gateway: &str) -> DiscordChannel {
        DiscordChannel::new(&config(), "test-secret", api, gateway).expect("channel")
    }

    fn offline() -> DiscordChannel {
        channel(DISCORD_API, DISCORD_GATEWAY)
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

    fn tap(user: &str, custom_id: &str) -> Value {
        json!({
            "type": 3, "id": "7", "token": "tap-secret", "channel_id": CHANNEL,
            "member": { "user": { "id": user } },
            "data": { "custom_id": custom_id },
            "message": { "content": "question" },
        })
    }

    async fn listen() -> (tokio::net::TcpListener, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("addr").to_string();
        (listener, address)
    }

    /// Plays Discord: answers every question with `taps` (`user`, `verb`), then stays quiet.
    /// Returns the API's and the gateway's addresses, and every API call it received.
    pub(crate) async fn spawn_fake_discord(
        taps: Vec<(&'static str, &'static str)>,
    ) -> (String, String, Arc<Mutex<Vec<(String, Value)>>>) {
        let (sockets, address) = listen().await;
        let gateway = format!("ws://{address}");
        let (ask, _) = tokio::sync::broadcast::channel::<String>(8);
        let asked = ask.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = sockets.accept().await {
                let mut asked = asked.subscribe();
                let mut ws = tokio_tungstenite::accept_async(stream)
                    .await
                    .expect("accept");
                let send = |v: Value| Message::text(v.to_string());
                ws.send(send(
                    json!({ "op": 10, "d": { "heartbeat_interval": 60000 } }),
                ))
                .await
                .expect("hello");
                let identify = ws.next().await.expect("identify").expect("identify");
                let identify: Value =
                    serde_json::from_str(identify.to_text().expect("text")).expect("json");
                assert_eq!(identify["op"], 2);
                assert_eq!(identify["d"]["token"], "test-secret");
                ws.send(send(json!({ "op": 0, "s": 1, "t": "READY", "d": {} })))
                    .await
                    .expect("ready");
                let taps = taps.clone();
                tokio::spawn(async move {
                    while let Ok(id) = asked.recv().await {
                        for (user, verb) in &taps {
                            let event = json!({
                                "op": 0, "s": 2, "t": "INTERACTION_CREATE",
                                "d": tap(user, &format!("{verb}:{id}")),
                            });
                            ws.send(send(event)).await.expect("tap");
                        }
                    }
                });
            }
        });

        let calls: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
        let seen = Arc::clone(&calls);
        let app = axum::Router::new().fallback(
            move |uri: axum::http::Uri, headers: axum::http::HeaderMap, body: String| {
                let (seen, ask) = (Arc::clone(&seen), ask.clone());
                async move {
                    let body: Value = serde_json::from_str(&body).expect("json body");
                    let path = uri.path().to_owned();
                    let auth = headers.get("authorization").map(|v| v.as_bytes());
                    if path == "/channels/100/messages" {
                        assert_eq!(auth, Some(&b"Bot test-secret"[..]));
                        let id = body["components"][0]["components"][0]["custom_id"]
                            .as_str()
                            .and_then(|id| id.strip_prefix("a:"))
                            .expect("approve button");
                        ask.send(id.to_owned()).expect("the gateway is connected");
                    } else {
                        assert_eq!(auth, None, "a tap's reply never carries the bot token");
                    }
                    seen.lock().expect("lock").push((path, body));
                    "{}"
                }
            },
        );
        let (listener, address) = listen().await;
        tokio::spawn(async move { axum::serve(listener, app).await });
        (format!("http://{address}"), gateway, calls)
    }

    #[test]
    fn unusable_tokens_are_refused_without_repeating_them() {
        for token in ["", "sec ret", "sec\nret"] {
            let err = DiscordChannel::new(&config(), token, DISCORD_API, DISCORD_GATEWAY)
                .expect_err("refused");
            assert!(!err.to_string().contains("sec"), "{err}");
        }
    }

    #[test]
    fn agent_text_cannot_leave_its_formatting_or_ping_anyone() {
        let ev = event(json!({ "body": "```\n@everyone <@1> \u{202E}" }), 120);
        let q = offline().question("a`b\n**c**", &ev);
        let content = q["content"].as_str().expect("content");
        assert_eq!(content.matches("```").count(), 2, "{content}");
        assert!(content.starts_with(r"<@42> `a\u{60}b **c**` wants to run `gmail__send`"));
        assert!(content.contains(r"\u{202e}"), "{content}");
        assert_eq!(
            q["allowed_mentions"],
            json!({ "parse": [], "users": [OWNER] })
        );
    }

    #[test]
    fn the_longest_question_still_fits_with_its_outcome() {
        let ids: Vec<String> = (0..50)
            .map(|n| format!("{}{n:02}", "1".repeat(18)))
            .collect();
        let cfg = DiscordConfig {
            approver_ids: ids.clone(),
            ..config()
        };
        let discord =
            DiscordChannel::new(&cfg, "t", DISCORD_API, DISCORD_GATEWAY).expect("channel");
        let mut ev = event(json!({ "body": "`\u{202E}".repeat(3000) }), 86_400);
        ev.canonical_diff.namespaced_tool = "t".repeat(5000);
        let q = discord.question(&"a".repeat(5000), &ev);
        let content = q["content"].as_str().expect("content");
        assert!(content.contains("more characters not shown"));
        let mut answer = tap(&ids[0], &format!("d:{}", ev.call_id.simple()));
        answer["message"]["content"] = json!(content);
        let reply = discord
            .apply_tap(&ApprovalController::new(10), &answer)
            .expect("tap")
            .reply;
        let edited = reply["data"]["content"].as_str().expect("content");
        assert!(edited.chars().count() + 30 <= 2000);
    }

    #[test]
    fn credentials_are_masked_but_recipients_are_not() {
        let key = format!("AKIA{}", "IOSFODNN7EXAMPLE");
        let ev = event(
            json!({ "to": "a@example.com", "body": format!("key {key}") }),
            120,
        );
        let q = offline().question("agent", &ev).to_string();
        assert!(!q.contains(&key), "{q}");
        assert!(q.contains("a@example.com"));
    }

    #[test]
    fn only_approvers_in_the_channel_decide_and_only_once() {
        let d = offline();
        let approvals = ApprovalController::new(10);
        let id = pending(&approvals, 120);
        let (approve, deny) = (format!("a:{}", id.simple()), format!("d:{}", id.simple()));

        let refused = d
            .apply_tap(&approvals, &tap(STRANGER, &approve))
            .expect("tap");
        assert_eq!(refused.reply["type"], 4, "the buttons stay for the owner");
        assert_eq!(refused.reply["data"]["flags"], 64);
        let mut elsewhere = tap(OWNER, &approve);
        elsewhere["channel_id"] = json!("999");
        assert!(d.apply_tap(&approvals, &elsewhere).is_none());
        let mut not_a_tap = tap(OWNER, &approve);
        not_a_tap["type"] = json!(2);
        assert!(d.apply_tap(&approvals, &not_a_tap).is_none());
        for custom_id in ["a:not-a-uuid", "a", &format!("x:{}", id.simple())] {
            assert!(d.apply_tap(&approvals, &tap(OWNER, custom_id)).is_none());
        }
        assert!(
            approvals.get_resolution(id).is_none(),
            "nothing decided yet"
        );

        let denied = d.apply_tap(&approvals, &tap(OWNER, &deny)).expect("tap");
        assert_eq!(denied.callback, "/interactions/7/tap-secret/callback");
        assert_eq!(denied.reply["type"], 7);
        assert_eq!(
            denied.reply["data"]["content"],
            "question\nDenied by <@42>."
        );
        assert_eq!(denied.reply["data"]["components"], json!([]));

        let again = d.apply_tap(&approvals, &tap(OWNER, &approve)).expect("tap");
        assert_eq!(
            again.reply["type"], 4,
            "the recorded answer is not replaced"
        );
        assert_eq!(
            approvals.get_resolution(id).expect("resolved").verdict,
            Verdict::Deny
        );
    }

    #[test]
    fn an_approval_is_weak_and_covers_one_call() {
        let approvals = ApprovalController::new(10);
        let id = pending(&approvals, 120);
        // In a direct message the user is at the top.
        let mut direct = tap(OWNER, &format!("a:{}", id.simple()));
        direct["user"] = direct["member"]["user"].take();
        offline().apply_tap(&approvals, &direct).expect("tap");
        let res = approvals.get_resolution(id).expect("resolved");
        assert_eq!(res.verdict, Verdict::Allow);
        assert_eq!(res.approved_by.as_deref(), Some("discord:42"));
        assert_eq!(res.auth_strength, Some(AuthStrength::Sms));
        assert!(res.grant.is_none());
    }

    #[test]
    fn an_expired_request_cannot_be_approved() {
        let approvals = ApprovalController::new(10);
        let id = pending(&approvals, -1);
        let late = offline()
            .apply_tap(&approvals, &tap(OWNER, &format!("a:{}", id.simple())))
            .expect("tap");
        let content = late.reply["data"]["content"].as_str().expect("content");
        assert!(content.contains("already ended"), "{content}");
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
        let q = offline().question("agent", &ev);
        let content = q["content"].as_str().expect("content");
        assert!(
            content.contains("a@example.com"),
            "complete early recipient visible: {content}"
        );
        assert!(
            content.contains("m***@"),
            "straddling email should be masked at cut boundary: {content}"
        );
        assert!(
            !content.contains("margaret"),
            "no raw local-part prefix may leak at cut: {content}"
        );
        assert!(content.contains("more characters not shown"), "{content}");
        assert!(
            !content.contains("sha256:"),
            "no misleading sha256 label: {content}"
        );
    }

    #[tokio::test]
    async fn a_refused_bot_stops_for_good_and_nothing_is_posted() {
        let (sockets, address) = listen().await;
        tokio::spawn(async move {
            let (stream, _) = sockets.accept().await.expect("accept");
            let mut ws = tokio_tungstenite::accept_async(stream)
                .await
                .expect("accept");
            let refusal = CloseFrame {
                code: 4004.into(),
                reason: "".into(),
            };
            ws.close(Some(refusal)).await.expect("close");
            while ws.next().await.is_some() {}
        });
        let d = Arc::new(channel("http://127.0.0.1:1", &format!("ws://{address}")));
        let task = d.spawn(Arc::new(ApprovalController::new(10)));
        let err = d
            .send("agent", &event(json!({}), 120))
            .await
            .expect_err("not connected");
        assert!(err.to_string().contains("not connected"), "{err}");
        assert!(!format!("{err:?} {d:?}").contains("test-secret"));
        assert_eq!(*d.link.borrow(), Link::Stopped);
        drop(task);
    }
}
