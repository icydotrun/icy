# Held actions

An ask that nobody answers in time can wait instead of being denied. The owner answers it later, and a yes lets that exact call go out once.

This page assumes you have finished the [Quickstart](../README.md#quickstart), including `cvc5` on your `PATH` (without it `icy up` stops with `symcc verification error: IO error during a solver operation`), and that `icy` is running.

Held actions need a paired service that implements the messages under [For services](#for-services), shows held actions to the owner, and sends back the signed answer. It is off by default, because a service that doesn't know these messages may reject them. **No service shipped with icy supports held actions yet:** the Cloudflare inbox in [`deploy/cloudflare/`](../deploy/cloudflare/README.md) answers live approvals but does not handle held-action frames, and the hosted app.icy.run cannot be paired with self-hosted icy yet (see the [approvals guide](https://icy.run/docs/approvals/)). Only set `held_actions = true` for a service that supports them. Pair it with `icy login --cloud-url <service URL>` (default `https://app.icy.run`), open the `pair_url` it prints, check the fingerprint and press Pair. Without such a service, calls can still stage locally with `on_no_approver = "stage"`, but no owner can answer them and the held-action endpoints stay inactive (see [What a yes covers](#what-a-yes-covers)).

```toml
[gateway]
approval_timeout_secs = 120   # default: how long a linked approver has to answer
on_ask_timeout = "stage"      # hold an ask after approval_timeout_secs if a linked approver doesn't answer
on_no_approver = "stage"      # hold an ask immediately when no approver is reachable (default: "deny")

[cloud]
enabled = true
relay_url = "wss://your-service.example/v1/relay"   # the WebSocket URL your service gives you
held_actions = true           # send held actions to the owner
```

`on_no_approver = "stage"` holds asks immediately when no approver is reachable. `on_ask_timeout = "stage"` instead holds an ask after `approval_timeout_secs` (default 120) when a linked approver doesn't answer. With no approver linked and `on_no_approver` left at its default `"deny"`, an ask is denied immediately with `ICY_NO_APPROVER_LINKED` — `on_ask_timeout` alone stages nothing.

Start icy with the service's public key (the Cloudflare inbox shows this line with its own key filled in):

```bash
ICY_CLOUD_PUBKEY_HEX=<64-char hex public key from your service> icy up
# or: icy up --cloud-pubkey-hex <64-char hex public key from your service>
```

Held actions are only active when `[cloud] enabled = true`, `held_actions = true`, and this key is set. Without the key, `held_actions = true` silently does nothing: calls still stage locally, but no `held_action` is sent to the service, `GET /v1/actions/<stage_id>` returns 404, and retries fail with `ICY_PASS_NOT_APPROVED`. An invalid key stops `icy up` at startup with `invalid Ed25519 public key`.

## What happens

1. An ask needs an owner and either no approver is reachable (`on_no_approver = "stage"`), or a linked approver doesn't answer within `approval_timeout_secs` (`on_ask_timeout = "stage"`). icy replies with the error code `ICY_ACTION_STAGED` and a `stage_id`, and (when the service key is configured) sends the service a `held_action`.
2. The owner has 24 hours to answer. The service sends back a signed `held_action_decision`.
3. After a yes, the agent makes the same call again with the header `X-Icy-Stage-Id: <stage_id>`. icy sends it once.
4. icy reports the outcome to the service in a `held_action_result`.

The agent can look up its own action at any time, using the gateway base URL (default `http://127.0.0.1:8737`) and the agent key printed once by `icy init`:

```bash
export ICY_AGENT_TOKEN=<your agent key>
curl -H "Authorization: Bearer $ICY_AGENT_TOKEN" \
  http://127.0.0.1:8737/v1/actions/<stage_id>
```

```json
{"stage_id": "...", "status": "approved", "answer_by": "...", "send_by": "...", "call_id": null}
```

Without the `Authorization` header, this returns 401 `ICY_AUTH_MISSING_TOKEN`. If no agent tokens are configured, icy falls back to the `default-agent` identity. A 404 means held actions are inactive, the id was mistyped, or the action belongs to another agent.

| Status | Meaning |
| --- | --- |
| `waiting` | The owner hasn't answered. |
| `approved` | The owner said yes and the call hasn't been repeated yet. |
| `rejected` | The owner said no. |
| `expired` | The question or the yes ran out. |
| `not_sent` | Closed without being sent. |
| `sent` | Sent, and the tool didn't report an error. |
| `tool_error` | Sent, and the tool reported an error. |
| `unknown` | It may have been sent. Check before trying again. |

## What a yes covers

- **One call, in the same session.** The agent, the session (`Mcp-Session-Id`), the tool, the arguments, the files, and the resolved URL identity (scheme, host, port, path, and domain; rotated DNS IPs are allowed) must all match when it is repeated. If a file or repository it depends on has changed, the call isn't sent.
- **Fifteen minutes** from when the owner answered, or less if the service sets an earlier `expires_at`.
- **Active configuration, from the first run and across restarts.** The held-action channel is active only when `[cloud] enabled = true`, `held_actions = true`, and a valid service key is configured (`ICY_CLOUD_PUBKEY_HEX` or `--cloud-pubkey-hex`). If `held_actions` is off, `[cloud] enabled` is false, or no key was configured — including on the very first run, before any pairing — `GET /v1/actions/<stage_id>` always returns 404, `GET /v1/requests/<id>` reports `not_sent`, never `approved`, and retries fail closed with `ICY_PASS_NOT_APPROVED`. The same applies after a restart that turns `held_actions` off or removes the key.
- **Nothing else.** Your rules, freezes, paused sessions and watch-only mode are all checked again and still win. If one of them stops the call, the yes stays unused until it runs out.
- **A freeze ends it.** Every unused yes the freeze covers is cancelled (`not_sent`) and stays cancelled after the freeze. A yes that was given before the freeze ended isn't accepted, whenever it arrives, and icy asks again.
- **icy keeps running.** A restart ends an unused yes (`expired`), and the agent has to ask again. A question that is still waiting stays open, unless an icy from before 0.2.0 asked it.

icy checks the owner's signature when the answer arrives and again when the yes is used, against the exact call it held. It takes when a freeze started or ended, and which yeses were used, from `~/.icy`. It doesn't take the database's word for any of this.

If the clock was far ahead during a freeze, every yes is refused until that date, also after a restart. The error says so. To fix it, correct the clock, then run `icy freeze` and `icy unfreeze` with the scope it names.

A yes is marked as used before the call is sent. If icy stops in between, the status is `unknown` and the yes can't be used again. Duplicate `X-Icy-Stage-Id` or `X-Icy-Request-Id` headers are rejected with HTTP 400 (`ICY_INVALID_STAGE_ID` / `ICY_INVALID_REQUEST_ID`).

## Staging limits and expiry

Open staged actions are capped per session at `gateway.fatigue_cap_15m` (for `on_ask_timeout = "stage"` and `on_no_approver = "stage"`) and globally at 256 (including `rule_of_two_mode = "stage"`). When a cap is reached, new calls fail closed with `ICY_STAGED_QUEUE_FULL`. These don't count as refusals, so a full queue never freezes the agent.

Waiting actions expire after 24 hours (including rows created by `v0.1.0`), unless linked to an unexpired held action. Expiring is never a yes: an expired action can't be released (`ICY_STAGE_EXPIRED`), can't be used, refuses any late yes (including after a restart), and no longer counts toward the queue caps. Old rows are left untouched in the database.

To clear waiting actions early, with icy running, run:

```bash
icy staged clear <stage_id>   # clear one waiting action
icy staged clear --all        # clear every waiting action
```

`icy staged clear` sends a request to the running gateway at `http://127.0.0.1:8737` by default. If you changed `gateway.listen`, add `--gateway-url http://<host>:<port>`; if you started `icy up` with `--key-dir`, add the same `--key-dir` (the admin password is stored there). With the gateway stopped, the command fails with `error: http client error: error sending request for url (http://127.0.0.1:8737/admin/staged/clear)`.

Clearing needs the admin password (`~/.icy/admin.token` or `ICY_ADMIN_TOKEN`), so agents can't use it unless they run as the same user and can read the token file; run untrusted agents as a separate user or in a container. Cleared actions are marked expired and can no longer be released, used, or approved later.

| Error code | Meaning |
| --- | --- |
| `ICY_PASS_NOT_APPROVED` | There is no yes for this action, or held actions are off. |
| `ICY_PASS_EXPIRED` | The yes is too old, or icy restarted after it. |
| `ICY_PASS_USED` | The yes was already used or cancelled. |
| `ICY_PASS_MISMATCH` | This isn't exactly the call that the owner said yes to. |
| `ICY_REJECTED_BY_STALE_STATE` | A file or repository changed. |
| `ICY_STAGE_EXPIRED` | The staged action is older than 24 hours (or its held action expired) and can't be released. |
| `ICY_STAGED_QUEUE_FULL` | Open staged actions reached the per-session or global (256) limit. |
| `ICY_INVALID_STAGE_ID` | `X-Icy-Stage-Id` is malformed or sent more than once. |
| `ICY_INVALID_REQUEST_ID` | `X-Icy-Request-Id` is malformed or sent more than once. |

## If the agent never read the answer

An agent that stops or loses its connection can't tell whether its call went out. To find out later, it gives the call its own id:

```
X-Icy-Request-Id: reply-8f2c
```

The id is 1 to 128 letters, digits, `-`, `_`, `.` or `:`, and belongs to that agent only. icy stores it before it checks the call or asks anyone, and carries on if the agent disconnects.

```
GET /v1/requests/reply-8f2c
{"request_id": "reply-8f2c", "call_id": "...", "stage_id": null, "status": "sent"}
```

Use the same gateway base URL and `Authorization: Bearer $ICY_AGENT_TOKEN` header as for `/v1/actions` above:

```bash
curl -H "Authorization: Bearer $ICY_AGENT_TOKEN" \
  http://127.0.0.1:8737/v1/requests/reply-8f2c
```

The statuses are the ones above, plus `in_progress` while icy is still working on the call. A 404 means icy never got the call. `stage_id` is set if the call was held.

- **An id works for one call,** even one that was denied. A second call with the same id is never sent. It fails with `ICY_DUPLICATE_REQUEST`, or `ICY_REQUEST_ID_REUSED` if the call is different, and `earlier` holds the record above.
- **To repeat a held action,** send `X-Icy-Stage-Id`. The request id isn't used on that call, and looking it up shows the repeat's result.
- This works without a paired service.

## For services

The relay is a WebSocket at the full URL in `[cloud] relay_url` (`wss://<host>/v1/relay`, for example `wss://icy-inbox.example.workers.dev/v1/relay`; plaintext `ws://` is accepted only for loopback `127.0.0.1` or `[::1]` testing). Each WebSocket text message is one JSON frame in the envelope `{"direction": "device_to_cloud", "frame": {"type": "...", "payload": {...}}}` or `{"direction": "cloud_to_device", ...}`. The envelope and full frame set are defined in [`relay-frame`](../schemas/relay-frame.schema.json), [`device-to-cloud`](../schemas/device-to-cloud.schema.json) and [`cloud-to-device`](../schemas/cloud-to-device.schema.json).

On every connection the service speaks first, sending a `cloud_to_device` `auth_challenge` frame with a random 32-byte `nonce` (64 hex characters). The device replies with a `device_to_cloud` `auth_challenge_response` frame carrying `device_id`, the same `nonce`, and `device_sig` (128 hex characters). `device_sig` is the device's Ed25519 signature over, in order: `icy.v1.auth_challenge` and a zero byte; the byte length of `device_id` as 8 big-endian bytes, then its UTF-8 bytes; and the 32 nonce bytes. Verify it before sending any `cloud_to_device` frames.

The held-action payloads themselves are defined in [`held-action`](../schemas/held-action.schema.json), [`held-action-decision`](../schemas/held-action-decision.schema.json) and [`held-action-result`](../schemas/held-action-result.schema.json). `held_action` and `held_action_result` are `device_to_cloud` frames; `held_action_decision` is a `cloud_to_device` frame. The Cloudflare inbox's [`protocol.ts`](../deploy/cloudflare/src/protocol.ts) mirrors the transport and handshake for live approvals.

- Arguments that match `redact_fields` arrive as `{"redacted": true}`, and `masked_fields` lists where they are. Show the owner that they are hidden. Credentials that icy recognises in other text are replaced in place, as in `[hidden api key, 28 characters]`, and aren't in `masked_fields`. That includes names of fields, and `masked_fields` uses the names as they are in the message.
- `body_sha256` covers everything else in the message. Copy it into the decision.
- Sign the decision with the service's Ed25519 key. The signed bytes are, in order: `icy.v1.held_action_decision` and a zero byte; the 16 bytes of `stage_id`; the 32 bytes of `body_sha256`; one byte for `approved` (1 or 0); one byte for `auth_strength` (0 SMS, 1 Discord, 2 TOTP, 3 passkey); the byte length of `decided_by` as 8 bytes, then its UTF-8 text; `decided_at`; `expires_at`. Each time is 8 bytes of Unix seconds and 4 bytes of nanoseconds. All numbers are big-endian.
- icy sends recent held actions and results again each time it connects, so expect repeats and match them by `stage_id`.
