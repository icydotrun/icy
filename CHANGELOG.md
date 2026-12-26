# Changelog

All notable changes to `icy` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0]

### Before you upgrade
- **Stop icy, then copy `icy.db`, `icy.db-wal` if it's there, and your `~/.icy` folder.** The new version adds a table, and an older icy won't open the file afterwards.

### Added
- `icy erase-recipient` erases one person's email address from icy's records, with a preview. Nothing old changes unless you ask. [What stays](docs/recipient-erasure.md) is listed in the docs.
- `icy incident export` writes a redacted JSON record of a session (`--session`), a single call (`--call-id`), or calls since a time (`--since`) from `icy.db`, opened read-only. Agent, tool server, tool, rule and host names are replaced with keyed hashes unless you pass `--include-names`, and tool schema pin digests are included only with `--include-pin-digests`. See `docs/incident-export.md`.
- `icy tools size` measures the byte size, estimated token count, and advisory warning flags of tool descriptions and schemas from `icy.db` or a local JSON file (`--schema-file`), with optional `--json` output. It works offline and read-only, never prints the raw descriptions or schemas, and exits with code 2 under `--fail-on-warning` when a tool triggers a flag. See `docs/tools-size.md`.
- `icy pin diff` compares pinned tool schemas in `icy.db` or a local `--baseline-file` against a local `--candidate-file` offline, without connecting to any tool server. It reports SHA-256 digests, description lengths, property and required-field changes, and advisory flags instead of raw descriptions or schemas, with `--upstream`, `--max-tools` and `--json`. See `docs/pin-diff-replay.md`.
- `icy replay` shows a chronological, read-only timeline of local decisions from `icy.db`, filtered by `--session`, `--agent`, `--call-id`, `--since`, `--until` or `--verdict`, with `--json` output. By default it replaces agent, upstream, tool, rule and host names with keyed HMAC-SHA256 labels unless you pass `--include-names`, and never prints raw arguments, approver names, paths or secrets. See `docs/pin-diff-replay.md`.
- `on_no_approver` under `[gateway]`: what icy does when a call needs a yes and nobody can be asked. `"deny"`, the default, refuses it and says why. `"stage"` holds it for later. `"wait"` waits for the paired service to reconnect, up to the approval time limit, and needs `[cloud] enabled = true`.
- `ask_after_outside_text` under `[upstreams.<name>]`: tools that ask once an agent or its team has read outside text, even if a rule allows them. Empty by default.
- `icy staged clear <stage_id>` and `icy staged clear --all` clear waiting actions, with the admin password.
- Error codes `ICY_NO_APPROVER_LINKED`, `ICY_APPROVAL_RELAY_DISCONNECTED`, `ICY_STAGED_QUEUE_FULL`, `ICY_STAGE_EXPIRED`, `ICY_INVALID_STAGE_ID` and `ICY_INVALID_REQUEST_ID`.

### Changed
- Refused calls and unanswered asks no longer count against `max_calls_per_tool` and `max_calls_per_agent`. Calls that a rule or the owner refuses still count towards `max_refused_per_agent` and `freeze_after_refused`. Calls stopped because nobody could be asked, or because the queue is full, don't.
- `[[temporal_rules]]` skip denied calls unless `watch_verdicts` includes `"deny"`.
- `POST /v1/check` and `icy hook` answer `deny`, with the reason, when nobody can be asked. They used to answer `ask`.
- Waiting actions expire after 24 hours. At most `gateway.fatigue_cap_15m` can wait in a session, and 256 in all.
- Repeating a held action needs the same web address as well as the same call and session. A new IP address for the same host is fine.
- Turning `held_actions` off, or removing the service's key, also ends the yeses that were not used yet.
- `/v1/actions` and `/v1/requests` treat an agent without a key as `default-agent`, as `/mcp` does.
- Thawing an agent also lets it read resources again.
- A check that isn't approved no longer uses up the spending limit.
- The second judge is told which risks to look for and answers without long reasoning, so it finishes in time more often.
- New records mask email addresses. The owner still sees the full address while a question is waiting.

### Fixed
- When icy stops, it now moves its newest entries into `icy.db`, even if another program has that file open. A copy of `icy.db` made after stopping could lack them.

## [0.2.1]

### Changed
- Shell commands that other shells read differently from Bash are now judged both ways or need your yes. This covers `((...))`, some `[[ ... ]]` tests, `&>` with more words after it, `$[...]`, some `$'...'` strings, patterns such as `@(...)`, and commands in array indexes. Simple counters such as `((i++))` stay as they were.
- `trap` is judged by the command it sets. `alias`, `complete -C` and similar need your yes.
- icy refuses a shell command that is longer than 64 KB or has more than 32 brackets or blocks open at once. Such a command could make icy slow or stop it.

## [0.2.0]

### Before you upgrade
- **Stop icy, then copy `icy.db`.** The new version adds two tables, and an older icy won't open the file afterwards. Copy your `~/.icy` folder too: it remembers more about freezes. To go back, stop icy, put both copies back and start the older version. Freezes since the copy was made won't be in it, so if a freeze was on, run `icy freeze` again before `icy up`.
- **An icy built before 0.1.0 can't be upgraded.** Its `icy.toml` and `icy.db` are written in another way. This version says so and adds nothing to them, so keep them, run `icy init` in another folder and write your rules there. Add your agents again, and freeze again if a freeze was on. If you already ran 0.1.0 on that `icy.db`, it opens, and `icy up` and `icy doctor` warn that the old agents, freezes and log in it aren't used. `icy hook` replaces `icy ask`, and `icy observe` is gone. Take both out of your agent's hooks before you upgrade, or Claude Code blocks every tool call they cover.

### Added
- Signed receipts for every decision, call, result, answer and freeze, and `icy audit verify` to check that nobody changed the log. If icy can't write a call's receipt, it doesn't send the call. See `docs/receipts.md`.
- `icy audit copy` copies the log to a folder, also while icy runs, so you can back it up or check it on another computer. After you put back a backup, `icy audit accept-restore` tells icy that it was you.
- `[receipts]` in `icy.toml`, off by default: copies the newest receipt's number and hash to a private GitHub repository, so a cut or rewritten log shows.

### Changed
- icy checks the owner's signature again when a held action's yes is used, against the exact call and its session, and a freeze always ends it. A restart ends an unused yes. Actions that are waiting when you upgrade are closed, so the agent has to ask again.
- icy starts frozen, and says why, if the log shows a freeze that never ended but `~/.icy/freeze_state.json` is missing or older. End it with `icy unfreeze` while icy is running.
- A value that `redact_fields` hides is hidden even if the agent wrote it to look hidden already.
- Held actions go to the owner without the credentials icy recognises, as live approvals do. Both now hide them in the host name of a web address too.
- icy now stops cleanly when systemd or launchd stops its service, as with Ctrl-C. It waits up to 10 seconds for open connections.

## [0.1.0]

The first release.

### Before you upgrade
- **Stop icy, then copy `icy.db`, `icy.toml` and your `~/.icy` folder.** The new version adds a table and remembers more about freezes, and an older icy won't open those files afterwards. To go back, stop icy, put the copies back and start the older version. Calls, approvals and freezes since the copy was made won't be in it, so freeze again if you need to.
- Your `icy.toml` keeps working as it is. What changes is how often icy asks:
  - Optional free text in a tool call, such as a `comment` nobody listed, now asks first, even if a rule allows the tool. With `default_verdict = "deny"` it is refused. List the fields you expect under `[upstreams.<name>.declared_text_fields]`, for example `"send.body" = ["message"]`.
  - An agent that makes more than 30 calls to one tool, or 120 in all, in a minute now asks. After 20 refused calls in 10 minutes every call asks, and after 100 the agent is frozen. Change the limits under `[loop_brake]`.
  - A standing approval covers less: never a payment, never a number above the one you approved, and for commands only that exact command.
- If you set `per_user_daily_max` and use agent tokens, add `user_id` to each agent that pays. Without it, that agent's payments are refused.
- If agents pass work to each other, give them the same `team`.
- A local tool server no longer gets all of icy's environment variables, which could include bot tokens. If a server needs one, name it: `env_allow = ["EXAMPLE_API_KEY"]` under `[upstreams.<name>]`. Without that, the server may stop working.
- A tool server that redirects to another address no longer works. Put the final address in `icy.toml`.

### Added
- Windows support: a sandbox for local tool servers, and the same file and key checks as on Linux and macOS.
- `max_offline_secs` under `[cloud]`, off by default: when icy hasn't heard from the service for that long, every call is refused until it does. A freeze pressed there can't reach a computer that is offline, so this limits how long agents go on.
- `[loop_brake]` in `icy.toml`: limits per agent on calls, refused calls, and how much data tools may hand back. On by default. A single result over 8 MB is held back.
- `team` under `[agents.<id>]`: agents that work together share what they have read. `icy clear-labels` clears the whole team, so restart every agent in it first.
- `user_id` under `[agents.<id>]`: whose daily limit and known payees an agent's payments count against. The agent can't name someone else.
- `declared_text_fields` under `[upstreams.<name>]`: the optional text fields you expect a tool to be sent.
- `trusted_output_tools` under `[upstreams.<name>]`: like `answers = "trusted"`, for single tools.
- `[decider]` in `icy.toml`, off by default: a model that scores calls. It can only make icy stricter. Not yet tried with a real provider.
- Request ids (`X-Icy-Request-Id`): an agent can give a call its own id, look up what happened to it, and never send it twice. See `docs/held-actions.md`.
- Held actions (`held_actions` under `[cloud]`, off by default): the owner can answer an ask later, and a signed yes lets that exact call go out once. See `docs/held-actions.md`.
- Watch-only agents (`watch_only` and `read_tools` under `[agents.<id>]`): icy checks and records each call but only sends the tools you list.
- `icy hook` now sends an ask to the owner and waits for the answer, so built-in shell and file tools can be approved from a phone.
- `icy log local` shows each call's result (succeeded, failed or unknown) and, with `--json`, the SHA-256 of the rules that applied.
- `parent` under `[agents.<id>]`: a worker can never do more than the agent that started it, and freezing the parent stops the worker.
- `icy freeze --hard` ends local tool servers and everything they started.
- Approvals through your own inbox on Cloudflare (`deploy/cloudflare`), set up with a **Deploy to Cloudflare** button.
- Approvals through your own Discord bot (`[discord]` in `icy.toml`), over Discord's gateway, with no hosted service or public address needed.
- Approvals through your own Slack app (`[slack]` in `icy.toml`), over Slack's Socket Mode, with no hosted service or public address needed.
- Approvals through your own Telegram bot (`[telegram]` in `icy.toml`), with no hosted service or public address needed.
- Core Rust Reference Monitor workspace (`icy-types`, `icy-canon`, `icy-pdp`, `icy-config`, `icy-store-sqlite`, `icy-approve`, `icy-vault`, `icy-decider`, `icy-intent`, `icy-sandbox`, and `icy-local`).
- Committed JSON Schema contracts (`schemas/`) and starter agent packs (`packs/`).
- Automated CI checks (`cargo fmt`, `cargo clippy`, `cargo test`, `cargo deny`, `gitleaks`, CodeQL, `cargo-fuzz`, and OpenSSF Scorecard).

- `private_tools` under `[upstreams.<name>]` lists the tools whose answers are private, such as an inbox. Until now icy only knew private content by its file path.
- `answers = "trusted"` under `[upstreams.<name>]`, for a tool server whose answers only your own systems write.
- `icy clear-labels` lets an agent you've restarted begin without its old labels. It needs the admin password.

### Changed
- With `[spend_caps]` set, icy asks when a tool whose name says it moves money, such as `create_refund`, is called without an amount or with zero. Until now such a call wasn't counted. icy can't recognise a money tool with another kind of name, so give those an `ask` rule.
- Spend caps now read an amount sent as a plain number and a currency in small letters. A payment without a payee counts as one to a new payee, and one without an `idempotency_key` counts as a new payment each time. All of these were refused before.
- If a call that can change something never got an answer, sending the same call again within 24 hours asks you first, because the first one may have worked.
- A payment is never sent twice under one idempotency key.
- With agent tokens set up, a session belongs to the first agent that uses it.
- icy asks about more ways to run a command and more ways to write a private network address, such as an IP address without `http://`.
- A refused call now tells the agent to stop and ask you instead of trying again.
- icy now asks before a shell command installs packages or runs one it may first download (`npm install`, `npx`, `pip install`, `uv run`, `cargo install`, `brew install` and the like), whatever your rules allow. Everyday commands such as `npm test` and `cargo build` don't ask, and neither do `npx --no-install` and `uv run --no-sync`, which only use what is installed.
- icy now asks before a call changes a file that decides what an agent or shell does later: `CLAUDE.md`, `AGENTS.md`, `.claude/`, `.cursor/`, `.mcp.json`, git hooks and settings, and shell startup files.
- An agent is told which kind of check refused its call, and no longer the path, amount, limit or rule behind it. `icy log local` now shows you those for each refused call.
- You may be asked more often. A tool server's answers now count as untrusted unless you set `answers = "trusted"`, and labels follow an agent into its new sessions. An approval that covers several calls ends when the agent first reads something untrusted, as before, so that happens sooner too.
- icy now finds paths, web addresses and amounts in a tool's arguments by what they look like, at any depth, and not only under names such as `path` and `url`. A path outside a server's `allowed_roots` is refused whatever it is called. A path sent to a server without `allowed_roots`, or an amount the spend caps can't count, is a question for you.
- A payment is counted before it is sent, so one whose result is unknown still counts after a restart. A payment icy can't count isn't sent.
- The Claude Code hook example sets `"onFailure": "block"`. If you use the hook, add that line: without it, Claude Code runs the tool when the hook crashes, times out or is missing.

### Fixed
- On Linux, a local tool server could look up details of the running icy process. It no longer can.
- Tool calls from Codex, Claude Code and VS Code are no longer refused. These apps add notes for themselves to each call's `_meta`, and icy refused every call that had one. icy now drops notes under names it knows come from such an app, and still refuses any other name.
- A second try at an action you already approved could be told it was never approved. It now says the yes was already used. It was never sent twice.
- Approval cards spell out every character that hides or reorders text, such as zero-width spaces and tag characters, wherever you answer.
- A command started through `timeout`, `setsid`, `stdbuf` or `ionice` is now judged like the command itself.
- Identical retries from an agent that had read something untrusted each asked you again. Now they share one question.
- The paired service is now told when a yes runs out unused, or when an action is closed because its file changed.
- A power cut could undo icy's last records, so a call or a used yes could go out again. Each record now reaches the disk before the call goes out.
- `icy hook` no longer turns every allowed built-in tool call into an ask. These tools have no schema to pin.
- A call to a tool server is no longer sent if icy can't record it first.
- README install, setup, and command sections now match the shipped `icy` binary.

### Security
- icy's own folder, settings and database are off limits to every tool call, even inside an allowed folder.
- A freeze is checked again right before a call goes out, and covers queued actions. Freezing an agent also holds what its workers had queued.
- An older signed freeze, thaw or policy message is refused once a newer one has been applied.
- Credentials icy recognises are hidden in approval requests, and in error messages from tool servers.
- Calls to remote tool servers no longer follow redirects.
- Answers from tools such as `get_issue` now count as untrusted. Before, icy went by the tool's name and missed most of them, so an agent that had also read something sensitive could send data out without an ask.
- An agent can no longer drop its labels by switching to a new session id.
- If icy can't save where an answer came from, the agent doesn't get the answer. Before, it got the answer and icy only logged a warning.
- A file or note is labelled before it is written, and isn't written if that fails.
- Held actions: the owner now sees everything that `redact_fields` doesn't hide. Before, an agent could make its own text look hidden.
- An argument in `redact_fields` is now hidden even if the agent made it look like it was already hidden.
- Held actions: a freeze cancels every unused yes it covers. Before, one could still be used after the freeze ended.
- `icy up` always has an admin password. If you don't set one, icy creates it in `~/.icy/admin.token`. Before, any program on the computer could lift a freeze, accept changed tools or release a held action.
- Hashes of hidden values that leave the device are now keyed, in log rows, telemetry and approval requests, so a short hidden value can't be guessed from them. In log rows, the hash no longer matches the plain SHA-256 in the local log. Match rows by `call_id`.
- Hiding an argument that holds a path or web address now also hides the resolved path or address in the approval request.
- Enforced fail-closed defaults, strict unknown-field rejection, kernel-backed path confinement, URL/SSRF validation, and RAM-only secret vaulting.
- Documented private vulnerability reporting and response SLAs in `SECURITY.md`.
- Hardened IPv4/IPv6 special-use URL guard classification against CWE-918 SSRF bypasses (RFC 6890 ranges, IPv4-mapped and IPv4-translated SIIT, NAT64, 6to4, Teredo, site-local, SRv6, documentation `3fff::/20`, and other non-global IPv6 blocks) in `crates/icy-canon` and the legacy `src/target.rs` guard. Credit: **Rein**.
