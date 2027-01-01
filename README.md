<p align="center">
  <a href="https://icy.run"><img src="./.github/readme/hero.png" width="880" alt="icy: runtime authorization for always-on agents. A file read is allowed, an email waits for a yes, and a force push is denied."></a>
</p>

<h1 align="center">icy</h1>

<p align="center">
  icy is an open-source Rust gateway for AI agents.<br>
  It allows, asks or denies every tool call sent through it with low single-digit millisecond loopback overhead, and no prompt can change its rules.
</p>

<p align="center">
  <a href="#quickstart"><strong>Quickstart</strong></a> ·
  <a href="https://icy.run/docs/">Docs</a> ·
  <a href="https://icy.run">Website</a> ·
  <a href="./SECURITY.md">Security</a> ·
  <a href="https://x.com/icy_run">X</a>
</p>

<p align="center">
  <a href="https://github.com/icydotrun/icy/actions/workflows/ci.yml"><img src="https://github.com/icydotrun/icy/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-3E3557" alt="License: MIT or Apache-2.0"></a>
  <a href="./Cargo.toml"><img src="https://img.shields.io/badge/rust-1.89%2B-3E3557" alt="Minimum Rust version 1.89"></a>
</p>

Always-on agents send email, edit files and move money while you're away. icy sits between the agent and its tools. You write the rules in one file, and the agent connects to icy instead of connecting to each tool.

- **Allow:** the call runs and gets logged.
- **Ask:** the call waits for a person. No answer means no.
- **Deny:** the call never runs.

<p align="center">
  <img src="./.github/readme/demo.gif" width="760" alt="Terminal demo. Reading a note is allowed. Reading /etc/passwd is denied because it is outside the allowed folder. Writing a file is an ask, and it is denied because nobody is connected to approve it. After icy freeze, the first read is denied too.">
</p>

## Quickstart

icy runs on Linux, macOS and Windows. Windows support is new: its sandbox, file and key tests pass there, but the full gateway tests only run on Linux and macOS so far. On Windows, put `cvc5.exe` on your PATH, and set a Node server's `command` to `node.exe` with the server's script in `args`, because icy refuses `.cmd` launchers such as `npx.cmd`. On some Windows versions, a sandboxed tool server can't open the `NUL` device, so it can fail when it starts another program with its output thrown away.

**1. Install.** You need [Rust](https://rustup.rs) 1.89 or newer, a C compiler, and [cvc5](https://github.com/cvc5/cvc5/releases), the solver icy uses to check your rules at startup. Install Rust from rustup.rs, because your system's own package can be older. The build can take 15 to 20 minutes on a small machine.

```bash
# Ubuntu 24.04; elsewhere, install a C compiler and put a cvc5 release on your PATH
sudo apt-get update && sudo apt-get install -y cvc5 build-essential
cargo install --locked --git https://github.com/icydotrun/icy icy-local
icy selftest   # seven checks, all should pass
```

To skip the build, download icy for Linux or Windows from the [releases page](https://github.com/icydotrun/icy/releases) and put it on your PATH. You still need cvc5. The Linux file needs glibc 2.39 or newer, as in Ubuntu 24.04. There is no Mac download yet.

If your terminal says `icy: command not found`, run `export PATH="$HOME/.cargo/bin:$PATH"`, and add that line to `~/.bashrc` to keep it.

**2. Create a config and an agent key.**

```bash
icy init --agent claude-code
```

This writes `icy.toml` in the current folder and prints the agent's key once. The file only stores a hash of it, so save the key now.

**3. Add a tool server.** This example uses the MCP filesystem server, which needs [Node](https://nodejs.org/en/download) 24 or newer. Ubuntu 24.04's own package is Node 18, which is too old. On Linux, install Node for the whole system, for example in `/usr/local`. icy's sandbox blocks your home folder, so a Node from nvm won't work.

Install the server before you start icy. The sandbox has no network access, so `npx` can't download anything from in there.

```bash
sudo npm install -g @modelcontextprotocol/server-filesystem
```

Then add it to `icy.toml`:

```toml
[upstreams.files]
transport = "stdio"
command = "mcp-server-filesystem"
args = ["/home/you/project"]
allowed_roots = ["/home/you/project"]
```

The server only gets a few ordinary environment variables, such as `PATH` and `HOME`, so it can't read icy's bot tokens or your other secrets. If it needs one, such as an API key, name it under the server: `env_allow = ["EXAMPLE_API_KEY"]`.

`icy init` already wrote starter rules that allow reading files and deny deleting them. Anything without a rule is an ask.

**4. Start icy and connect your agent.**

```bash
OPENSSL_CONF=/dev/null icy up
```

`OPENSSL_CONF=/dev/null` lets Node-based servers start inside the Linux sandbox. If icy stops with `stdio child closed stdout while awaiting 'initialize'`, the tool server failed to start. Run its command yourself to see why, here `mcp-server-filesystem /home/you/project`.

In another terminal, for Claude Code:

```bash
claude mcp add --transport http icy http://127.0.0.1:8737/mcp \
  --header "Authorization: Bearer YOUR_AGENT_KEY"
```

For Codex, create the key with `icy init --agent codex` in step 2 instead, then:

```bash
export ICY_CODEX_KEY="YOUR_AGENT_KEY"
codex mcp add icy --url http://127.0.0.1:8737/mcp --bearer-token-env-var ICY_CODEX_KEY
```

`codex exec` can't show Codex's own question about a new tool, so it cancels the call. To let icy decide instead, add `default_tools_approval_mode = "approve"` under `[mcp_servers.icy]` in `~/.codex/config.toml`.

Other MCP clients that speak streamable HTTP connect to the same address with the same header. Until you connect a place to [answer asks](https://icy.run/docs/approvals/), such as a Telegram, Discord or Slack bot, every ask is denied.

Run `icy log local` to see each decision, and why a call was refused. The agent is only told which kind of check refused it.

## Write rules

```toml
[[rules]]
agent = "*"
tools = ["files__read_file", "files__list_directory"]
verdict = "allow"

[[rules]]
agent = "*"
tools = ["gmail__send"]
verdict = "ask"

[[rules]]
agent = "*"
tools = ["git__push_force"]
verdict = "deny"
```

Tools are named `upstream__tool`. You can also set spend caps and time-based rules, such as asking after the tenth email in five minutes. See [`packs/`](./packs) for five starter configs and the [rules docs](https://icy.run/docs/rules/) for the rest.

### Agents that start other agents

Give each worker its own key and name the agent that starts it:

```toml
[agents.tester]
token_sha256 = "..."
parent = "release-lead"
```

A worker can never do more than its parent. Each call is checked against both sets of rules, and the stricter answer wins.

### Agents that work together

If two agents share work, give them the same team, so what one reads counts for both:

```toml
[agents.reader]
token_sha256 = "..."
team = "inbox"

[agents.sender]
token_sha256 = "..."
team = "inbox"
```

### Limits on every agent

An agent that makes more than 30 calls to one tool, or 120 in all, in a minute has to ask. Refused calls and unapproved asks do not use up those call budgets, so a refusal cannot lock out allowed calls. Repeated refusals (including policy denies and when you answer **no**) are counted separately: after 20 refusals in 10 minutes every call asks, and after 100 icy freezes the agent. Unanswered questions when nobody is linked or the relay is down, and calls blocked because the queue of waiting actions is full, do not count as refusals and will not freeze an agent. Change the numbers under `[loop_brake]`; `icy init` writes them out for you as comments. Custom `[[temporal_rules]]` also leave out denied calls by default unless you list `"deny"` in `watch_verdicts`.

### Watch an agent before you trust it

A watch-only agent can look but not act. icy runs its checks on each call and records it, but only sends the tools you list:

```toml
[agents.support]
token_sha256 = "..."
watch_only = true
read_tools = ["mail__list_new", "mail__read_thread"]
```

- **Everything not listed is held**, including tools added later. Nobody is asked about a held call, and it isn't sent later.
- **List only tools that change nothing.** icy can't tell whether a tool server is honest about what a tool does, so this list is your decision.
- **The agent is told.** The result says the call was recorded and not sent. Programs can read `code`, `sent`, `would_have`, `call_id` and `args_sha256` in its `structuredContent`.
- **Built-in tools** are held too if they go through [`icy hook`](./examples/claude-code-hook.md). icy can't hold back what it doesn't see.
- **Workers** under a watch-only agent are watch-only as well.

`icy log local` marks held calls as `watched`, and `--json` adds what your rules would have said. The log keeps a fingerprint of the arguments, not the arguments. Restart icy after changing these settings.

## Answer asks

Pick where your questions go. Until you connect one of these (Telegram, Discord, Slack, or a paired cloud service), **every ask is denied** — on both `/mcp` and `/v1/check` / `icy hook` — with `ICY_NO_APPROVER_LINKED` (or `ICY_APPROVAL_RELAY_DISCONNECTED` while a paired relay is offline), and so is any ask that nobody answers in time. You can change `[gateway] on_no_approver` from `"deny"` (default) to `"stage"` (holds up to `fatigue_cap_15m` open staged actions per session and 256 globally before returning `ICY_STAGED_QUEUE_FULL`) or `"wait"` (requires `[cloud] enabled = true`; waits for the relay to reconnect). With a paired service that supports it, held asks can [wait for a later yes](docs/held-actions.md) instead.

### Telegram, with your own bot

icy connects out to Telegram, so you need no public address and nothing goes through an icy server.

1. In Telegram, message [@BotFather](https://t.me/BotFather), send `/newbot`, and copy the token.
2. Open your new bot and press **Start**. A bot can't message you first.
3. Before you start icy, get your user ID. It's the `id` under `from`:

   ```bash
   read -rs ICY_TELEGRAM_TOKEN && export ICY_TELEGRAM_TOKEN   # paste the token, then press Enter
   curl -s "https://api.telegram.org/bot$ICY_TELEGRAM_TOKEN/getUpdates"
   ```

4. Add this to `icy.toml`:

   ```toml
   [telegram]
   token_env = "ICY_TELEGRAM_TOKEN"   # the variable's name, never the token
   chat_id = 123456789                # your user ID, or a group's (negative) ID
   approver_ids = [123456789]         # only these users can answer
   ```

Each question shows the agent, the tool, and its arguments, with known credential formats masked. Telegram stores these messages and bot chats aren't end-to-end encrypted, so keep the chat private. Use a bot that nothing else reads from. A tap approves one call only.

`icy service install` doesn't pass on variables from your shell. If you use it, set `ICY_TELEGRAM_TOKEN` in the service's own environment.

### Discord or Slack

These work the same way, through a bot or app you create. Follow the [Discord guide](./docs/discord-approvals.md) or the [Slack guide](./docs/slack-approvals.md).

### Your own inbox on Cloudflare

One click puts a private approvals page on your own Cloudflare account. It's built to fit the free plan. You approve, deny or freeze from any browser, and icy keeps running on your computer.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/icydotrun/icy/tree/main/deploy/cloudflare)

1. Run `openssl rand -hex 32` to make your sign-in token, and save it in a password manager. Never give it to an agent.
2. Press the button, sign in to Cloudflare, and connect GitHub or GitLab when it asks.
3. Paste the token as `ICY_INBOX_TOKEN`, then deploy.
4. Open the `workers.dev` address Cloudflare gives you, and sign in with the token.
5. Follow **Connect a computer** on that page. It has three steps, with your own address and key filled in.

The [inbox guide](deploy/cloudflare/README.md) covers what the inbox stores and its limits.

### The hosted app

[app.icy.run](https://app.icy.run) is the dashboard for the managed icy service. It is **invite-only**: sign-in uses an emailed one-time code, a passkey or a PIN, and you need an account before you can use it. To ask about access, see [Managed icy](https://icy.run/managed/) or email [dev@icy.run](mailto:dev@icy.run).

**Self-hosted `icy` cannot be paired with `app.icy.run` yet.** The managed app has its own local client, which you install from its Local Relay page after signing in. The [approvals guide](https://icy.run/docs/approvals/) covers the hosted channels and says the same. `icy init` writes a `[cloud]` section with `relay_url = "wss://app.icy.run/v1/relay"` and `enabled = false`, and `icy login` defaults to `https://app.icy.run`, but enabling either does not connect self-hosted icy to the hosted app today. A signed-out visit to an `app.icy.run` `pair_url` only shows the generic sign-in page, with no device details until you sign in.

To answer asks with self-hosted icy, use [Telegram](#telegram-with-your-own-bot), [Discord or Slack](#discord-or-slack), or [your own inbox on Cloudflare](#your-own-inbox-on-cloudflare). To pair your own inbox, run `icy login --cloud-url <your inbox address>`, open the `pair_url` it prints, sign in, and check that the browser shows the same `fingerprint` as the terminal before you press **Pair**.

`app.icy.run` is a JavaScript app: a plain `curl` or other non-JS fetch only returns its loading shell, so open it in a browser.

## Stop everything

```bash
icy freeze      # the next call from every agent is denied
icy unfreeze
```

Add `--scope agent --target claude-code` to freeze one agent and any agent it started.

If a tool is stuck or doing damage, `icy freeze --hard` freezes every agent and also ends the local tool servers and everything they started. `icy unfreeze` starts them again. Remote servers run elsewhere, so icy can only stop sending them calls.

A freeze pressed in the online service can't reach a computer that is offline. To limit how long agents go on without it, set `max_offline_secs = 300` under `[cloud]` in `icy.toml`. When icy hasn't heard from the service for five minutes, it refuses every call until it does. It also refuses calls for a few seconds after it starts. This is off unless you set it.

Anyone on this computer can start a freeze. Lifting one, accepting changed tools and releasing a held action need the admin password. icy creates one in `~/.icy/admin.token` and its commands use it for you. If you set your own with `ICY_ADMIN_TOKEN`, icy needs it for starting a freeze too.

An agent that runs as the same user as icy can read that file. Run agents you don't trust as a separate user or in a container.

## What icy checks

Each call goes through these steps, and the strictest answer wins. An error or a timeout is a deny.

1. **Freeze.** Is this agent, session or device stopped?
2. **The real target.** Paths, URLs and shell commands are resolved first, so `../../.ssh/id_rsa` or a cloud metadata address written as one number doesn't slip past. A command that installs packages, or a change to a file that decides what an agent or shell does later (`CLAUDE.md`, `.claude/`, `.mcp.json`, a git hook, `.bashrc`), is a question for you, whatever your rules allow.
3. **The tool itself.** A tool whose description changed since icy first saw it is caught.
4. **Your rules.** They compile to [Cedar](https://www.cedarpolicy.com) policies, along with your spend caps.
5. **What the agent has read.** If it has read both something sensitive and something untrusted, sending data out or changing anything becomes an ask. This carries over when the agent starts a new session. See [Trusted tool servers](#trusted-tool-servers).
6. **Approval**, when the answer is ask.
7. **The log.** Each decision becomes a row in a SQLite file on your machine. Before a call is sent, icy records that it started and which rules applied. If that can't be written, the call isn't sent. Afterwards icy adds the result: succeeded, failed, or unknown if no answer came back.

### Trusted tool servers

icy treats what a tool server returns as untrusted, because anyone may have written it: a web page, an email, an issue. If only your own systems write what a server returns, say so:

```toml
[upstreams.notes]
transport = "http"
url = "http://127.0.0.1:9102/mcp"
answers = "trusted"
```

icy can tell that a file is private from its path, like `.env`. It can't tell that an inbox or a customer list is, so list the tools that return private content:

```toml
[upstreams.mail]
transport = "http"
url = "http://127.0.0.1:9103/mcp"
private_tools = ["read_email", "search_emails"]   # or ["*"] for all of them
```

A tool with a name like `fetch` or `search` stays untrusted even then.

icy asks on its own when an agent has read both outside text and private data. For outside text alone, list the tools that should ask, such as ones whose changes are hard to undo:

```toml
[upstreams.site]
transport = "http"
url = "http://127.0.0.1:9104/mcp"
ask_after_outside_text = ["publish"]   # or ["*"] for all of them
```

They then ask once the agent or its team has read outside text, even if a rule allows them.

An agent can't drop what it has read by opening a new session. When you've restarted an agent and want it to start fresh, run `icy clear-labels --agent claude-code`. It needs the admin password, like `icy unfreeze`. Files the agent wrote keep their labels. An agent set up with `trusted_harness = true` starts each session fresh by itself, so only use that for a program that keeps its sessions apart.

### Optional text

A tool can offer optional text fields that you never think about, and an agent can be talked into putting private text there. icy asks before it sends one you haven't listed:

```toml
[upstreams.mail.declared_text_fields]
"send.body" = ["message"]
```

## What icy doesn't do

- **It only sees calls sent through it.** An agent's built-in shell and file tools go around MCP. Add [`icy hook`](./examples/claude-code-hook.md) to cover them: it follows your rules and asks you when a rule or a risky command calls for it.
- **It isn't a sandbox for your agent.** A process running as your user can read the same files icy can. Run agents you don't trust as a separate user or in a VM.
- **It doesn't see what agents tell each other.** If one agent passes text to another outside icy, the second one isn't marked as having read it. The same goes for what an agent reads with its own built-in tools.
- **It doesn't stop prompt injection.** An agent can still be fooled by what it reads. icy limits what it can do next.
- **It doesn't track model spend.** Spend caps cover payments made through tools, not tokens.

## Upgrading

Stop icy, then copy `icy.db`, `icy.db-wal` if it's there, `icy.toml` and your `~/.icy` folder first: an older icy can't open a database that a newer one has used. Then read "Before you upgrade" in [CHANGELOG.md](CHANGELOG.md).

## Commands

| Command | What it does |
| --- | --- |
| `icy init` | Write a starter `icy.toml` and print an agent key |
| `icy up` | Check the rules and start the gateway on `127.0.0.1:8737` |
| `icy freeze` / `icy unfreeze` | Stop or resume every agent, or one of them |
| `icy staged clear` | Clear one waiting staged action (`<stage_id>`) or all of them (`--all`); needs the admin password |
| `icy hook` | Check a built-in tool call from Claude Code, Cursor or Hermes |
| `icy log local` | Show recent decisions and results, and why each refused call was refused |
| `icy audit verify` | Check that nobody changed the log. See [signed receipts](docs/receipts.md) |
| `icy audit copy` | Copy the log to a folder, to back it up or check it on another computer |
| `icy audit accept-restore` | Tell icy that you put back a backup of the log |
| `icy incident export` | Export a strictly redacted, read-only incident JSON bundle ([docs](docs/incident-export.md)) |
| `icy doctor` | Check your setup without changing anything |
| `icy selftest` | Run the built-in security checks |
| `icy pin refresh` | Accept changed tool descriptions |
| `icy pin diff` | Compare pinned MCP tool schemas offline against a candidate file ([docs](./docs/pin-diff-replay.md)) |
| `icy replay` | Replay local audit decisions chronologically, redacted by default ([docs](./docs/pin-diff-replay.md)) |
| `icy tools size` | Measure pinned or local-file MCP tool schema sizes ([docs](./docs/tools-size.md)) |
| `icy login` | Create this device's key and a link to pair it with a self-hosted control plane (`--cloud-url`; the default `app.icy.run` is not pairable with self-hosted icy yet) |
| `icy service install` | Start icy when you log in (systemd or launchd) |

`icy --help` lists the rest.

`icy login` defaults to `https://app.icy.run`, which self-hosted icy can't pair with yet (see [The hosted app](#the-hosted-app)). Pass `--cloud-url` with your own inbox's address.

## Contributing and security

[CONTRIBUTING.md](./CONTRIBUTING.md) covers the checks a pull request needs to pass. Please report vulnerabilities privately, as described in [SECURITY.md](./SECURITY.md).

## License

[Apache 2.0](./LICENSE-APACHE) or [MIT](./LICENSE-MIT), at your option.
