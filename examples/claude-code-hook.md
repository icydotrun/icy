# Gate Claude Code's built-in tools with icy

icy governs the MCP tools that go through it. Claude Code's own tools (its shell, file edits, web
fetches) don't. A `PreToolUse` hook closes that gap: before Claude Code runs a tool, it calls
`icy hook`, which checks your rules.

- **Allow:** the hook exits `0` (and prints the check JSON to stdout) and the tool runs.
- **Ask:** icy sends the question to your phone and the hook waits. It exits `0` if you approve and
  `2` if you say no, nobody answers in time, or no approval channel is connected.
- **Deny:** the hook exits `2`. Claude Code blocks the call and shows the reason to the model.

If icy isn't running, the hook exits `2`.

## Setup

1. Connect a way to answer asks, such as [your own Telegram bot](../README.md#answer-asks), then
   start icy with `icy up`. This needs a working `icy up` first (see the README Quickstart),
   including `cvc5` on PATH. If `icy up` ends with
   `symcc verification error: IO error during a solver operation`, cvc5 is probably missing; run
   `icy doctor` to check.
2. Give the hook the agent's key printed by `icy init --agent claude-code`:
   `export ICY_AGENT_TOKEN=...` in the shell that starts Claude Code.
3. In `icy.toml`, take `shell__exec` out of the starter's `deny` rule, then allow it. Commands that
   reach the network or delete files still ask, and ones that touch credentials such as `~/.ssh` are
   still denied:

   ```toml
   [[rules]]
   agent = "claude-code"
   tools = ["shell__exec"]
   verdict = "allow"
   ```

   If you leave `shell__exec` in the starter's deny rule, Claude Code commands stay denied: the
   allow rule only wins for agent `claude-code` because the gateway takes the agent name from
   `ICY_AGENT_TOKEN`, not from the hook payload. (`icy hook` sends `agent_id` `hook-agent` by
   default; set `ICY_AGENT_ID` to change that fallback when the gateway has no per-agent token.)

   Other built-in tools are named `hook__` plus the tool in lower case, such as `hook__write`. Files
   can only be changed inside a folder that one of your `[upstreams]` lists in `allowed_roots`. With
   no such folder, every file edit is denied.
4. Add the hook to `~/.claude/settings.json` (all projects) or `.claude/settings.json` (one
   project). For shell commands only (`Bash`):

   ```json
   {
     "hooks": {
       "PreToolUse": [
         {
           "matcher": "Bash",
           "hooks": [
             {
               "type": "command",
               "command": "icy hook",
               "timeout": 180,
               "onFailure": "block"
             }
           ]
         }
       ]
     }
   }
   ```

   Don't leave out `onFailure`. Without it, Claude Code runs the tool anyway if the hook crashes,
   takes too long or can't be found. If you set this up before, add that line.

   To cover file edits too, set `matcher` to `Bash|Write|Edit`. Edits also need a folder listed in
   an upstream's `allowed_roots` (step 3); with no such folder, every edit is denied.

Keep `timeout` (seconds) higher than `approval_timeout_secs` in `icy.toml` (120 by default), so icy
ends the wait, not Claude Code.

## Good to know

- One tap allows one command. Longer approvals ("allow for this task") don't apply to hooks.
- icy decides, but Claude Code runs the command, so `icy log local` can't show its result.
