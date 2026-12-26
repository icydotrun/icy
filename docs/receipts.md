# Signed receipts

icy signs a receipt for each entry in its log: every decision, call sent, result, answer and freeze.
Each receipt holds the hash of the one before it. If someone edits, removes or reorders an entry,
`icy audit verify` says so.

It works without setup from the first `icy up`. If icy can't write a call's receipt, it doesn't send
the call.

```sh
icy audit verify
```

It changes nothing, works while icy runs, and ends with a list of what it can't show. Its exit code is:

- 0: it found no changes.
- 1: something is wrong.
- 2: the log is fine, but the outside copy couldn't be read.
- 3: nothing is wrong, except that the log lost receipts and someone
  [accepted that](#back-up-and-restore).

icy also notes the newest receipt in `~/.icy/receipts`, every few seconds and when it stops. So someone
who can change `icy.db` but not `~/.icy` can't delete all receipts, cut the log or put back an older one
and have icy start again as if nothing happened. Once icy has noted that a receipt went missing, verify
goes on saying so, even if the log looks right again.

## If you add to the database yourself

icy signs only if the log's tables, indexes and triggers in `icy.db` are the ones it made, because a
changed one could drop or alter entries. Otherwise it doesn't start, or stops sending calls, and names
what differs. Verify names it too.

Your own tables and views are fine, and so are indexes that only list columns. Triggers aren't, nor are
unique indexes or ones with a condition or an expression on the log's tables. The message gives the
command that removes yours. If one of icy's own triggers or indexes is gone, icy goes on, and verify gives
the command that puts it back.

## Keep a copy outside your computer

Someone who can also use the files in `~/.icy`, such as a program that runs as your user, can read the
key and change the note. They could rewrite the whole log and sign it again. To show that, icy can copy
the newest receipt's number and hash to a private GitHub repository. No tool names, addresses or
arguments go there.

1. Make a **private** repository for this and nothing else. icy refuses to copy
   to a public one.
2. Make a [fine-grained token](https://github.com/settings/personal-access-tokens/new). Under
   **Repository access**, choose **Only select repositories** and pick that one. Under
   **Permissions**, give **Contents** read and write access.
3. Add this to `icy.toml`:

   ```toml
   [receipts]
   github_repo = "your-name/icy-receipts"
   token_env = "ICY_RECEIPTS_TOKEN"   # the variable's name, never the token
   ```

4. Set `ICY_RECEIPTS_TOKEN` where icy runs, and restart icy. If you use `icy service install`, set it
   in the service's own environment.

icy copies a few seconds after each answer or freeze, every five minutes if there is something new,
and when it stops. Change the five minutes with `interval_secs` (60 or more). If a copy fails, icy
logs it, keeps working and tries again.

Then `icy audit verify` also compares the log with the copy, if the same variable is set in that
shell.

## Check the log on another computer

```sh
icy audit copy my-log
```

This makes a folder with the log, your public key and icy's note, and prints the command that checks
it. Your private key isn't in it, but the log is, so keep the folder private. It works while icy runs.

Don't copy `icy.db` by itself while icy runs. The newest entries can still be in `icy.db-wal`, and
verify would report them as missing.

## Back up and restore

Back up with `icy audit copy`, or stop icy first and copy `icy.db`. A plain copy made while icy runs can
miss entries.

To put back a backup, stop icy and delete `icy.db-wal` and `icy.db-shm` if they are there. Otherwise
SQLite can mix newer entries into the backup. Then copy the backup to `icy.db`.

If you put back a backup, or delete or replace `icy.db`, verify can't tell that from tampering and reports
it. Tell icy that it was you:

```sh
icy audit accept-restore        # shows what was lost
icy audit accept-restore --yes  # accepts it
```

This signs a record in `~/.icy/receipts`. From then on, verify starts with that loss and exits with 3. A
later loss needs its own yes. Nobody can do this with access to `icy.db` alone.

The outside copy still reports the loss, because someone who can use your key could have accepted it. If
the date is yours, add `--accepted-restore` and the ID that verify prints. Then the outside copy passes
too, and verify exits with 0. For a log you deleted, there is
also `--earlier-log`.

If you made a new device key, pass the earlier public key with `--trust-key`.

## What it doesn't show

- **Anything before the first receipt.** Entries from an older icy are counted. Verify
  notices if one is removed, but not if one is edited.
- **The last seconds before a crash.** If icy is killed or the power fails, entries since its last note can
  be cut off unseen.
- **Changes by someone who can use `~/.icy`**, since the last outside copy. Without an outside copy, any
  change they make.
- **What icy didn't get to write.** If icy is killed or the power fails, the log can miss a decision,
  answer or freeze from that moment. A call that was sent is always in it.
- **Changes to other tables.** Waiting approvals, budgets, known tool descriptions and the reasons for a
  refusal that `icy log local` shows have no receipts.
- **A change by someone who has the token.** The token can also delete files in the repository. GitHub
  keeps the commit history, but a force push can hide that too. To prevent it, add a
  [ruleset](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets)
  that blocks force pushes and deletions. Private repositories need a paid GitHub plan for that.
- **That the outcome was right.** A result's receipt shows what the tool server answered, not that it
  did what it says.
- **Calls that didn't go through icy.**

`Sent without a result` means that icy stopped, or lost the connection, before it knew how a call
ended. The call may have gone through.
