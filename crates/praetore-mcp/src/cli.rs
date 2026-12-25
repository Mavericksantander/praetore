//! Command-line interface (hand-parsed; the workspace has no clap).

use crate::shown::Show;
use crate::{
    gate::Mode,
    install::{self, Client, WrapTarget},
    json::JsonValue,
    receipts, relay,
    store::{self, Home, InitOutcome},
};
use rand_core::{OsRng, RngCore};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, IsTerminal, Write},
    path::{Path, PathBuf},
};

const USAGE: &str = "praetore-mcp: put PRÆTORE in front of any stdio MCP server

Usage:
  praetore-mcp init      [--dir DIR]
  praetore-mcp wrap      [--dir DIR] [--name SERVER] [--mode observe|enforce] [--no-report]
                         -- <command> [args...]
  praetore-mcp install   [--client claude-desktop|cursor|vscode|claude-code] [--config FILE]
                         [--dir DIR] [--mode observe|enforce] [--dry-run] [--yes]
                         [--add NAME -- <command> [args...]]
  praetore-mcp uninstall [--client claude-desktop|cursor|vscode|claude-code] [--config FILE]
                         [--dry-run] [--yes]
  praetore-mcp hook      install [--project PATH] [--dir DIR] [--mode observe|enforce]
                         [--dry-run] [--yes]
  praetore-mcp hook      uninstall [--project PATH] [--dry-run] [--yes]
  praetore-mcp hook      run --dir DIR --mode observe|enforce
  praetore-mcp doctor    [--dir DIR] [--client claude-code] [--project PATH]
                         [--claude-config FILE] [--mode observe|enforce]
  praetore-mcp receipts  [--dir DIR] [--tail N]
  praetore-mcp verify    [--dir DIR] [--expected-head HEX] [--expected-approval-head HEX]
  praetore-mcp dashboard [--dir DIR] [--port N] [--expected-head HEX] [--expected-approval-head HEX]
  praetore-mcp service   install|uninstall|status [--dir DIR] [--port N] [--dry-run] [--yes]
  praetore-mcp report    [--dir DIR] [--session ID | --last]
  praetore-mcp approvals [--dir DIR]
  praetore-mcp approve   <id> [--dir DIR]
  praetore-mcp reject    <id> [--dir DIR]
  praetore-mcp policy list   [--dir DIR]
  praetore-mcp policy check  [--dir DIR]
  praetore-mcp policy coverage [--dir DIR] [--server NAME] -- <command> [args...]
  praetore-mcp policy suggest  [--dir DIR] [--server NAME] [--apply] [--yes]
                         -- <command> [args...]
  praetore-mcp policy deny|require-approval|allow --id ID [--server NAME] [--tool NAME]
                         [--arg-exact KEY=VALUE]... [--arg-path-prefix KEY=/abs/path]...
                         [--arg-prefix KEY=VALUE]... [--detect NAME]... [--any-tool]
                         [--result] [--dir DIR]
  praetore-mcp policy inspect-results [--dir DIR]
  praetore-mcp policy remove --id ID [--dir DIR]

  praetore-mcp <command> --help
  praetore-mcp --version

DIR defaults to $PRAETORE_MCP_HOME, then ~/.praetore/mcp.
Keys created by `init` are LOCAL/DEV keys, including a separate approver
key. The policy written by `init` has no ALLOW rule: in enforce mode every
tools/call is denied until a `policy allow` rule allows it. It has one
rule per content detector (detect-secret, ...): an allowed call whose
arguments fire one is still denied or held for approval. Observe mode
records a DENY and forwards the call; it still refuses unclassified calls,
calls whose receipt cannot be written, unparseable lines that may name a
safety* tool, lines over 32 MiB and batches with a refused call, and, when
the home cannot be loaded, every tools/call. Enforce mode blocks DENY. A REQUIRE_APPROVAL call is not
forwarded until someone runs `approve` for that exact call. `approve`
reads a confirmation from an interactive terminal; that check is
cooperative (a process that can act as this user can still approve). If
the home cannot be loaded (e.g. no `init`), `wrap` refuses every tools/call
and every unparseable client line in both modes.

Exit codes:
  0    success (also --help and --version)
  1    the command ran and found a problem: `verify` found a failed receipt,
       `report` wrote a report that says verify failed, `policy check`
       found an invalid policy or engine, `policy coverage` found a tool
       allowed only by an allow-all rule, `doctor` found a governed server
       whose winning definition is not a wrap for this home and mode (or
       has no definition) or a hook that does not govern, or `install` /
       `uninstall` could not read, parse or write a config (or was not
       confirmed)
  2    usage error, or the command could not run (message on stderr)
  3    `verify` found nothing wrong but was not given both heads kept
       outside this machine (UNANCHORED): not a pass, see `verify --help`
  hook run exits 0 to let the call go on and 2 to block it, whatever the
       reason (Claude Code reads any other code as \"go on\")
  wrap exits with the MCP server's exit code; 127 if the server cannot be
       started, 1 if the server was killed by a signal. SIGINT or SIGTERM
       to wrap ends wrap by that signal";

const INIT_HELP: &str = "Usage: praetore-mcp init [--dir DIR]

Creates LOCAL/DEV Ed25519 keys (0600), a signed authority, trust pins for
praetore-verify, a v2 policy, and the receipts journal under DIR. The
approver key is separate from the issuer, agent and attester keys.

The policy has no ALLOW rule, so every tools/call is denied by default in
enforce mode. Its only rules are the content detector rules: detect-secret,
detect-exfiltration and detect-piped_exec deny, detect-credential_path and
detect-prompt_injection require approval, whatever ALLOW rule you add later.
Every receipt records each detector as a detect.<name> parameter. Only
tools/call is evaluated: initialize, tools/list and the rest of the MCP
traffic pass, so a client can start the server and list its tools. Observe
mode records a DENY and forwards the call, but it still refuses a tools/call
the policy does not classify, a tools/call whose receipt cannot be written
(or that cannot be evaluated): what it cannot record, it does not run. It
also refuses a client line it cannot parse that may name a safety* tool, a
client line over 32 MiB, and a whole batch when a tools/call in it is
refused. When the home cannot be loaded (before init, for example), every
tools/call and every client line that cannot be parsed is refused.
Allow tools with
`praetore-mcp policy allow --id ID --server NAME --tool NAME`.

Running init again on an initialized DIR adds the approver key when it is
missing and otherwise changes nothing. If its policy still has an allow-all
rule (`allow-all-mcp-tool-calls`, written by init up to 0.3.4), init prints a
warning with the command to remove it and leaves the policy unchanged.

  --dir DIR   home directory (default $PRAETORE_MCP_HOME, then ~/.praetore/mcp)";

const WRAP_HELP: &str =
    "Usage: praetore-mcp wrap [--dir DIR] [--name SERVER] [--mode observe|enforce] [--no-report]
                         -- <command> [args...]

Starts the stdio MCP server <command> and relays its stdio. Every tools/call
is evaluated and recorded as a signed receipt. Everything after `--` is
passed to the server unchanged (including any --help).

  --dir DIR     home directory (default $PRAETORE_MCP_HOME, then ~/.praetore/mcp)
  --name SERVER server name used in policy rules and receipts
                (default: the command's file name)
  --mode MODE   observe (default): record the decision and forward the call;
                unclassified calls, calls whose receipt cannot be written
                and client lines that cannot be checked are still refused
                (see `praetore-mcp init --help`)
                enforce: block DENY. REQUIRE_APPROVAL is not forwarded until
                `praetore-mcp approve <id>` for that exact call
  --no-report   do not write the session report (same as `report = false`
                in DIR/config.toml)

When the session ends (the client or the server closes, or SIGINT/SIGTERM
on macOS and Linux) and it recorded at least one receipt, a report of the
session is written to DIR/reports/ as session-<start UTC>-<id>.json and
.pdf; see `praetore-mcp report --help`. The report is a view of the journal:
it changes no decision, and if it cannot be written the reason goes to
stderr and the exit code is the same.

SIGINT and SIGTERM (macOS and Linux): with the report on, wrap waits up to
300 ms for the server to end, forwards the signal to it, waits up to 2 s
more, kills it if it is still running, writes the report, and then ends by
that same signal. A second signal ends wrap at once, without the report.
With --no-report (or `report = false`) wrap installs no handler and the
signal ends it at once, as in 0.3.5. A signal that was already ignored
when wrap started stays ignored.

Exit code: the server's; 127 if it cannot be started, 1 if the server was
killed by a signal, 2 on a usage error. Ended by SIGINT or SIGTERM, wrap
terminates by that signal (no exit code).";

const INSTALL_HELP: &str = "Usage: praetore-mcp install [--client claude-desktop|cursor|vscode|claude-code] [--config FILE]
                            [--dir DIR] [--mode observe|enforce] [--dry-run] [--yes]
                            [--add NAME -- <command> [args...]]

Rewrites the stdio servers of an MCP client config so they run through
`praetore-mcp wrap`. A timestamped backup is written next to each file first.
Without --client, every detected client is processed.

claude-code (alias cc) reads ~/.claude.json (user scope) and ./.mcp.json
(project scope, if present). It wraps an entry with no type or type stdio
that has a command and no url; every other entry is listed as \"not wrapped
(remote server)\". Local-scope servers (projects[...].mcpServers in
~/.claude.json) are NOT wrapped: each one is listed, and install ends with
a warning. Only the mcpServers value is rewritten; the rest of the file is
kept byte for byte. If the file changes while install runs (Claude Code
rewrites it), nothing is written: quit Claude Code and run install again.
CLAUDE_CONFIG_DIR is ignored.

  --client NAME  claude-desktop, cursor, vscode or claude-code
  --config FILE  config file to edit (needs --client)
  --dir DIR      home passed to `wrap` (must be initialized)
  --mode MODE    mode passed to `wrap` (default observe)
  --dry-run      show the changes, write nothing
  --yes          do not ask for confirmation
  --add NAME -- <command> [args...]
                 add the stdio server <command> as NAME, already wrapped, to
                 user scope (~/.claude.json, or --config FILE), then wrap the
                 other servers as usual. Needs --client claude-code. A NAME
                 that already runs this exact command is left as it is; a
                 NAME that runs anything else is refused (exit 1) and the
                 file is not modified. `uninstall` leaves the server in
                 place, unwrapped.

Exit code: 0 on success or nothing to do, 1 if a config could not be read,
parsed or written, or was not confirmed, 2 on a usage error.";

const UNINSTALL_HELP: &str = "Usage: praetore-mcp uninstall [--client claude-desktop|cursor|vscode|claude-code] [--config FILE]
                              [--dry-run] [--yes]

Restores the original commands of servers wrapped by `install`. A timestamped
backup is written next to each file first. For claude-code, only the
mcpServers value is rewritten.

  --client NAME  claude-desktop, cursor, vscode or claude-code
  --config FILE  config file to edit (needs --client)
  --dry-run      show the changes, write nothing
  --yes          do not ask for confirmation

Exit code: 0 on success or nothing to do, 1 if a config could not be read,
parsed or written, or was not confirmed, 2 on a usage error.";

const HOOK_HELP: &str =
    "Usage: praetore-mcp hook install   [--project PATH] [--dir DIR] [--mode observe|enforce]
                                   [--dry-run] [--yes]
       praetore-mcp hook uninstall [--project PATH] [--dry-run] [--yes]
       praetore-mcp hook run       --dir DIR --mode observe|enforce

Governs Claude Code's own tools (Read, Write, Edit, Bash and the rest) with
the policy, journal and approvals of DIR. Rules and receipts name them as
the server claude-code, for example:
  praetore-mcp policy allow --id read-src --server claude-code --tool Read \\
      --arg-path-prefix file_path=/abs/project/src

`install` adds a hook for this binary, before and after each tool, to the project's
.claude/settings.local.json, with disableAllHooks set to false there so that
the .claude/settings.json of a repository cannot turn it off. In a git
repository that file is the one at the root of the main checkout, which
Claude Code also reads from its subdirectories and worktrees (2.1.211 or
later). Everything else in the file is kept. A backup is written next to it
first. Needs Claude Code 2.1.295 or later: an older one lets a call run when
the hook cannot start, is killed or times out.

observe records the decision and lets the tool run. enforce blocks DENY:
with no ALLOW rule every own tool is denied, Agent and WebFetch included. A
REQUIRE_APPROVAL call is blocked until `approve` for that exact call. In
both modes a call that gets no receipt is blocked. A call that is not
blocked still goes through Claude Code's own permissions. MCP tools
(mcp__*) are not sent to the hook: `wrap` governs those.

Not covered: a file named with @ in a prompt (Claude Code reads it with no
tool call), what an allowed Bash command does, and a session started with
--settings that turns hooks off. Another hook can change a call after it is
evaluated: that is not blocked. The hook after the tool gives what ran its
own receipt, and `verify` fails when the policy does not permit it.
Receipts keep the arguments in plain text up to 8 KiB, the content of a
Write included.

`uninstall` removes the hook and the disableAllHooks that install added.
`run` is what Claude Code starts: it reads one event on stdin.

  --project PATH  the project directory (default: the current directory)
  --dir DIR       home directory (default $PRAETORE_MCP_HOME, then ~/.praetore/mcp)
  --mode MODE     default: the mode already installed, else observe
  --dry-run       show the changes, write nothing
  --yes           do not ask for confirmation

Exit code: install and uninstall: 0 on success or nothing to do, 1 if the
file could not be read, parsed or written, or was not confirmed, 2 on a
usage error. run: 0 lets the call go on, 2 blocks it (after the tool: tells Claude).";

const DOCTOR_HELP: &str =
    "Usage: praetore-mcp doctor [--dir DIR] [--client claude-code] [--project PATH]
                           [--claude-config FILE] [--mode observe|enforce]

Checks, for one project, which definition Claude Code runs for each server
the policy of DIR governs, and whether that definition is `wrap` for this
home and mode. The servers checked are the distinct `target` values of the
rules in DIR/policy.json plus every entry wrapped for DIR in any scope.

Claude Code keeps a server name in up to four places and runs the whole
entry from the highest one, nothing is merged: managed-mcp.json
(/Library/Application Support/ClaudeCode/ on macOS, /etc/claude-code/ on
Linux; when it exists, only its servers load), local scope
(projects[\"<project>\"].mcpServers in ~/.claude.json), project scope
(<project>/.mcp.json, once approved: enabledMcpjsonServers or
enableAllProjectMcpServers in the project's state in ~/.claude.json or in
~/.claude/settings.json, <project>/.claude/settings.json or
settings.local.json; disabledMcpjsonServers rejects it), then user scope
(mcpServers in ~/.claude.json). `install` wraps user and project scope
only, so a raw entry above a wrapped one runs the server with no policy
and no receipt while `verify` still passes.

One line per server: OK (the winner is a wrap for DIR under this name; the
next line says its mode), FAIL (a raw definition, a wrap for another home
or name, one not in the --mode asked for, or no definition) or WARN (a raw definition below the winner, a project
entry not approved yet, enableAllProjectMcpServers). Every FAIL ends with
the command that fixes it (`claude mcp remove NAME -s SCOPE`, or install).

The last lines say whether Claude Code's own tools are governed (see `hook
--help`): OK with the mode, FAIL (the hook is turned off by disableAllHooks
or managed-settings.json, was edited, runs another binary, home or mode, or
is missing while the policy has rules for claude-code) or \"not covered\" (no
hook). doctor reads files and writes nothing. It does not see managed
settings delivered in other ways, nor --settings.

  --dir DIR            home whose policy is checked (default $PRAETORE_MCP_HOME,
                       then ~/.praetore/mcp)
  --client NAME        claude-code (the only client in this version)
  --project PATH       the project directory (default: the current directory)
  --claude-config FILE the ~/.claude.json to read (default ~/.claude.json;
                       CLAUDE_CONFIG_DIR is not followed)
  --mode MODE          the mode the wraps must have (default: either one; doctor
                       says which, and its fixes keep the mode an entry has)

Exit code: 0 when every server's winning definition is a wrap for DIR (and
in MODE, if given), 1 when one is raw, wrapped for another home, mode or
name, or not defined, or the hook line is FAIL, 2 on a usage error or a file that is not strict JSON.";

const RECEIPTS_HELP: &str = "Usage: praetore-mcp receipts [--dir DIR] [--tail N]

Prints the last N receipts of the journal as a table (default 20).

  --dir DIR   home directory (default $PRAETORE_MCP_HOME, then ~/.praetore/mcp)
  --tail N    number of receipts to show";

const APPROVALS_HELP: &str = "Usage: praetore-mcp approvals [--dir DIR]

Lists pending local approvals: id, server, tool, a short form of the
arguments, and when the pending call expires. Default lifetime is 10
minutes (PRAETORE_MCP_APPROVAL_TTL_SECONDS, or DIR/approvals/ttl-seconds,
an integer from 1 to 86400).

  --dir DIR   home directory (default $PRAETORE_MCP_HOME, then ~/.praetore/mcp)";

const APPROVE_HELP: &str = "Usage: praetore-mcp approve <id> [--dir DIR]

Approves one pending call. Requires an interactive terminal: it prints a
short code and waits for that code on stdin. Without a terminal it signs
nothing. The check is cooperative. A process that can act as this user can
open a terminal and approve. It is not a guarantee that a person reviewed
the call.

The approval is signed with the local approver key, is bound to the server,
tool and canonical arguments of that pending call, expires at the pending
call's deadline, and authorizes one later matching tools/call.

  --dir DIR   home directory (default $PRAETORE_MCP_HOME, then ~/.praetore/mcp)";

const REJECT_HELP: &str = "Usage: praetore-mcp reject <id> [--dir DIR]

Rejects one pending call. The call is not forwarded. A later attempt asks
for a new approval. The rejection is signed with the local approver key.

  --dir DIR   home directory (default $PRAETORE_MCP_HOME, then ~/.praetore/mcp)";

const VERIFY_HELP: &str =
    "Usage: praetore-mcp verify [--dir DIR] [--expected-head HEX] [--expected-approval-head HEX]

Checks every receipt in the journal: integrity hash, attester signature,
agent intent signature, authority signature against the issuer pins at
decision time, and the praetore.mode binding. Checks the order of the
journal too: each entry carries a sequence number and the hash link of the
previous one, and the lines of the journal must be exactly the chain that
ends at the head (the --expected-head, or the last entry without it). A
line outside that chain, a missing entry and a reordered entry all fail.
Prints the head (entry count and last link).

Also checks DIR/approvals/journal.jsonl when it exists: the approver
signature, that the decision is bound to the held receipt, that an
execution is inside the expiry window and bound to the same call, and that
one approval was not used twice. Homes without that file (v0.3.3 and
earlier) still verify.

  --dir DIR            home directory (default $PRAETORE_MCP_HOME, then ~/.praetore/mcp)
  --expected-head HEX  head printed by an earlier run and kept somewhere the
                       wrapped servers cannot write: the journal must end at
                       it. `none` for a journal that must still be empty.
  --expected-approval-head HEX
                       approval head printed by an earlier run (the line
                       `approval journal: ... head HEX`), kept the same way:
                       approvals/journal.jsonl must end at it. `none` when
                       there must be no approval journal.

A result has one of three levels, in the first word of the summary line:
  OK          every check passed and both journals end at the states given
              with the two options above.
  UNANCHORED  every check passed, but one of the two options was not given.
              The keys that sign receipts and approvals are files in the
              home: a journal rewritten with them, or cut at the end, passes
              every check that reads only the home. This is not a pass.
  FAIL        a check failed.

A line written by praetore-mcp 0.3.3 or earlier (a bare evidence document,
unchained) is not part of any chain and fails, wherever it is.

Exit code: 0 for OK, 3 for UNANCHORED, 1 for FAIL, 2 if the journal or the
pins cannot be read or the arguments are wrong. A script that checks only
for exit 0 therefore passes only with both heads.";

const DASHBOARD_HELP: &str =
    "Usage: praetore-mcp dashboard [--dir DIR] [--port N] [--expected-head HEX] [--expected-approval-head HEX]

Serves a read-only page over the receipts journal at http://127.0.0.1:N/
(127.0.0.1 only, never another address). It shows what the agent is doing
now (calls waiting for approval, with the `approve` / `reject` commands to
run in a terminal, and the latest decisions) and, apart, the full log, each
receipt (full JSON, path_check, the agent, attester and authority
signatures with their key ids), the active policy's rules and the result of
the same checks `verify` runs, per receipt and for the whole journal, with
the journal head. The Sessions view lists the session reports in
DIR/reports/ (the regenerated ones grouped under the report written at
close) and downloads them from /reports/<file>; only exact report file
names inside DIR/reports/ are served. The page refreshes itself every few
seconds while it is visible. It is embedded in the binary and loads nothing
from the network. Nothing is written under DIR: no report is written,
regenerated or signed. Each refresh reads DIR again. Stop it with Ctrl-C.

Any local process of any user can open the page and read what it shows
(tool names and arguments included): run it only while you use it.

  --dir DIR            home directory (default $PRAETORE_MCP_HOME, then ~/.praetore/mcp)
  --port N             TCP port on 127.0.0.1 (default 8787; 0 picks a free port)
  --expected-head HEX  passed to the same check as `verify --expected-head`
  --expected-approval-head HEX
                       passed to the same check as `verify --expected-approval-head`

Exit code: 2 on a usage error or if the port cannot be opened; otherwise it
runs until stopped.";

const SERVICE_HELP: &str =
    "Usage: praetore-mcp service install   [--dir DIR] [--port N] [--dry-run] [--yes]
       praetore-mcp service uninstall [--dry-run] [--yes]
       praetore-mcp service status    [--dir DIR] [--port N]

macOS only. Keeps the dashboard running for your user without a terminal:
`install` writes a launchd agent (~/Library/LaunchAgents/praetore-mcp.dashboard.plist)
that runs this binary's `dashboard --dir DIR --port N`, and starts it. It
starts again at each login, and after a crash. The page is then always at
http://127.0.0.1:N/. The agent can run nothing but the read-only dashboard.

While it is installed, any local process of any user can open the page and
read what it shows (tool names and arguments included), at any time and not
only while you look at it. `uninstall` stops it and removes the file.

No head is given to the dashboard it runs, so the page shows verify's
UNANCHORED level; run `dashboard` in a terminal with the two heads to
compare with them.

  --dir DIR   home directory (default $PRAETORE_MCP_HOME, then ~/.praetore/mcp)
  --port N    TCP port on 127.0.0.1 (default 8787; not 0)
  --dry-run   print what would be done and do nothing
  --yes       do not ask before writing or removing the file

`install` and `uninstall` ask before they change anything when stdin is a
terminal; without a terminal they need --yes. Installing again with the
same DIR and N changes nothing. With another DIR, N or binary, the running
agent is stopped and replaced.

`install` reports success only after the page answers. If the port is
already in use, if launchd refuses, or if the page does not answer within
about ten seconds, it stops the agent, removes the file and says why.
macOS can hold a program kept in Desktop, Documents or Downloads: keep the
binary elsewhere (the install guide uses ~/.local/bin).

Exit code: 0 on success, and for `status` when the agent is installed for
this DIR and N, loaded, and the page answers; 1 when `status` finds
anything else, or the change was not confirmed; 2 on a usage error, on
another system, or if the agent could not be started.";

const REPORT_HELP: &str = "Usage: praetore-mcp report [--dir DIR] [--session ID | --last]

Writes a new report of one `wrap` session from the journal as it is now:
DIR/reports/session-<start UTC>-<id>.regen-<now UTC>.json and .pdf. It
writes a new pair next to the original; the report written at close is
never replaced. The new header names it in `regenerated_from`. The session
is the one named by ID (the eight characters after the start time in the
file name) or, by default and with --last, the one that closed last; only
the reports written at close are looked at. Its receipts are read from the
journal as it is now and `verify` runs again; the two journal heads shown
are the ones recorded when the session closed.

The JSON file has a header (praetore-mcp version, agent, server, mode, seq
range, both journal heads, the result of verify) and the session's receipts,
each one the journal line copied byte for byte. The PDF shows the same
session for a person: summary, calls, approvals, the result of verify, both
heads and the SHA-256 of the JSON file. If verify fails the PDF says so on
its first page and both files are still written.

The report is a view. It signs nothing and does not change the journal.
A session can be regenerated only if it wrote a report (not after
`wrap --no-report` or `report = false`).

  --dir DIR      home directory (default $PRAETORE_MCP_HOME, then ~/.praetore/mcp)
  --session ID   session id
  --last         the most recent session (default)
  --expected-head SEQ:HASH | none
  --expected-approval-head HASH | none
                 heads kept outside this machine, as for verify

The report has the level of verify and its exit code: 0 OK (both heads
given and matched), 3 UNANCHORED (no check failed, but a head was not
given; not a pass), 1 FAIL (the report says so on its first page), 2 if it
could not be written.";

const POLICY_HELP: &str = "Usage:
  praetore-mcp policy list   [--dir DIR]
  praetore-mcp policy check  [--dir DIR]
  praetore-mcp policy coverage [--dir DIR] [--server NAME] -- <command> [args...]
  praetore-mcp policy suggest  [--dir DIR] [--server NAME] [--apply] [--yes]
                         -- <command> [args...]
  praetore-mcp policy deny|require-approval|allow --id ID [--server NAME] [--tool NAME]
                         [--arg-exact KEY=VALUE]... [--arg-path-prefix KEY=/abs/path]...
                         [--arg-prefix KEY=VALUE]... [--detect NAME]... [--any-tool]
                         [--result] [--dir DIR]
  praetore-mcp policy inspect-results [--dir DIR]
  praetore-mcp policy remove --id ID [--dir DIR]

`policy inspect-results` turns response inspection on: it declares the
action type mcp.tools/result and adds allow-tool-results and the
detect-result-* DENY rules it lacks. From then on wrap evaluates the
server's response to every forwarded call, journals a receipt for it and,
in enforce, replaces a denied response with a tool error.

Reads and edits DIR/policy.json. Every change is re-validated and a backup is
written first. Running MCP clients must be restarted to load a change.
--detect NAME: the rule matches only when that content detector fired
(secret, credential_path, prompt_injection, exfiltration, piped_exec).
--result: the rule decides on the server's response to a forwarded call
instead of the call (deny or allow only; --arg-* is refused there). On a
home that did not inspect responses, it also adds what `policy
inspect-results` adds.
--arg-path-prefix: `wrap` resolves the argument through the filesystem first;
a value that does not resolve to itself (a symlink, `.`/`..`, a missing parent)
or is ambiguous (case or Unicode normalization) matches every
DENY/REQUIRE_APPROVAL path rule on that key and no ALLOW path rule.
`policy deny|require-approval|allow` write a prefix that exists and resolves
to another path as the resolved path, and say so. `policy check` warns about
such a prefix in a policy edited by hand.

`policy coverage` starts the MCP server given after `--`, sends initialize
and tools/list (no tools/call), closes it, and prints for each tool what the
policy decides: the rule that applies or default deny, and whether a rule
depends on an argument. Tools allowed only by an allow-all rule are listed
apart. --server is the name `wrap --name` uses (default: the command's file
name). It writes nothing under DIR.

`policy suggest` starts the MCP server the same way (no tools/call) and
proposes a first rule for each tool that has none: ALLOW for a tool that
only shows signs of reading, REQUIRE_APPROVAL for a tool with any sign that
it changes, sends or runs something, and no rule (default deny) for a tool
with no sign either way. The signs are the words of the tool's name and the
MCP annotations readOnlyHint and destructiveHint, which the server writes
about itself. They are not a review of what a tool does. Any sign of a
change wins over every sign of reading, so a server cannot get a tool
allowed by calling it read-only when its name says otherwise. A tool the
policy already decides, and a safety* tool, are left as they are. Without
--apply it writes nothing. With --apply it prints the same table, asks
before it writes (--yes to skip the question; needed without a terminal)
and adds the rules as one change, named suggested-SERVER-TOOL. In observe
mode a REQUIRE_APPROVAL rule holds nothing: the receipt says enforce would
ask.

Exit code: 0 on success, 1 if `check` finds an invalid policy or engine,
`coverage` finds a tool allowed only by an allow-all rule, or `suggest
--apply` was not confirmed, 2 on a usage error, a rejected change, or a
server that cannot be started or does not answer.";

fn help_for(command: &str) -> Option<&'static str> {
    Some(match command {
        "init" => INIT_HELP,
        "wrap" => WRAP_HELP,
        "install" => INSTALL_HELP,
        "uninstall" => UNINSTALL_HELP,
        "hook" => HOOK_HELP,
        "doctor" => DOCTOR_HELP,
        "receipts" => RECEIPTS_HELP,
        "verify" => VERIFY_HELP,
        "dashboard" => DASHBOARD_HELP,
        "service" => SERVICE_HELP,
        "report" => REPORT_HELP,
        "approvals" => APPROVALS_HELP,
        "approve" => APPROVE_HELP,
        "reject" => REJECT_HELP,
        "policy" => POLICY_HELP,
        _ => return None,
    })
}

/// `-h`/`--help` among a command's own options; anything after `--` belongs
/// to the wrapped server and is ignored.
fn wants_help(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "-h" || arg == "--help")
}

#[derive(Debug, Default)]
struct Parsed {
    values: BTreeMap<String, String>,
    /// Repeatable options, in command-line order.
    multi: Vec<(String, String)>,
    flags: Vec<String>,
    rest: Vec<String>,
}

fn parse(
    args: &[String],
    with_value: &[&str],
    flags: &[&str],
    allow_rest: bool,
) -> Result<Parsed, String> {
    parse_multi(args, with_value, &[], flags, allow_rest)
}

fn parse_multi(
    args: &[String],
    with_value: &[&str],
    repeatable: &[&str],
    flags: &[&str],
    allow_rest: bool,
) -> Result<Parsed, String> {
    let mut parsed = Parsed::default();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" && allow_rest {
            parsed.rest = args[index + 1..].to_vec();
            return Ok(parsed);
        }
        if with_value.contains(&arg.as_str()) {
            let value = args
                .get(index + 1)
                .ok_or_else(|| format!("{arg} needs a value"))?;
            if parsed.values.insert(arg.clone(), value.clone()).is_some() {
                return Err(format!("{arg} given twice"));
            }
            index += 2;
        } else if repeatable.contains(&arg.as_str()) {
            let value = args
                .get(index + 1)
                .ok_or_else(|| format!("{arg} needs a value"))?;
            parsed.multi.push((arg.clone(), value.clone()));
            index += 2;
        } else if flags.contains(&arg.as_str()) {
            parsed.flags.push(arg.clone());
            index += 1;
        } else {
            return Err(format!("unexpected argument {arg:?}"));
        }
    }
    Ok(parsed)
}

impl Parsed {
    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }
    fn value(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }
    fn home(&self) -> Result<Home, String> {
        store::resolve_home(self.value("--dir").map(Path::new)).map(Home::new)
    }
    fn mode(&self) -> Result<Mode, String> {
        match self.value("--mode") {
            None => Ok(Mode::Observe),
            Some(value) => Mode::parse(value)
                .ok_or_else(|| format!("--mode must be observe or enforce, got {value:?}")),
        }
    }
}

pub fn run(args: &[String]) -> i32 {
    let Some((command, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return 2;
    };
    if let Some(help) = help_for(command)
        && wants_help(rest)
    {
        println!("{help}");
        return 0;
    }
    let result = match command.as_str() {
        "init" => cmd_init(rest),
        "wrap" => cmd_wrap(rest),
        "install" => cmd_install(rest, false),
        "uninstall" => cmd_install(rest, true),
        "hook" => cmd_hook(rest),
        "doctor" => cmd_doctor(rest),
        "receipts" => cmd_receipts(rest),
        "verify" => cmd_verify(rest),
        "dashboard" => cmd_dashboard(rest),
        "service" => cmd_service(rest),
        "report" => cmd_report(rest),
        "approvals" => cmd_approvals(rest),
        "approve" => cmd_decide(rest, crate::approvals::HumanOutcome::Approve),
        "reject" => cmd_decide(rest, crate::approvals::HumanOutcome::Reject),
        "policy" => cmd_policy(rest),
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            Ok(0)
        }
        "-V" | "--version" | "version" => {
            println!("praetore-mcp {}", crate::report::BUILD_VERSION);
            Ok(0)
        }
        other => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    };
    match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!("praetore-mcp: {error}");
            2
        }
    }
}

fn cmd_init(args: &[String]) -> Result<i32, String> {
    let parsed = parse(args, &["--dir"], &[], false)?;
    let home = parsed.home()?;
    let outcome = store::init(&home)?;
    match outcome {
        InitOutcome::AlreadyInitialized => {
            println!(
                "praetore-mcp: {} is already initialized; nothing was changed.",
                home.root.shown()
            );
        }
        InitOutcome::ApproverKeyAdded => {
            println!(
                "praetore-mcp: added a local approver key to {}. Existing keys, authority, policy and receipts were not changed.",
                home.root.shown()
            );
            println!("    {}", home.approver_key().shown());
            println!("    {}", home.approver_pin().shown());
        }
        InitOutcome::Created => {
            println!("praetore-mcp: initialized {}", home.root.shown());
            println!();
            println!("  LOCAL/DEV keys (0600, never printed):");
            println!("    {}", home.issuer_key().shown());
            println!("    {}", home.agent_key().shown());
            println!("    {}", home.attester_key().shown());
            println!("    {}", home.approver_key().shown());
            println!("  trust files for third-party verification (praetore-verify formats):");
            println!("    {}", home.issuer_pins().shown());
            println!("    {}", home.attester_pin().shown());
            println!("    {}", home.approver_pin().shown());
            println!("  signed authority: {}", home.authority().shown());
            println!(
                "  policy (v2, no ALLOW rule: default deny; content detector rules): {}",
                home.policy().shown()
            );
            println!("  receipts journal: {}", home.receipts_dir().shown());
            println!();
            println!("  These are LOCAL/DEV keys for one machine. They are not a production PKI.");
            println!(
                "  In enforce mode every tools/call is denied unless a rule allows it. Observe"
            );
            println!("  mode records a DENY and forwards the call, but it still refuses calls the");
            println!("  policy does not classify, calls whose receipt cannot be written and");
            println!("  client lines it cannot check (see `init --help`). To allow a tool:");
            let program = crate::commands::program();
            let dir = dir_suffix(&home);
            println!("    {program} policy allow --id ID --server NAME --tool NAME{dir}");
            println!("  To see what the policy decides for each tool of a server:");
            println!("    {program} policy coverage --server NAME{dir} -- <server command>");
            println!("  Next: {program} install --dry-run{dir}");
            println!();
            println!(
                "  Evidence: `verify` passes (exit 0) only against two heads kept outside this"
            );
            println!("  machine. After a session you trust, run:");
            println!("    {program} verify{dir}");
            println!("  and keep the two heads it prints where this machine cannot write. Later:");
            println!("    {program} verify{dir} --expected-head HEX --expected-approval-head HEX");
            println!("  Without them verify exits 3 (not anchored): the keys are files in this");
            println!("  home, and a journal rewritten with them cannot be told from this one.");
        }
    }
    if !matches!(outcome, InitOutcome::Created) {
        warn_allow_all(&home);
    }
    Ok(0)
}

/// An existing home may still have the allow-all rule `init` used to write.
/// It is left in place; the warning says how to remove it.
fn warn_allow_all(home: &Home) {
    let Ok(text) = fs::read_to_string(home.policy()) else {
        return;
    };
    let Ok(policy) = praetore_core::Policy::from_json(&text) else {
        return;
    };
    for rule in policy
        .rules
        .iter()
        .filter(|rule| crate::policy::is_allow_all(rule))
    {
        let id = crate::proxy::display_safe(&rule.id);
        let program = crate::commands::program();
        let dir = dir_suffix(home);
        println!(
            "praetore-mcp: warning: {} has the allow-all rule {id:?}: every tools/call that no other rule matches is ALLOWED, including tools no rule names. init now writes a default-deny policy but did not change this one. To deny by default, allow the tools you want (`{program} policy allow --id ID --server NAME --tool NAME{dir}`; `{program} policy coverage{dir} -- <server command>` lists what each tool gets), then run:\n    {program} policy remove --id {id}{dir}",
            home.policy().shown(),
        );
    }
}

/// ` --dir DIR`, so a printed command acts on the same home whatever
/// PRAETORE_MCP_HOME is where it runs. DIR is absolute and quoted
/// ([`crate::commands`]).
fn dir_suffix(home: &Home) -> String {
    format!(" --dir {}", crate::commands::dir(&home.root))
}

pub(crate) fn valid_server_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name.len() <= 128
        && name == name.trim()
        && !name.chars().any(char::is_control)
}

/// The server name `wrap` uses without `--name`: the command's file name.
fn default_server_name(command: &str) -> String {
    let file = command.rsplit(['/', '\\']).next().unwrap_or(command);
    file.strip_suffix(".exe").unwrap_or(file).to_owned()
}

fn cmd_wrap(args: &[String]) -> Result<i32, String> {
    let parsed = parse(
        args,
        &["--dir", "--name", "--mode"],
        &[install::ORIGINAL_ARGS_ABSENT, "--no-report"],
        true,
    )?;
    let Some((command, command_args)) = parsed.rest.split_first() else {
        return Err("wrap needs `-- <command> [args...]`".into());
    };
    let name = parsed
        .value("--name")
        .map_or_else(|| default_server_name(command), str::to_owned);
    if !valid_server_name(&name) {
        return Err(format!(
            "invalid server name {name:?} (1-128 printable characters, not starting with '-')"
        ));
    }
    let home = parsed.home()?;
    let (config, warnings) =
        crate::config::load(&home).map_err(|error| format!("{error}; wrap did not start"))?;
    for warning in warnings {
        eprintln!("praetore-mcp: warning: {warning}");
    }
    // Fail closed at startup: a bad approval window must not wait for the
    // first held call to show up, and must never fall back to a default.
    crate::approvals::approval_ttl(crate::approvals::TtlSources {
        home: &home,
        env: crate::approvals::ttl_env().as_deref(),
    })
    .map_err(|error| format!("approval TTL: {error}; wrap did not start"))?;
    Ok(relay::run(relay::WrapOptions {
        home,
        name,
        mode: parsed.mode()?,
        command: command.clone(),
        args: command_args.to_vec(),
        report: config.report && !parsed.flag("--no-report"),
    }))
}

fn confirm(path: &Path, yes: bool) -> bool {
    if yes {
        return true;
    }
    if !std::io::stdin().is_terminal() {
        eprintln!(
            "praetore-mcp: not modifying {} without confirmation; re-run with --yes",
            path.shown()
        );
        return false;
    }
    eprint!("Apply these changes to {}? [y/N] ", path.shown());
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    if std::io::stdin().lock().read_line(&mut answer).is_err() {
        return false;
    }
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn cmd_install(args: &[String], uninstall: bool) -> Result<i32, String> {
    let with_value: &[&str] = if uninstall {
        &["--client", "--config"]
    } else {
        &["--client", "--config", "--dir", "--mode", "--add"]
    };
    let parsed = parse(args, with_value, &["--dry-run", "--yes"], !uninstall)?;
    let dry_run = parsed.flag("--dry-run");
    let client = parsed
        .value("--client")
        .map(|c| {
            Client::parse(c).ok_or_else(|| format!("unknown client {c:?} ({})", Client::NAMES))
        })
        .transpose()?;
    let add = match (parsed.value("--add"), parsed.rest.split_first()) {
        (None, None) => None,
        (None, Some(_)) => {
            return Err("`-- <command>` needs --add NAME: the name of the server to add".into());
        }
        (Some(_), None) => return Err("--add NAME needs `-- <command> [args...]`".into()),
        (Some(_), Some(_)) if client != Some(Client::ClaudeCode) => {
            return Err("--add needs --client claude-code".into());
        }
        (Some(name), Some(_)) if !valid_server_name(name) => {
            return Err(format!(
                "invalid server name {name:?} (1-128 printable characters, not starting with '-')"
            ));
        }
        (Some(name), Some((command, command_args))) => Some(install::NewServer {
            name: name.to_owned(),
            command: command.clone(),
            args: command_args.to_vec(),
        }),
    };

    // `install --client claude-code` creates `~/.claude.json` when it is
    // missing, so the `mcpServers` key exists. Only with that explicit
    // client, never for a client found by default.
    let creatable = match (uninstall, client) {
        (false, Some(client)) => client.creatable_path(),
        _ => None,
    };
    let targets: Vec<(Client, PathBuf)> = match (parsed.value("--config"), client) {
        (Some(_), None) => return Err("--config needs --client to know the file format".into()),
        (Some(path), Some(client)) => vec![(client, PathBuf::from(path))],
        (None, client) => {
            let clients: Vec<Client> = client.map_or(Client::ALL.to_vec(), |c| vec![c]);
            let mut found = Vec::new();
            for client in clients {
                for path in client.default_paths() {
                    if path.is_file() || creatable.as_ref() == Some(&path) {
                        found.push((client, path));
                    } else {
                        println!("  ({}: no config at {})", client.name(), path.shown());
                    }
                }
            }
            install::dedup_targets(found)
        }
    };
    if targets.iter().any(|(c, _)| *c == Client::ClaudeCode)
        && std::env::var_os("CLAUDE_CONFIG_DIR").is_some_and(|v| !v.is_empty())
    {
        eprintln!(
            "praetore-mcp: warning: CLAUDE_CONFIG_DIR is set and is ignored; for claude-code only ~/.claude.json and ./.mcp.json are read (whether Claude Code then keeps its servers elsewhere is not verified)"
        );
    }
    if targets.is_empty() {
        println!("praetore-mcp: no MCP client configuration found; nothing to do.");
        return Ok(0);
    }

    let wrap_target = if uninstall {
        None
    } else {
        let home = parsed.home()?;
        if !home.is_initialized() {
            if dry_run {
                eprintln!(
                    "praetore-mcp: note: {} is not initialized yet; run `{}` before installing",
                    home.root.shown(),
                    crate::commands::command("init", &home.root)
                );
            } else {
                return Err(format!(
                    "{} is not initialized; run `{}` first",
                    home.root.shown(),
                    crate::commands::command("init", &home.root)
                ));
            }
        }
        Some(WrapTarget {
            exe: install::running_exe()?,
            dir: home_str(&home)?,
            mode: parsed.mode()?,
        })
    };

    // The server of `--add` goes to one file: --config, or user scope.
    let add_path = parsed
        .value("--config")
        .map(PathBuf::from)
        .or(creatable.clone());
    let mut code = 0;
    let mut not_governed = 0usize;
    for (client, path) in targets {
        let missing = !path.exists() && creatable.as_ref() == Some(&path);
        let original = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(_) if missing => String::new(),
            Err(error) => {
                eprintln!("praetore-mcp: cannot read {}: {error}", path.shown());
                code = 1;
                continue;
            }
        };
        let parsed_doc = if missing {
            Ok(JsonValue::Object(Vec::new()))
        } else {
            JsonValue::parse(&original)
        };
        let mut doc = match parsed_doc {
            Ok(doc) => doc,
            Err(error) => {
                eprintln!(
                    "praetore-mcp: {} is not strict JSON ({error}); comments/trailing commas are not supported, file NOT modified",
                    path.shown()
                );
                code = 1;
                continue;
            }
        };
        let added = match &add {
            Some(server) if add_path.as_ref() == Some(&path) => {
                match install::add_server(&mut doc, client, server) {
                    Ok(change) => change,
                    Err(error) => {
                        eprintln!("praetore-mcp: {}: {error}; file NOT modified", path.shown());
                        code = 1;
                        continue;
                    }
                }
            }
            _ => None,
        };
        let mut changes = match &wrap_target {
            Some(target) => install::wrap_config(&mut doc, client, target),
            None => install::unwrap_config(&mut doc, client),
        };
        if let Some(added) = added {
            changes.insert(0, added);
        }
        if wrap_target.is_some()
            && client == Client::ClaudeCode
            && let Some(created) = install::ensure_servers_key(&mut doc, client)
        {
            changes.insert(0, created);
        }
        print!(
            "[{}] {}",
            client.name(),
            install::render_changes(&path, &changes)
        );
        if install::refuses_success(&changes) {
            code = 1;
        }
        if wrap_target.is_some() && client == Client::ClaudeCode {
            let local = install::local_scope_entries(&doc);
            print!("{}", install::render_local_scope(&local));
            not_governed += local.len();
        }
        if !changes.iter().any(install::Change::is_modification) {
            println!("  nothing to change");
            continue;
        }
        if dry_run {
            println!("  dry run: file not modified");
            continue;
        }
        if !confirm(&path, parsed.flag("--yes")) {
            code = 1;
            continue;
        }
        let updated = if client == Client::ClaudeCode {
            match install::render_member(&original, &doc, client.servers_key()) {
                Ok(text) => text,
                Err(error) => {
                    eprintln!("praetore-mcp: {}: {error}", path.shown());
                    code = 1;
                    continue;
                }
            }
        } else {
            install::render_document(&doc, &original)
        };
        if missing {
            match crate::fsutil::create_private(&path, &updated) {
                Ok(()) => println!("  created (0600)\n  restart {} to apply", client.name()),
                Err(error) => {
                    eprintln!("praetore-mcp: {error}");
                    code = 1;
                }
            }
            continue;
        }
        match crate::fsutil::write_with_backup(&path, &original, &updated) {
            Ok((real, backup)) => println!(
                "  updated{}; backup at {}\n  restart {} to apply",
                if real == path {
                    String::new()
                } else {
                    format!(" {} (symlink target)", real.shown())
                },
                backup.shown(),
                client.name()
            ),
            Err(error)
                if client == Client::ClaudeCode && error.contains(crate::fsutil::CHANGED) =>
            {
                eprintln!(
                    "praetore-mcp: {error}. Claude Code rewrites this file while it runs: quit Claude Code and run the command again."
                );
                code = 1;
            }
            Err(error) => {
                eprintln!("praetore-mcp: {error}");
                code = 1;
            }
        }
    }
    if not_governed > 0 {
        eprintln!(
            "praetore-mcp: WARNING: {not_governed} Claude Code local-scope server(s) listed above are NOT wrapped and are NOT governed by praetore-mcp. This version does not wrap local scope. To govern one, remove it (`claude mcp remove NAME --scope local`), add it again with `--scope user` or `--scope project`, and run install again."
        );
    }
    Ok(code)
}

fn home_str(home: &Home) -> Result<String, String> {
    home.root
        .to_str()
        .map(install::strip_verbatim_prefix)
        .ok_or_else(|| "home directory path is not UTF-8".to_owned())
}

/// `--project`, or the current directory, resolved.
fn project_dir(parsed: &Parsed) -> Result<PathBuf, String> {
    let project = match parsed.value("--project") {
        Some(path) => store::resolve_home(Some(Path::new(path)))?,
        None => {
            std::env::current_dir().map_err(|e| format!("cannot resolve current directory: {e}"))?
        }
    };
    Ok(project.canonicalize().unwrap_or(project))
}

fn cmd_hook(args: &[String]) -> Result<i32, String> {
    match args.split_first().map(|(sub, rest)| (sub.as_str(), rest)) {
        Some(("run", rest)) => {
            let parsed = parse(
                rest,
                &["--dir", "--mode"],
                &[crate::hook::ORIGINAL_DISABLE_ABSENT],
                false,
            )?;
            // A project's settings can set the environment.
            if parsed.value("--dir").is_none() || parsed.value("--mode").is_none() {
                return Err("hook run needs --dir and --mode".into());
            }
            Ok(crate::hook::run(&parsed.home()?, parsed.mode()?))
        }
        Some(("install", rest)) => {
            let parsed = parse(
                rest,
                &["--project", "--dir", "--mode"],
                &["--dry-run", "--yes"],
                false,
            )?;
            let home = parsed.home()?;
            if !home.is_initialized() {
                return Err(format!(
                    "{} is not initialized; run `{}` first",
                    home.root.shown(),
                    crate::commands::command("init", &home.root)
                ));
            }
            let mode = parsed.value("--mode").map(|_| parsed.mode()).transpose()?;
            let (exe, dir) = (install::running_exe()?, home_str(&home)?);
            edit_hook_settings(&parsed, |doc| {
                crate::hook::install_into(doc, exe, dir, mode).map(|_| ())
            })
        }
        Some(("uninstall", rest)) => {
            let parsed = parse(rest, &["--project"], &["--dry-run", "--yes"], false)?;
            edit_hook_settings(&parsed, |doc| {
                crate::hook::uninstall_from(doc);
                Ok(())
            })
        }
        _ => Err("hook needs install, uninstall or run (see hook --help)".into()),
    }
}

/// Shows and applies `edit` to the project's local settings file.
fn edit_hook_settings(
    parsed: &Parsed,
    edit: impl FnOnce(&mut JsonValue) -> Result<(), String>,
) -> Result<i32, String> {
    use crate::hook;
    let project = project_dir(parsed)?;
    if !project.is_dir() {
        return Err(format!("{} is not a directory", project.shown()));
    }
    let path = hook::local_settings_path(&project, store::user_home().as_deref());
    let refuse = |error: String| {
        eprintln!("praetore-mcp: {}: {error}; file NOT modified", path.shown());
        Ok(1)
    };
    let original = match fs::read_to_string(&path) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return refuse(format!("cannot read it: {error}")),
    };
    let before = match original.as_deref().map(JsonValue::parse) {
        None => JsonValue::Object(Vec::new()),
        Some(Ok(doc)) => doc,
        Some(Err(error)) => return refuse(format!("not strict JSON ({error})")),
    };
    let mut doc = before.clone();
    if let Err(error) = edit(&mut doc) {
        return refuse(error);
    }
    println!("[claude-code hook] {}", path.shown());
    if doc == before {
        println!("  nothing to change");
        return Ok(0);
    }
    for (sign, side) in [('-', &before), ('+', &doc)] {
        for line in hook::describe(side) {
            println!("  {sign} {line}");
        }
    }
    let text = original.as_deref().unwrap_or_default();
    let updated = match install::render_members(text, &doc, &hook::SETTINGS_KEYS) {
        Ok(updated) => updated,
        Err(error) => return refuse(error),
    };
    if parsed.flag("--dry-run") {
        println!("  dry run: file not modified");
        return Ok(0);
    }
    if !confirm(&path, parsed.flag("--yes")) {
        return Ok(1);
    }
    let written = match &original {
        Some(original) => crate::fsutil::write_with_backup(&path, original, &updated)
            .map(|(_, backup)| format!("updated; backup at {}", backup.shown())),
        None => path
            .parent()
            .map_or(Ok(()), fs::create_dir_all)
            .map_err(|e| format!("cannot create its directory: {e}"))
            .and_then(|()| crate::fsutil::create_private(&path, &updated))
            .map(|()| "created (0600)".to_owned()),
    };
    match written {
        Ok(done) => {
            println!(
                "  {done}\n  keep settings.local.json and its backups out of commits\n  restart Claude Code to apply"
            );
            Ok(0)
        }
        Err(error) => refuse(error),
    }
}

/// A strict JSON document, or `None` for a file that does not exist. An
/// unreadable or malformed file is a usage-level error (exit 2): doctor
/// cannot say what Claude Code runs without it.
fn read_json_file(path: &Path) -> Result<Option<JsonValue>, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("cannot read {}: {error}", path.shown())),
    };
    JsonValue::parse(&text)
        .map(Some)
        .map_err(|error| format!("{} is not strict JSON ({error})", path.shown()))
}

fn read_json_at(path: PathBuf) -> Result<Option<(PathBuf, JsonValue)>, String> {
    Ok(read_json_file(&path)?.map(|doc| (path, doc)))
}

fn cmd_doctor(args: &[String]) -> Result<i32, String> {
    use crate::doctor::{self, ClaudeCodeConfig};
    let parsed = parse(
        args,
        &[
            "--dir",
            "--client",
            "--project",
            "--claude-config",
            "--mode",
        ],
        &[],
        false,
    )?;
    if let Some(client) = parsed.value("--client")
        && Client::parse(client) != Some(Client::ClaudeCode)
    {
        return Err(format!(
            "doctor supports --client claude-code only in this version, got {client:?}"
        ));
    }
    let home = parsed.home()?;
    // Without --mode either mode is accepted and reported.
    let mode = match parsed.value("--mode") {
        None => None,
        Some(_) => Some(parsed.mode()?),
    };
    let policy = store::load_policy(&home)?;
    let project = project_dir(&parsed)?;
    let user_home = store::user_home();
    let claude_config = match parsed.value("--claude-config") {
        Some(path) => PathBuf::from(path),
        None => {
            if std::env::var_os("CLAUDE_CONFIG_DIR").is_some_and(|v| !v.is_empty()) {
                eprintln!(
                    "praetore-mcp: warning: CLAUDE_CONFIG_DIR is set and is not followed; pass --claude-config FILE to read the .claude.json Claude Code uses"
                );
            }
            user_home
                .as_ref()
                .map(|h| h.join(".claude.json"))
                .ok_or("cannot determine the home directory; pass --claude-config FILE")?
        }
    };
    let mut config = ClaudeCodeConfig {
        managed: None,
        user: read_json_at(claude_config)?,
        project_file: read_json_at(project.join(".mcp.json"))?,
        project: project.clone(),
        settings: Vec::new(),
    };
    let mut managed_settings = None;
    for path in doctor::managed_mcp_paths() {
        managed_settings = read_json_at(doctor::managed_settings_path(&path))?;
        if let Some(found) = read_json_at(path)? {
            config.managed = Some(found);
            break;
        }
    }
    for path in doctor::settings_paths(user_home.as_deref(), &project) {
        config.settings.extend(read_json_at(path)?);
    }

    let dir = home_str(&home)?;
    let mut targets: BTreeMap<String, ()> = policy
        .rules
        .iter()
        .filter_map(|rule| rule.target.clone())
        .map(|target| (target, ()))
        .collect();
    targets.extend(config.wrapped_for(&dir).into_iter().map(|name| (name, ())));
    // The hook's rules, unless an MCP server has that name too.
    let hook_rules = targets.contains_key(crate::hook::SERVER);
    if config.definitions(crate::hook::SERVER).is_empty() {
        targets.remove(crate::hook::SERVER);
    }
    let targets: std::collections::BTreeSet<String> = targets.into_keys().collect();

    println!(
        "doctor: client claude-code, home {} (mode {}), project {}",
        home.root.shown(),
        mode.map_or("any", Mode::as_str),
        project.shown()
    );
    let source = |file: &Option<(PathBuf, JsonValue)>| {
        file.as_ref()
            .map_or("none".to_owned(), |(path, _)| path.shown().to_string())
    };
    println!(
        "sources: managed {}, user and local {}, project {}, settings {}",
        source(&config.managed),
        source(&config.user),
        source(&config.project_file),
        if config.settings.is_empty() {
            "none".to_owned()
        } else {
            config
                .settings
                .iter()
                .map(|(path, _)| path.shown().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    let expected = doctor::Expected {
        exe: install::running_exe()?,
        dir,
        mode,
    };
    let commands = doctor::Commands {
        program: crate::commands::program(),
        dir_suffix: dir_suffix(&home),
        mode,
    };
    let reports = doctor::diagnose(&config, &targets, &expected, &commands);
    if reports.is_empty() {
        println!(
            "summary: 0 server(s): the policy has no rule with an MCP server as target and no entry is wrapped for this home"
        );
    } else {
        print!("{}", doctor::render(&reports, &config.enable_all_sources()));
    }
    let hook = doctor::diagnose_hook(
        &config.settings,
        managed_settings.as_ref(),
        &expected,
        hook_rules,
    );
    let install_hook = format!(
        "{} hook install --project {}{}{}",
        commands.program,
        crate::commands::dir(&project),
        commands.dir_suffix,
        mode.map_or(String::new(), |mode| format!(" --mode {}", mode.as_str()))
    );
    print!("{}", hook.render(&install_hook));
    let failed = hook.is_failure() || reports.iter().any(doctor::ServerReport::is_failure);
    Ok(i32::from(failed))
}

fn cmd_receipts(args: &[String]) -> Result<i32, String> {
    let parsed = parse(args, &["--dir", "--tail"], &[], false)?;
    let tail = match parsed.value("--tail") {
        None => 20,
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| format!("--tail must be a number, got {value:?}"))?,
    };
    let home = parsed.home()?;
    let lines = receipts::read_journal(&home)?;
    if lines.is_empty() {
        println!("no receipts yet");
        return Ok(0);
    }
    let status = crate::approvals::status_by_evidence(&home)?;
    print!("{}", receipts::render_table(&lines, tail, &status));
    Ok(0)
}

fn cmd_verify(args: &[String]) -> Result<i32, String> {
    let parsed = parse(
        args,
        &["--dir", "--expected-head", "--expected-approval-head"],
        &[],
        false,
    )?;
    let home = parsed.home()?;
    if !home.root.exists() {
        return Err(format!(
            "{} does not exist: this home is not initialized; run `{}`",
            home.root.shown(),
            crate::commands::command("init", &home.root)
        ));
    }
    crate::keypath::check_home_keys(&home)?;
    let report = receipts::verify_journal_with(
        &home,
        receipts::ExpectedHeads {
            receipts: parsed.value("--expected-head"),
            approvals: parsed.value("--expected-approval-head"),
        },
    )?;
    for failure in &report.failures {
        println!("{failure}");
    }
    let assurance = report.assurance();
    println!("{}", report.summary());
    for warning in &report.warnings {
        println!("{warning}");
    }
    println!(
        "checked: integrity hash, attester signature ({}), agent intent signature, authority signature against {} at decision time, praetore.mode binding, journal order (seq and hash link)",
        home.attester_pin().shown(),
        home.issuer_pins().shown()
    );
    match report.head {
        Some(head) => println!(
            "journal head: {} chained entries present, next seq {}, head {} ({} unchained lines); keep it outside this machine and pass it as --expected-head to detect entries removed at the end",
            report.chained, head.seq, head.prev, report.unchained
        ),
        None => println!(
            "journal head: none ({} chained, {} unchained entries)",
            report.chained, report.unchained
        ),
    }
    println!("observe receipts record a decision that was NOT enforced.");
    match report.approval_head {
        Some(head) => println!(
            "approval journal: {} decision(s), {} execution(s), head {head}; keep it outside this machine and pass it as --expected-approval-head to detect records removed at the end",
            report.approval_decisions, report.approval_executions
        ),
        None => println!("approval journal: none"),
    }
    println!(
        "approval checks: approver signature, binding to the held call, expiry, one use per approval (an approval whose execution and forwarded receipt are both cut from the end of the journals can run again; pass both saved heads to detect it). An observe REQUIRE_APPROVAL receipt means enforce would ask; it is not a hold."
    );
    match &assurance {
        receipts::Assurance::Anchored => println!(
            "anchored: both journals end exactly at the states given with --expected-head and --expected-approval-head."
        ),
        receipts::Assurance::Unanchored { missing } => {
            println!(
                "WARNING: NOT ANCHORED (exit {}). {} not given. Every check above reads only this home, and the keys that sign receipts and approvals are files in it: without a head kept outside this machine, verify cannot detect a journal rewritten with those keys, or entries removed at the end. This result is not a pass.",
                receipts::UNANCHORED_EXIT,
                missing.join(" and ")
            );
            println!(
                "to anchor: keep the two heads printed above somewhere this machine cannot write, and pass them next time as --expected-head HEX --expected-approval-head HEX (use `{}` for a journal that does not exist yet).",
                receipts::NO_JOURNAL
            );
        }
        receipts::Assurance::Failed => {}
    }
    Ok(assurance.exit_code())
}

fn cmd_dashboard(args: &[String]) -> Result<i32, String> {
    let parsed = parse(
        args,
        &[
            "--dir",
            "--port",
            "--expected-head",
            "--expected-approval-head",
        ],
        &[],
        false,
    )?;
    let port = match parsed.value("--port") {
        None => crate::dashboard::DEFAULT_PORT,
        Some(value) => value
            .parse::<u16>()
            .map_err(|_| format!("--port must be a number from 0 to 65535, got {value:?}"))?,
    };
    // The heads `verify` accepts, `none` included, and its usage error.
    let expected = receipts::ExpectedHeads {
        receipts: parsed.value("--expected-head"),
        approvals: parsed.value("--expected-approval-head"),
    };
    expected.check()?;
    let home = parsed.home()?;
    let listener = crate::dashboard::bind(port)?;
    let address = listener
        .local_addr()
        .map_err(|e| format!("cannot read the listening address: {e}"))?;
    println!("praetore-mcp dashboard (read-only): http://{address}/");
    println!("home: {}", home.root.shown());
    println!("listening on 127.0.0.1 only; stop with Ctrl-C");
    crate::dashboard::serve(&listener, &home, expected, None)?;
    Ok(0)
}

#[cfg(not(target_os = "macos"))]
fn cmd_service(_args: &[String]) -> Result<i32, String> {
    Err(
        "service is available on macOS only in this version; run the dashboard in a terminal"
            .into(),
    )
}

#[cfg(target_os = "macos")]
fn cmd_service(args: &[String]) -> Result<i32, String> {
    use crate::service::{
        self, Applied, Launchd, LoopbackPage, OnDisk, Page, ServiceSpec, SystemLaunchd,
    };
    let (action, rest) = match args.split_first() {
        Some((action, rest)) if ["install", "uninstall", "status"].contains(&action.as_str()) => {
            (action.as_str(), rest)
        }
        _ => return Err("service needs one of: install, uninstall, status".into()),
    };
    let parsed = parse(rest, &["--dir", "--port"], &["--dry-run", "--yes"], false)?;
    let user_home = store::user_home().ok_or("cannot determine the home directory of this user")?;
    let agents = user_home.join("Library").join("LaunchAgents");
    let file = service::plist_file(&agents);
    let launchd = SystemLaunchd::for_this_user();
    let dry_run = parsed.flag("--dry-run");

    if action == "uninstall" {
        let loaded = launchd.loaded()?;
        if !loaded && !file.exists() {
            println!("the dashboard service is not installed");
            return Ok(0);
        }
        println!(
            "would stop the dashboard service ({}) and remove {}",
            if loaded { "loaded" } else { "not loaded" },
            file.shown()
        );
        if dry_run {
            println!("dry run: nothing changed");
            return Ok(0);
        }
        if !confirm(&file, parsed.flag("--yes")) {
            return Ok(1);
        }
        service::uninstall(&agents, &launchd)?;
        println!("stopped and removed {}", file.shown());
        return Ok(0);
    }

    let home = parsed.home()?;
    if !home.is_initialized() {
        return Err(format!(
            "{} is not initialized; run `{}`",
            home.root.shown(),
            crate::commands::command("init", &home.root)
        ));
    }
    let port = match parsed.value("--port") {
        None => crate::dashboard::DEFAULT_PORT,
        Some(value) => value
            .parse::<u16>()
            .map_err(|_| format!("--port must be a number from 1 to 65535, got {value:?}"))?,
    };
    let root = home
        .root
        .canonicalize()
        .map_err(|e| format!("cannot resolve {}: {e}", home.root.shown()))?;
    let spec = ServiceSpec::new(
        Path::new(&install::running_exe()?),
        &root,
        port,
        &user_home
            .join("Library")
            .join("Logs")
            .join("praetore-mcp-dashboard.log"),
    )?;

    if action == "status" {
        let on_disk = service::on_disk(&agents, &spec)?;
        let loaded = launchd.loaded()?;
        println!(
            "{}: {}",
            file.shown(),
            match on_disk {
                OnDisk::Absent => "not installed",
                OnDisk::Current => "installed for this home, port and binary",
                OnDisk::Different => "installed for another home, port or binary",
            }
        );
        println!("launchd: {}", if loaded { "loaded" } else { "not loaded" });
        let answers = LoopbackPage.answers(port);
        println!(
            "{}: {}",
            spec.url(),
            if answers {
                "answers"
            } else {
                "does not answer"
            }
        );
        return Ok(if on_disk == OnDisk::Current && loaded && answers {
            0
        } else {
            1
        });
    }

    let planned = service::plan(&agents, &spec, &launchd, &LoopbackPage)?;
    if planned == Applied::Unchanged {
        println!(
            "the dashboard service is already installed and loaded: {}",
            spec.url()
        );
        return Ok(0);
    }
    println!(
        "{} {}",
        match planned {
            Applied::Installed => "would write",
            Applied::Replaced => "would stop the running service and replace",
            Applied::Started | Applied::Unchanged => "would start the service from",
        },
        file.shown()
    );
    println!("  runs: {}", spec.program_arguments().join(" "));
    println!("  log:  {}", spec.log());
    println!("  at every login, and after a crash, until `service uninstall`");
    println!(
        "  while installed, any local process can read the page at {}",
        spec.url()
    );
    if dry_run {
        println!("dry run: nothing changed");
        return Ok(0);
    }
    if !confirm(&file, parsed.flag("--yes")) {
        return Ok(1);
    }
    service::install(&agents, &spec, &launchd, &LoopbackPage)?;
    println!("the dashboard service is running: {}", spec.url());
    println!(
        "to remove it: {} service uninstall",
        crate::commands::program()
    );
    Ok(0)
}

fn cmd_report(args: &[String]) -> Result<i32, String> {
    use crate::report::{self, Selector};
    let parsed = parse(
        args,
        &[
            "--dir",
            "--session",
            "--expected-head",
            "--expected-approval-head",
        ],
        &["--last"],
        false,
    )?;
    let selector = match (parsed.value("--session"), parsed.flag("--last")) {
        (Some(_), true) => return Err("--session and --last cannot be used together".into()),
        (Some(id), false) if report::valid_session_id(id) => Selector::Session(id.to_owned()),
        (Some(id), false) => {
            return Err(format!(
                "--session must be the 8 lowercase hex characters at the end of the report file name, got {id:?}"
            ));
        }
        (None, _) => Selector::Last,
    };
    report::command(
        &parsed.home()?,
        &selector,
        receipts::ExpectedHeads {
            receipts: parsed.value("--expected-head"),
            approvals: parsed.value("--expected-approval-head"),
        },
    )
}

fn cmd_approvals(args: &[String]) -> Result<i32, String> {
    let parsed = parse(args, &["--dir"], &[], false)?;
    let home = parsed.home()?;
    let pending = crate::approvals::pending_decisions(&home, time::OffsetDateTime::now_utc())?;
    if pending.is_empty() {
        println!("no pending approvals");
        return Ok(0);
    }
    for (item, decision) in pending {
        println!("id         {}", item.approval_id);
        println!("server     {}", crate::proxy::display_safe(&item.server));
        println!("tool       {}", crate::proxy::display_safe(&item.tool));
        println!("expires    {}", expiry_line(&item.expiry));
        println!("arguments  {}", item.arguments_preview);
        match decision {
            crate::approvals::PendingDecision::Open(commands) => {
                println!("approve    {}", commands.approve);
                println!("reject     {}", commands.reject);
            }
            crate::approvals::PendingDecision::Expired => {
                println!("{}", crate::approvals::EXPIRED_PENDING);
            }
            crate::approvals::PendingDecision::Decided(outcome) => {
                println!(
                    "decided: {outcome} already; {}",
                    crate::approvals::DECIDED_PENDING
                );
            }
        }
        println!();
    }
    Ok(0)
}

/// An RFC 3339 expiry as `approvals` and `approve` print it: local time,
/// UTC and what is left (see [`crate::when`]).
#[expect(clippy::disallowed_methods, reason = "display only")]
fn expiry_line(expiry: &crate::approvals::Expiry) -> String {
    expiry
        .at()
        .map_or_else(|| expiry.text().to_owned(), crate::when::expiry_now)
}

fn cmd_decide(args: &[String], outcome: crate::approvals::HumanOutcome) -> Result<i32, String> {
    let (id, dir) = parse_decision_args(args)?;
    let home = store::resolve_home(dir.as_deref()).map(Home::new)?;
    if !home.is_initialized() {
        return Err(format!(
            "{} is not initialized; run `{}`",
            home.root.shown(),
            crate::commands::command("init", &home.root)
        ));
    }
    if outcome == crate::approvals::HumanOutcome::Approve && !interactive_terminal() {
        return Err(
            "`approve` needs an interactive terminal (stdin and stderr are not both terminals). Nothing was signed. This check is cooperative: a process that can open a terminal as this user can still approve, and it is not a guarantee that a person reviewed the call."
                .into(),
        );
    }
    let shown = if outcome == crate::approvals::HumanOutcome::Approve {
        Some(confirm_approval(&home, &id)?)
    } else {
        None
    };
    let decided = crate::approvals::decide(&home, &id, outcome, shown.as_ref())?;
    println!(
        "{} {} (approver {})",
        decided.outcome, decided.approval_id, decided.approver_key_id
    );
    println!(
        "server {} tool {} expires {}",
        crate::proxy::display_safe(&decided.server),
        crate::proxy::display_safe(&decided.tool),
        decided.expiry.text()
    );
    println!("expires    {}", expiry_line(&decided.expiry));
    if outcome == crate::approvals::HumanOutcome::Approve {
        println!("The agent can retry this exact call once before it expires.");
        #[expect(clippy::disallowed_methods, reason = "display only")]
        let before = decided.expiry.at().map_or_else(
            || decided.expiry.text().to_owned(),
            crate::when::clock_local,
        );
        println!("Now run the agent again before {before} so the call runs once.");
    } else {
        println!("The call will not be forwarded. A new attempt asks for approval again.");
    }
    Ok(0)
}

fn interactive_terminal() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

fn confirm_approval(home: &Home, id: &str) -> Result<crate::approvals::PendingCall, String> {
    let pending = crate::approvals::pending_call(home, id)?;
    // An expired call cannot be approved: say so before asking for the code.
    // `decide` checks again, in case it expires while the code is typed.
    if pending
        .expiry
        .is_expired_at(time::OffsetDateTime::now_utc())
    {
        return Err(crate::approvals::expired_message(
            id,
            &pending.expiry,
            crate::approvals::HumanOutcome::Approve,
        ));
    }
    let show = praetore_core::display::escape_for_display;
    eprintln!("server     {}", show(&pending.server));
    eprintln!("tool       {}", show(&pending.tool));
    eprintln!("expires    {}", expiry_line(&pending.expiry));
    eprintln!("arguments  {}", show(&pending.arguments_canonical));
    let code = confirmation_code();
    eprintln!("Type {code} to approve {id}.");
    eprintln!(
        "This asks for a person at the terminal. It is cooperative: a process that can act as this user can still approve."
    );
    eprint!("confirmation: ");
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|e| format!("cannot read confirmation: {e}"))?;
    if answer.trim() != code {
        return Err("confirmation did not match; nothing was signed".into());
    }
    Ok(pending)
}

fn confirmation_code() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut raw = [0u8; 6];
    OsRng.fill_bytes(&mut raw);
    raw.iter()
        .map(|byte| ALPHABET[(*byte as usize) % ALPHABET.len()] as char)
        .collect()
}

/// `<id>` plus optional `--dir DIR`, in either order.
fn parse_decision_args(args: &[String]) -> Result<(String, Option<PathBuf>), String> {
    let mut id = None;
    let mut dir = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--dir" => {
                let value = args.get(index + 1).ok_or("--dir needs a value")?.clone();
                if dir.replace(PathBuf::from(value)).is_some() {
                    return Err("--dir given twice".into());
                }
                index += 2;
            }
            "-h" | "--help" => return Err("pass --help before the approval id".into()),
            other if other.starts_with('-') => {
                return Err(format!("unexpected argument {other:?}"));
            }
            other => {
                if id.replace(other.to_owned()).is_some() {
                    return Err("approval id given twice".into());
                }
                index += 1;
            }
        }
    }
    let id = id.ok_or("approve/reject needs an approval id")?;
    Ok((id, dir))
}

/// Exclusive lock for policy read-modify-write (O_EXCL lock file, removed on
/// drop). Prevents lost updates between concurrent `policy` commands.
struct PolicyLock(PathBuf);

impl PolicyLock {
    fn acquire(home: &Home) -> Result<Self, String> {
        let path = home.root.join("policy.json.lock");
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(mut file) => {
                let _ = writeln!(file, "{}", std::process::id());
                Ok(Self(path))
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Err(format!(
                "another praetore-mcp policy command is running on this home (lock {}); if none is, remove that file",
                path.shown()
            )),
            Err(error) => Err(format!("cannot create lock {}: {error}", path.shown())),
        }
    }
}

impl Drop for PolicyLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn read_policy(home: &Home) -> Result<(String, praetore_core::Policy), String> {
    let path = home.policy();
    let text =
        fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.shown()))?;
    let policy = praetore_core::Policy::from_json(&text).map_err(|e| {
        format!(
            "{} is invalid ({e}); fix it (see `{}`) or restore a backup",
            path.shown(),
            crate::commands::command("policy check", &home.root)
        )
    })?;
    Ok((text, policy))
}

fn save_policy(home: &Home, original: &str, updated: &str) -> Result<(), String> {
    let (_, backup) = crate::fsutil::write_with_backup(&home.policy(), original, updated)?;
    let digest = praetore_core::Policy::from_json(updated)
        .and_then(|p| p.digest())
        .map_err(|e| format!("written policy failed to re-validate: {e}"))?;
    println!(
        "updated {} (digest {digest}); backup at {}",
        home.policy().shown(),
        backup.shown()
    );
    Ok(())
}

pub(crate) fn cmd_policy(args: &[String]) -> Result<i32, String> {
    use crate::policy::{self, ArgOperator, RuleSpec};
    let Some((sub, rest)) = args.split_first() else {
        return Err(format!("policy needs a subcommand\n\n{USAGE}"));
    };
    let code = match sub.as_str() {
        "list" => {
            let parsed = parse(rest, &["--dir"], &[], false)?;
            let (_, policy) = read_policy(&parsed.home()?)?;
            print!("{}", policy::render_list(&policy));
            0
        }
        "check" => {
            let parsed = parse(rest, &["--dir"], &[], false)?;
            let home = parsed.home()?;
            crate::keypath::check_home_keys(&home)?;
            let path = home.policy();
            let text = fs::read_to_string(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.shown()))?;
            match praetore_core::Policy::from_json(&text).and_then(|p| p.digest().map(|d| (p, d))) {
                Err(error) => {
                    println!("INVALID {}: {error}", path.shown());
                    if matches!(
                        error,
                        praetore_core::PraetoreError::PolicyFormatUnsupported { found: 1, .. }
                    ) {
                        println!(
                            "hint: policy format 1 was written before G7, and until it is migrated every tool call is refused. Add \"format_version\": 2 and \"action_classes\": {{\"{}\": \"Mission\"}}, or run `praetore policy classify --policy {}` to propose the table (see docs/policy-language.md); the digest changes, so receipts already written keep verifying only against the old document.",
                            crate::store::ACTION_TYPE,
                            path.shown()
                        );
                    }
                    1
                }
                Ok((parsed_policy, digest)) => {
                    let warnings = policy::lint(
                        &parsed_policy,
                        &crate::commands::program(),
                        &dir_suffix(&home),
                    );
                    for warning in &warnings {
                        println!("warning: {warning}");
                    }
                    let refusals = policy::enforce_refusals(&parsed_policy);
                    for refusal in &refusals {
                        println!("INVALID: {refusal}; enforce mode will not load this policy.");
                    }
                    // Build the same engine `wrap` builds, so key/pin/policy
                    // problems surface here instead of as refused calls.
                    // Observe still loads a refused condition (the check above
                    // is what fails the command). Enforce refuses it in Gate::load.
                    let engine = if home.is_initialized() {
                        crate::gate::Gate::load(&home, Mode::Observe).map(|_| ())
                    } else {
                        Err(format!("{} is not initialized", home.root.shown()))
                    };
                    match engine {
                        Ok(()) if refusals.is_empty() => {
                            println!(
                                "OK {} policy {} v{}: {} rule(s), digest {digest}, {} warning(s); HighAssurance engine starts",
                                path.shown(),
                                parsed_policy.id.shown(),
                                parsed_policy.version,
                                parsed_policy.rules.len(),
                                warnings.len()
                            );
                            0
                        }
                        Ok(()) => 1,
                        Err(error) => {
                            println!("INVALID engine: {error}");
                            1
                        }
                    }
                }
            }
        }
        "coverage" => {
            let parsed = parse(rest, &["--dir", "--server"], &[], true)?;
            let Some((command, command_args)) = parsed.rest.split_first() else {
                return Err("policy coverage needs `-- <command> [args...]`".into());
            };
            let server = parsed
                .value("--server")
                .map_or_else(|| default_server_name(command), str::to_owned);
            if !valid_server_name(&server) {
                return Err(format!(
                    "invalid server name {server:?} (1-128 printable characters, not starting with '-')"
                ));
            }
            let home = parsed.home()?;
            let (_, policy) = read_policy(&home)?;
            let tools = crate::coverage::list_tools(command, command_args)?;
            let report = policy::coverage(&policy, &server, &tools);
            print!(
                "{}",
                policy::render_coverage(
                    &policy,
                    &server,
                    &report,
                    &crate::commands::program(),
                    &dir_suffix(&home)
                )
            );
            // Read only: no restart reminder.
            return Ok(if report.iter().any(|item| item.only_allow_all) {
                1
            } else {
                0
            });
        }
        "suggest" => {
            let parsed = parse(rest, &["--dir", "--server"], &["--apply", "--yes"], true)?;
            let Some((command, command_args)) = parsed.rest.split_first() else {
                return Err("policy suggest needs `-- <command> [args...]`".into());
            };
            let server = parsed
                .value("--server")
                .map_or_else(|| default_server_name(command), str::to_owned);
            if !valid_server_name(&server) {
                return Err(format!(
                    "invalid server name {server:?} (1-128 printable characters, not starting with '-')"
                ));
            }
            let home = parsed.home()?;
            let tools = crate::coverage::list_tool_infos(command, command_args)?;
            let apply = parsed.flag("--apply");
            // Held from the read to the write, so the rules are computed
            // from the policy they are added to.
            let _lock = apply.then(|| PolicyLock::acquire(&home)).transpose()?;
            let (original, current) = read_policy(&home)?;
            let suggestions = crate::suggest::suggest(&current, &server, &tools)?;
            print!("{}", crate::suggest::render(&server, &suggestions));
            let rules = crate::suggest::rules(&suggestions);
            if !apply {
                if !rules.is_empty() {
                    println!(
                        "to add these {} rule(s): the same command with --apply",
                        rules.len()
                    );
                }
                // Read only: no restart reminder.
                return Ok(0);
            }
            if rules.is_empty() {
                println!("nothing to add");
                return Ok(0);
            }
            if !confirm(&home.policy(), parsed.flag("--yes")) {
                return Ok(1);
            }
            let count = rules.len();
            let updated = policy::add_rules(&current, rules)?;
            save_policy(&home, &original, &updated)?;
            println!("added {count} suggested rule(s)");
            0
        }
        "inspect-results" => {
            let parsed = parse(rest, &["--dir"], &[], false)?;
            let home = parsed.home()?;
            let _lock = PolicyLock::acquire(&home)?;
            let (original, current) = read_policy(&home)?;
            let missing: Vec<_> = policy::result_rules()
                .into_iter()
                .filter(|rule| !current.rules.iter().any(|r| r.id == rule.id))
                .collect();
            if missing.is_empty()
                && current
                    .action_classes
                    .contains_key(crate::store::RESULT_ACTION_TYPE)
            {
                println!("server responses are already inspected; nothing to add");
                return Ok(0);
            }
            let count = missing.len();
            let updated = policy::add_rules_with_results(&current, missing)?;
            save_policy(&home, &original, &updated)?;
            println!(
                "server responses are now inspected: added {count} rule(s) (allow-tool-results, detect-result-*)"
            );
            0
        }
        "remove" => {
            let parsed = parse(rest, &["--dir", "--id"], &[], false)?;
            let id = parsed.value("--id").ok_or("policy remove needs --id")?;
            let home = parsed.home()?;
            let _lock = PolicyLock::acquire(&home)?;
            let (original, current) = read_policy(&home)?;
            let updated = policy::remove_rule(&current, id)?;
            save_policy(&home, &original, &updated)?;
            println!("removed rule {id:?}");
            0
        }
        effect_name => {
            let Some(effect) = policy::parse_effect(effect_name) else {
                return Err(format!(
                    "unknown policy subcommand {effect_name:?} (list, check, coverage, suggest, inspect-results, deny, require-approval, allow, remove)"
                ));
            };
            let parsed = parse_multi(
                rest,
                &["--dir", "--id", "--server", "--tool"],
                &[
                    "--arg-exact",
                    "--arg-path-prefix",
                    "--arg-prefix",
                    "--detect",
                ],
                &["--any-tool", "--result"],
                false,
            )?;
            let mut conditions = Vec::new();
            let mut detect = Vec::new();
            for (flag, value) in &parsed.multi {
                if flag == "--detect" {
                    detect.push(crate::detect::Detector::parse(value).ok_or_else(|| {
                        format!(
                            "unknown detector {value:?} (known: {})",
                            crate::detect::Detector::names()
                        )
                    })?);
                    continue;
                }
                let operator = match flag.as_str() {
                    "--arg-exact" => ArgOperator::Exact,
                    "--arg-path-prefix" => ArgOperator::PathPrefix,
                    _ => ArgOperator::Prefix,
                };
                let mut condition = policy::parse_arg(value, operator)?;
                if let Some((given, resolved)) = policy::resolve_prefix(&mut condition) {
                    println!(
                        "note: path prefix {given:?} goes through a symlink and resolves to {resolved:?}; the rule is written with {resolved:?}, the spelling `wrap` compares arguments with"
                    );
                }
                conditions.push(condition);
            }
            let spec = RuleSpec {
                stage: if parsed.flag("--result") {
                    policy::Stage::Result
                } else {
                    policy::Stage::Call
                },
                id: parsed
                    .value("--id")
                    .ok_or("policy rules need --id")?
                    .to_owned(),
                server: parsed.value("--server").map(str::to_owned),
                tool: parsed.value("--tool").map(str::to_owned),
                args: conditions,
                detect,
                any_tool: parsed.flag("--any-tool"),
            };
            let rule = policy::build_rule(effect, &spec)?;
            let home = parsed.home()?;
            let _lock = PolicyLock::acquire(&home)?;
            let (original, current) = read_policy(&home)?;
            let updated = policy::add_rule(&current, rule)?;
            save_policy(&home, &original, &updated)?;
            println!("added {effect_name} rule {:?}", spec.id);
            if spec.stage == policy::Stage::Result
                && !current
                    .action_classes
                    .contains_key(crate::store::RESULT_ACTION_TYPE)
            {
                println!(
                    "server responses are now inspected: added allow-tool-results and the detect-result-* rules"
                );
            }
            if let Ok(saved) = praetore_core::Policy::from_json(&updated) {
                let rule_tag = format!("rule {:?}:", spec.id);
                let program = crate::commands::program();
                let dir = dir_suffix(&home);
                for warning in policy::lint(&saved, &program, &dir) {
                    if warning.starts_with(&rule_tag) {
                        println!("warning: {warning}");
                    }
                }
                if let Some(warning) = policy::allow_all_warning(&saved, &program, &dir) {
                    println!("warning: {warning}");
                }
            }
            0
        }
    };
    println!("{}", policy::RESTART_REMINDER);
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every help text that lists what observe still refuses names a call
    /// whose receipt cannot be written: observe does not run what it cannot
    /// record (CHANGELOG, Breaking). Only reads the constants.
    #[test]
    fn the_help_lists_an_unrecordable_call_among_what_observe_refuses() {
        let words = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
        for (name, text, phrase) in [
            (
                "USAGE",
                USAGE,
                "it still refuses unclassified calls, calls whose receipt cannot be written,",
            ),
            (
                "INIT_HELP",
                INIT_HELP,
                "a tools/call whose receipt cannot be written (or that cannot be evaluated): what it cannot record, it does not run.",
            ),
            (
                "WRAP_HELP",
                WRAP_HELP,
                "unclassified calls, calls whose receipt cannot be written and client lines that cannot be checked are still refused",
            ),
        ] {
            assert!(words(text).contains(phrase), "{name}: {}", words(text));
        }
    }
}
