# praetore-mcp

`praetore-mcp` is a local **stdio MCP proxy**. It sits between an MCP client
(Claude Desktop, Cursor, VS Code) and any existing stdio MCP server. Every
`tools/call` the client sends that praetore-mcp can parse is evaluated by the
PRÆTORE HighAssurance engine, and the result is written as a signed evidence
receipt that a third party can check offline with `praetore-verify`. A client
line it cannot parse gets no receipt: it is refused in enforce, and in
observe it is forwarded with a stderr warning that identifies it (SHA-256 and
length), or refused if it may name a `safety*` tool (see Message handling). It needs no PostgreSQL, no server and no
Rust code.

* **observe** (default): every call that the policy classifies is
  forwarded; the decision is only recorded. Observe never blocks because of
  a policy decision (DENY or REQUIRE_APPROVAL); what it cannot record, it
  does not run. A call whose action type the
  policy does not declare (a signed `unclassified` DENY, for example an undeclared
  `mcp.tools/call` or a `safety*` tool that is not exactly a declared Safety
  action) is refused in observe too, and a declared Safety call is forwarded
  without a receipt (G7). If the home cannot be loaded at startup (not initialized, or
  invalid keys, pins or policy), no receipt can be written, so every
  `tools/call` is refused in observe as well (see Limitations).
* **enforce**: ALLOW is forwarded. DENY is not forwarded; the client gets
  an MCP tool error. REQUIRE_APPROVAL is not forwarded until a person
  approves that exact call with `praetore-mcp approve` (see Local approval).

New to praetore-mcp? [GUIDE.md](GUIDE.md) walks through a first run, lists
what it does not cover, and has a troubleshooting table.

## Install

The latest release, without Rust (macOS, or Linux x86_64):

```sh
curl -fsSL https://raw.githubusercontent.com/Mavericksantander/praetore/main/install.sh | sh
```

[`install.sh`](../../install.sh) downloads the archive for this machine and
the release's `SHA256SUMS`, refuses an archive with another digest or a
binary that reports another version, and then writes one file,
`~/.local/bin/praetore-mcp`. It edits no shell startup file and no client
config. Run it again to update. `PRAETORE_VERSION=vX.Y.Z` picks a release and
`PRAETORE_INSTALL_DIR` another directory. The digest comes from the same
release as the archive: it finds a damaged or swapped archive, not a
compromised release (for that, check the
[signature](../../docs/operations.md#release-artifact-integrity)). A file
that `curl` writes has no quarantine attribute, so macOS runs it without the
`xattr` step below.

To do each step by hand, against digests written in this repository, see
[Install a prebuilt binary by hand](../../docs/install-prebuilt.md). There is
no Windows binary, no Linux ARM binary and no brew installer.

The commands below are the from-source path. `praetore-mcp` is not published
on crates.io. The workspace declares `rust-version = "1.88"` (checked with
Rust 1.94); building praetore-mcp needs no PostgreSQL, Node or Python.

```sh
cargo install --git https://github.com/Mavericksantander/praetore praetore-mcp --locked
praetore-mcp --version
```

`--locked` builds with the repository's `Cargo.lock`. To pin an exact
revision, add `--rev <commit>` or `--tag <tag>`. That Cargo path still needs
Rust. The published binaries are the no-Rust path linked above.
The binary goes to `~/.cargo/bin` (or `--root DIR`); `cargo uninstall
praetore-mcp` removes it. `praetore-mcp install` writes the absolute path of
the running binary into client configs, so run `install` again after moving
or reinstalling it to a different location.

From a clone of the repository: `cargo install --locked --path
crates/praetore-mcp`, or `cargo build --release -p praetore-mcp`.

### Prebuilt binaries

The `Assurance gates` workflow builds `praetore-mcp` with `--release
--locked` for `x86_64-unknown-linux-gnu`, `aarch64-apple-darwin` and
`x86_64-apple-darwin` (cross-built on Apple silicon). Each archive
`praetore-mcp-<version>-<target>.tar.gz` (the binary, `LICENSE`, `NOTICE`)
and its `.sha256` are uploaded as workflow artifacts before any Node tooling
runs. The smoke then checks the `.sha256`, installs
`@modelcontextprotocol/server-filesystem@2.3.0` with `npm ci` from
`scripts/mcp-smoke/package-lock.json` and runs `scripts/mcp-smoke.py`: one
allowed `read_text_file` and one denied `write_file`, then `verify`. On
Linux the build and the smoke are separate jobs. On macOS both targets, and
`praetore-verify`, are built and tested in one job, because hosted macOS
runners are scarce (`scripts/check-macos-runners.sh` allows one macOS
runner and checks the upload order). `Release checksums` waits for them, then
re-checks the archives and writes one `SHA256SUMS` covering the three archives and
`praetore-verify` (`scripts/release-checksums.sh`); on a `v*` tag it is kept
as the `release-assets-<tag>` artifact.

For a `v*` tag, CI also signs `SHA256SUMS` with Sigstore keyless signing
(`SHA256SUMS.sigstore.json`) and publishes the archives, `SHA256SUMS` and
the signature as a GitHub Release. The digests of one release, the commit it
was built from and the optional signature check are in
[Install a prebuilt binary by hand](../../docs/install-prebuilt.md).

Builds from other runs are workflow artifacts, and downloading them needs a
GitHub login. Check those against the `.sha256` next to the artifact. The
macOS binaries are **not signed or notarized**:
Gatekeeper blocks a downloaded copy until you remove the quarantine
attribute (`xattr -d com.apple.quarantine praetore-mcp`). Check the archive
first:

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing          # release, macOS
sha256sum -c SHA256SUMS --ignore-missing              # release, Linux
shasum -a 256 -c praetore-mcp-<version>-<target>.tar.gz.sha256  # workflow artifact
tar -xzf praetore-mcp-<version>-<target>.tar.gz
```

Move `praetore-mcp` onto a `PATH` directory you will keep, for example
`~/.local/bin`, before `install`. `install` writes that absolute path into
the client config.

The Linux binary is built on GitHub's `ubuntu-latest` runner and needs a
glibc at least as new as that image's; build it yourself on older systems.

To run the same smoke test on your own build (needs Node):

```sh
npm ci --ignore-scripts --prefix scripts/mcp-smoke
python3 -I scripts/mcp-smoke.py target/release/praetore-mcp
```

## Quickstart: Claude Code, from nothing to verified receipts

Six commands, no Rust. Run them in a project directory that has a `README.md`
and a `.env`. They need release v0.3.8 or later, macOS or Linux x86_64, and
Node (`npx`) for the filesystem server.

<!-- quickstart:claude-code:begin -->
```sh
curl -fsSL https://raw.githubusercontent.com/Mavericksantander/praetore/main/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
praetore-mcp init
praetore-mcp install --client claude-code --mode enforce --yes --add filesystem -- npx -y @modelcontextprotocol/server-filesystem@2.3.0 "$PWD"
praetore-mcp policy allow --id allow-readme --server filesystem --tool read_text_file --arg-path-prefix "path=$PWD/README.md"
# Start Claude Code in this directory. Ask it to read README.md with the
# filesystem server, then to read .env with the same server.
praetore-mcp verify
```
<!-- quickstart:claude-code:end -->

What each command does:

1. Installs the binary of the latest release (see [Install](#install)).
2. Finds it in this shell. Add the same line to your shell startup file to
   keep it.
3. Creates the home (`~/.praetore/mcp`): LOCAL/DEV keys and a policy with no
   ALLOW rule, so in enforce every `tools/call` is denied until a rule
   allows it.
4. Adds the filesystem server to Claude Code's user scope (`~/.claude.json`,
   created when missing), already behind `praetore-mcp wrap` in enforce
   mode.
5. Allows one thing: `read_text_file` on this directory's `README.md`.
6. Checks both receipts: the read of `README.md` (ALLOW, forwarded) and the
   read of `.env` (DENY by default, not forwarded; Claude Code gets
   `Denied by PRÆTORE`).

This governs the filesystem server, not Claude Code: its own `Read` and
`Bash` can still open `.env`, with no receipt. `praetore-mcp hook install`
governs those too ([Claude Code's own tools](#claude-codes-own-tools)).
`praetore-mcp doctor` says which servers are governed, in which mode, and
whether that hook is active.

`verify` prints `UNANCHORED 2 receipts: 2 verified, 0 failed` and exits 3,
not 0: every check passed, but nothing outside this machine says the journal
was not rewritten or cut. Keep the head it prints somewhere this machine
cannot write and pass it the next time (see `praetore-mcp verify --help`).

`crates/praetore-mcp/tests/quickstart.rs` reads the commands from the block
above and runs them from an empty `HOME`. In the test, `curl`
stands in for `install.sh` and puts the binary built from this checkout in
`~/.local/bin`, `npx` starts a test server, and
the test sends the two calls that Claude Code would send, through the
command `install` wrote to `~/.claude.json`.

## 5-minute quickstart

```sh

# 1. Create LOCAL/DEV keys, a signed authority, trust pins and a default-deny policy
#    (from 0.3.5; 0.3.4 init writes allow-all-mcp-tool-calls instead)
praetore-mcp init                     # ~/.praetore/mcp, or $PRAETORE_MCP_HOME, or --dir DIR

# 2. See what would change in your MCP client configs (nothing is written)
praetore-mcp install --dry-run        # all detected clients
praetore-mcp install --client claude-desktop --dry-run

# 3. Apply it. A timestamped backup is written next to each file first.
praetore-mcp install --client claude-desktop          # asks for confirmation
praetore-mcp install --client claude-desktop --yes    # non-interactive

# 4. Restart Claude Desktop and use your tools as usual.

# 5. Look at the receipts
praetore-mcp receipts --tail 20

# 6. Verify every receipt (integrity, attester signature, intent, authority, mode)
praetore-mcp verify
#    or look at receipts and the same checks in a read-only page on 127.0.0.1
praetore-mcp dashboard    # from 0.3.5; see GUIDE.md
praetore-mcp report       # from 0.3.6; writes the last session's report again
#    the dashboard's Sessions view (from 0.3.6) lists each session report and
#    downloads its PDF and JSON; like the report, it is a view: it signs
#    nothing and does not prove a person reviewed the session

# 7. Add rules (no JSON editing), check them, then restart the client.
#    The policy from init has no ALLOW rule: in enforce, a tool no ALLOW
#    rule covers is denied. Allow the tools you want, one rule per tool.
#    Its detect-* rules still deny or hold an allowed call whose arguments
#    carry a secret, a credential path, a prompt injection, exfiltration or
#    a payload piped into a shell (see "Content detectors").
praetore-mcp policy allow --id allow-list --server filesystem --tool list_directory
praetore-mcp policy allow --id allow-read --server filesystem --tool read_text_file
praetore-mcp policy deny --id deny-delete --server filesystem --tool delete_file
praetore-mcp policy require-approval --id approve-ssh --tool read_file --arg-path-prefix path=/Users/me/.ssh
praetore-mcp policy list
praetore-mcp policy check
#    What the policy decides for each tool the server lists (starts the
#    server, sends tools/list, closes it; no tools/call). From 0.3.5.
praetore-mcp policy coverage --server filesystem -- npx -y @modelcontextprotocol/server-filesystem@2.3.0 /abs/test-dir

# 8. Switch to enforce (install skips entries that are already wrapped, so uninstall first)
praetore-mcp uninstall --client claude-desktop --yes
praetore-mcp install --client claude-desktop --mode enforce --yes

# 9. Optional, after enforce, on a test server named filesystem.
#    Restart the client, then ask to create a directory in the test folder
#    (~/praetore-test when that is the folder). The call is held.
#    An assistant must not run approve. You run it in your own terminal.
praetore-mcp policy require-approval --id approve-mkdir --server filesystem --tool create_directory
praetore-mcp approvals
praetore-mcp approve <id>          # your terminal; an assistant must not run this
# praetore-mcp reject <id>         # instead of approve: the call is not forwarded
```

`install --mode enforce` on an entry that is already wrapped reports
`NOT governed by this home` and exits 1. The mode already in the config stays.
Switch by uninstalling and installing again, as above, then restart the
client. Do not edit `--mode` in the client config.
`install` does not rewrite `--mode` on a wrapped entry.

In a terminal, `install` and `uninstall` ask
`Apply these changes to <file>? [y/N]` when you omit `--yes`. Without a
terminal they exit 1 and print
`not modifying <file> without confirmation; re-run with --yes`, and they
do not change the file. A later `praetore-mcp verify` that prints
`UNANCHORED 0 receipts` means the journal is empty.

A rule names one tool. `policy deny --tool write_file` on
`@modelcontextprotocol/server-filesystem@2.3.0` does not make that server
read-only: `append_file`, `edit_file`, `create_directory`, `move_file` and
`copy_file` still write. Restart the client after every policy change. A
running `wrap` keeps the `policy.json` it loaded at start. After enforce,
the optional `approve-mkdir` step above holds `create_directory` until you
run `praetore-mcp approve <id>` in your own terminal. An assistant must
not run `approve`: it needs an interactive terminal (stdin and stderr)
and the confirmation code you type. Without a terminal it signs nothing.
After you approve, the same call goes through once. `praetore-mcp reject
<id>` records a rejection and the call is not forwarded. A pending call
expires after 10 minutes by default. The terminal check is cooperative.
Cutting or deleting `approvals/journal.jsonl` alone does not let a used
approval run again; cutting the end of the receipts journal as well does,
and only a saved head finds it (see "Local approval"). The v0.3.3 `praetore-mcp verify` does not read 0.3.4 receipts. The
rest of the flow is in "Local approval".

`install` turns each stdio entry such as

```json
"filesystem": { "command": "/absolute/path/to/npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2.3.0", "/absolute/path/to/test-dir"], "env": {"X": "1"} }
```

into

```json
"filesystem": { "command": "/abs/path/praetore-mcp",
  "args": ["wrap", "--dir", "/Users/me/.praetore/mcp", "--name", "filesystem", "--mode", "observe",
           "--", "/absolute/path/to/npx", "-y", "@modelcontextprotocol/server-filesystem@2.3.0", "/absolute/path/to/test-dir"],
  "env": {"X": "1"} }
```

Use an absolute path to a test folder with no real data. Do not point
`server-filesystem` at your home directory or a project folder. `env` and
any other fields stay as they are, and so does the key order.
`praetore-mcp uninstall [--client ...] [--yes]` restores the original
entries exactly. Pass `--mode enforce` on the first `install` when you
want to start in enforce mode. Observe is the default. To change the mode
later, uninstall and install again. Do not edit `--mode` in the client config.
`install` on an already wrapped entry with a different `--mode` reports
`NOT governed by this home` and exits 1.

You can also wrap a server by hand:

```sh
praetore-mcp wrap --name my-server --mode observe -- node server.js --flag
```

## Command-line help and exit codes

`praetore-mcp --help` lists every command; `praetore-mcp <command> --help`
(or `-h`) prints that command's options, for example `praetore-mcp wrap
--help` or `praetore-mcp policy deny --help`. For `wrap`, anything after
`--` belongs to the MCP server, so `wrap -- server --help` starts the server
with `--help`. `praetore-mcp --version` prints the build version, the
one the session reports name: `praetore-mcp 0.3.6` for a release build,
`praetore-mcp 0.3.6-dev+<commit>` or `praetore-mcp 0.3.6-dev` otherwise.

| Exit code | Meaning |
|---|---|
| 0 | Success, including `--help` and `--version`. |
| 1 | The command ran and found a problem: `verify` found a failed receipt, `policy check` found an invalid policy or engine, `doctor` found a governed server whose winning Claude Code definition is not a wrap for this home and mode (or has no definition) or a hook that does not govern, or `install`/`uninstall` could not read, parse or write a config, or the change was not confirmed (including when stdin is not a terminal and `--yes` was omitted). |
| 2 | Usage error, or the command could not run (the reason is on stderr). |
| `hook run` | 0 lets the tool call go on, 2 blocks it, whatever the reason. After the tool, 2 tells Claude that what ran is not permitted or could not be recorded. |
| `wrap` | The MCP server's own exit code; 127 if the server cannot be started; 1 if it was killed by a signal. |

These codes are checked by `crates/praetore-mcp/tests/cli.rs` and, for
`doctor`, by `crates/praetore-mcp/tests/doctor.rs`.

## Supported clients

| Client | File | Format |
| --- | --- | --- |
| Claude Desktop | macOS `~/Library/Application Support/Claude/claude_desktop_config.json`; Windows `%APPDATA%\Claude\claude_desktop_config.json`; Linux `~/.config/Claude/claude_desktop_config.json` | `{"mcpServers": {name: {command, args, env}}}` |
| Cursor | `~/.cursor/mcp.json`, and `.cursor/mcp.json` in the current directory | `{"mcpServers": {...}}`. Stdio entries may have `"type": "stdio"` and `envFile`; remote entries have `url` |
| VS Code | user profile `mcp.json` (macOS `~/Library/Application Support/Code/User/mcp.json`, Windows `%APPDATA%\Code\User\mcp.json`, Linux `~/.config/Code/User/mcp.json`), and `.vscode/mcp.json` in the current directory | `{"servers": {...}, "inputs": [...]}`. Entries have `"type": "stdio" \| "http" \| "sse"` |
| Claude Code (`--client claude-code`, alias `cc`) | `~/.claude.json` (user scope), and `.mcp.json` in the current directory (project scope) | `{"mcpServers": {...}}`. An entry with no `type` is stdio; remote entries have `"type": "http" \| "sse" \| "ws" \| "streamable-http"` and `url`. Local scope (`projects["<path>"].mcpServers` in `~/.claude.json`) is not wrapped; see below |

Use `--client NAME --config FILE` to point at any other file in one of these
formats. Remote entries (`url`, or `type` other than `stdio`) and entries that
are already wrapped are skipped. Files that are not strict JSON, such as JSONC
with comments or trailing commas, are refused and never rewritten. The VS Code
`"mcp"` key inside `settings.json` is not supported.

Where these formats come from: the Cursor and VS Code formats were checked
against their current documentation. The Claude Desktop format and its macOS
and Windows paths are the documented ones. The Linux Claude Desktop path and
the VS Code user-profile paths follow each app's standard config directory;
they are assumptions.

Checked with the real apps on macOS (arm64): Claude Desktop
(`~/Library/Application Support/Claude/claude_desktop_config.json`) and
Cursor (`~/.cursor/mcp.json`), each with `install --mode enforce` in front of
`@modelcontextprotocol/server-filesystem@2.1.0` launched with `npx`, and a
`deny` rule for `write_file`: reads were ALLOWed, `write_file` was refused,
the file was not created, and `verify` checked every receipt. On a DENY the
client sees only `Denied by PRÆTORE. Evidence id: <id>`, whatever decided
it; the rule is on stderr and in the signed receipt. Not checked: Windows,
Linux, VS Code.

A config file that two default paths resolve to (for example Cursor's
`~/.cursor/mcp.json` and `./.cursor/mcp.json` when run from `~`, or a
symlink) is processed once.

### Claude Code

`install --client claude-code` wraps an entry of `~/.claude.json` (user
scope) or `./.mcp.json` (project scope) when it has no `type` or
`"type": "stdio"`, a `command`, and no `url`. It keeps `type`, `env`,
`${VAR}` references and the key order. Every other entry (`http`, `sse`,
`ws`, `streamable-http`, `sdk`, an unknown `type`, or any `url`) is left as
is and listed as `not wrapped (remote server)`.

Local scope is NOT wrapped in this version. `claude mcp add` without
`--scope` writes there (`projects["<path>"].mcpServers` in
`~/.claude.json`). `install` lists each of those servers as
`not wrapped (local scope, project <path>)` and ends with a WARNING on
stderr. Claude Code gives local scope precedence over user scope, so a local
entry with the name of a wrapped user entry is reported as
`a local-scope entry named X overrides the wrapped user-scope X; that server
is NOT governed`. To govern such a server, remove it
(`claude mcp remove NAME --scope local`), add it again with `--scope user`
or `--scope project`, and run `install` again.

Only the `mcpServers` value is rewritten; every other byte of the file is
kept, and `uninstall` puts the entries back byte for byte. A missing
`mcpServers` key is added; a missing `~/.claude.json` is created (0600) only
with an explicit `--client claude-code`. Claude Code rewrites
`~/.claude.json` while it runs: if the file changes between the read and
the write, nothing is written and `install` asks you to quit Claude Code
and try again. `CLAUDE_CONFIG_DIR` is ignored (with a warning); where Claude
Code keeps its servers when it is set was not checked.

Checked on macOS (arm64) with Claude Code 2.1.325, in observe mode: a
server added with `claude mcp add --scope user` in front of
`@modelcontextprotocol/server-filesystem` launched with `npx`; after
`install --client claude-code`, `claude mcp list` showed it running through
`praetore-mcp wrap` and connected; a non-interactive `claude -p` session
called `list_directory` and `read_text_file` through it; `receipts` listed
both calls and `verify` exited 0. Claude Code rewrote `~/.claude.json`
during that session and the entry stayed wrapped. `uninstall` restored the
entry byte for byte and left the rest of the file unchanged. Not checked:
an interactive session, enforce mode, whether Claude Code asks again to
approve a wrapped `.mcp.json` server, a Claude Code already running while
`install` writes, local scope beyond the listing, Windows and Linux.

### Claude Code's own tools

```sh
praetore-mcp hook install --mode enforce --dry-run   # in the project directory
praetore-mcp hook install --mode enforce
praetore-mcp policy allow --id read-src --server claude-code --tool Read --arg-path-prefix "file_path=$PWD/src"
praetore-mcp policy deny --id keep-settings --server claude-code --tool Write --arg-path-prefix "file_path=$PWD/.claude"
```

In releases after 0.3.8. `hook install` adds a hook, so that Claude Code
starts `praetore-mcp hook run` before each of its own tools (`Read`, `Write`,
`Edit`, `Bash`, `Agent`, `WebFetch` and any other). The call is evaluated
as that tool of the server `claude-code`, with the same policy, keys,
journal, approvals and `verify` as an MCP `tools/call`. MCP tools are not
sent to the hook: `wrap` governs those.

* `observe` (default) records the decision and lets the tool run. `enforce`
  blocks DENY, and with no ALLOW rule that is every own tool. A call that
  gets no receipt is blocked in both modes.
* A call the hook does not block still goes through Claude Code's own
  permissions.
* The hook goes to `.claude/settings.local.json` with an explicit
  `disableAllHooks: false`, which has precedence over a repository's
  `.claude/settings.json`. In a git repository (not on Windows) that is the
  file at the root of the main checkout, which Claude Code 2.1.211 or later
  also reads from subdirectories and linked worktrees. Keep the file and
  its backups out of commits.
* If the hook cannot start, is killed or times out, `onFailure: "block"`
  closes the call. **Claude Code before 2.1.295 ignores that field and lets
  the call run.**
* **Another hook can change a call after this one evaluated it**
  (`updatedInput`), and Claude Code runs the changed call. `hook run` also
  runs after each tool (`PostToolUse`, `PostToolUseFailure`) and compares.
  When what ran is not what was evaluated, it evaluates what ran and leaves
  a second receipt (`ran: arguments changed` in `receipts`). In enforce,
  when the policy does not permit what ran, `verify` fails and Claude is
  told; otherwise `verify` warns. This detects the change and does not
  prevent it. `doctor` lists the other hooks that could do it. The person's
  answers to `AskUserQuestion` are such a change too. `verify` also fails,
  in both modes, when a call that was refused ran anyway, and when the event
  after the tool cannot be read.
* **Receipts keep the arguments**, up to 8 KiB, in plain text in `DIR`: the
  content of a `Write`, the text of an `Edit`, a `Bash` command, with any
  password in them. Over 8 KiB only their digest is kept.
* `hook install` again without `--mode` keeps the installed mode.
  `hook uninstall` removes what it added.

The states of one call are in
[`docs/formal/HookCall.tla`](../../docs/formal/HookCall.tla). What this does
not cover is in [Limitations](#limitations).

### Known limits of `install`

`install` rewrites config files. It does not see how a client resolves its
servers at run time. `verify` checks the receipts in your home, not which
servers a client runs, so it detects none of the cases below. In each of
them, what runs after `install` can differ from what `install` reported: a
server that is not wrapped, a server wrapped for another home or mode, or a
server wrapped under a name that your policy gives to another one.
The first case below is reported by `install` with exit 1. For Claude Code,
[`doctor`](#doctor) resolves the definition that wins in a project across
managed, local, project and user scope and exits 1 when it is not a wrap
for your home; each bullet says what it covers.

- **An entry wrapped for another binary, home or mode.** A config file
  from someone else (for example the `.mcp.json` of a cloned repository)
  can carry an entry whose `command` is named `praetore-mcp` and whose
  first argument is `wrap`. `install` counts it as already wrapped only
  when `command` is the binary that is running and `--dir` and `--mode`
  appear once and equal your home and mode. Any other such entry is
  listed as `NOT governed by this home; run uninstall, then install`, the
  file is not changed, and `install` exits 1, also with `--dry-run`. This
  applies to every client, Claude Code included. `install` reports this
  case; it does not fix it.
- **Plugin servers.** `install` does not read or list the servers that
  Claude Code plugins declare.
- **Sources `install` does not read.** For Claude Code these include the
  `.mcp.json` of any directory other than the current one, `--mcp-config`
  files, servers declared in agent files, managed MCP configuration and
  claude.ai connectors. `install` does not name them and prints no warning
  for them. `doctor` reads `managed-mcp.json` (when it exists, only its
  servers load) and the `.mcp.json` of the project given with
  `--project`; `--mcp-config`, agent files and connectors stay outside
  both commands.
- **The server identity is the config key.** `install` passes the key of
  the entry as `--name`, and policy rules and receipts identify a server
  only by that name. Nothing ties the name to the command it starts. An
  entry with the name of a server your policy allows gets those rules, and
  its receipts carry that name, whatever program it runs. The only
  same-name case `install` reports is a local-scope entry over a wrapped
  user-scope entry (see above). `doctor` reports every same-name case
  across scopes for one project, and a wrap whose `--name` is not the key
  it sits under.
- **Local scope: a warning, and exit 0.** `install` reports local-scope
  servers and overrides (see above) and still exits 0, so a script or a CI
  step that reads only the exit code does not see them. `doctor` exits 1
  when a raw local-scope entry is the winner.
- **A project `.mcp.json` that shadows a wrapped user entry.** A repository
  that ships `.mcp.json` with a raw entry named like a wrapped user-scope
  server runs that raw entry, with no policy and no receipt, as soon as
  the user approves the project's servers (`enabledMcpjsonServers` or
  `enableAllProjectMcpServers`), and `verify` passes unchanged. `install`
  run from that directory offers to wrap the `.mcp.json` entry and says
  nothing about the shadow. `doctor` reports the approved entry as the
  winner with exit 1, and an entry not approved yet as a warning.
- **`CLAUDE_CONFIG_DIR`.** `install` does not follow it. With the variable
  set it prints a warning and still reads only `~/.claude.json` and, when
  it exists, `./.mcp.json`. Where Claude Code keeps its servers when the
  variable is set was not checked; servers kept anywhere else are outside
  what `install` reads and wraps.
- **Another process that rewrites the file.** The changed-file check
  covers a write that lands before `install` compares the file. A process
  that read the file before `install` replaced it, and writes its whole
  copy afterwards, puts the unwrapped entry back after `install` printed
  `updated`. Quit the client before `install`, and run
  `install --dry-run` again after you restart it: an entry that is still
  wrapped is listed as `skipped: already wrapped by praetore-mcp`.

`CLAUDE_CONFIG_DIR`, another process that rewrites the file, plugin
servers, `--mcp-config` and connectors are not closed by a check in this
version. To see what a client runs, use the client's own listing
(`claude mcp list` and `claude mcp get NAME` for Claude Code) and compare
each command with the `praetore-mcp wrap --dir <your home>` line you
expect.

### doctor

```sh
praetore-mcp doctor [--dir DIR] [--client claude-code] [--project PATH]
                    [--claude-config FILE] [--mode observe|enforce]
```

For each server the policy of DIR governs (the distinct `target` values of
its rules, plus every entry wrapped for DIR in any scope), `doctor`
resolves the definition Claude Code runs in the project (default: the
current directory) and says whether it is a `wrap` for this home and name,
and in which mode. Claude Code runs the whole entry from the highest scope that defines
the name, nothing is merged: `managed-mcp.json` (`/Library/Application
Support/ClaudeCode/` on macOS, `/etc/claude-code/` on Linux; when it
exists only its servers load), local scope
(`projects["<project>"].mcpServers` in `~/.claude.json`), project scope
(`<project>/.mcp.json`, once approved: `enabledMcpjsonServers` or
`enableAllProjectMcpServers` in
the project's state in `~/.claude.json` or in `~/.claude/settings.json`,
`<project>/.claude/settings.json` or `.claude/settings.local.json`;
`disabledMcpjsonServers` rejects it), then user scope (`mcpServers` in
`~/.claude.json`).

One line per server, `OK`, `FAIL` or `WARN` first, then the scope that
wins, its file and its command:

```text
OK   filesystem: user scope (/Users/me/.claude.json) runs /usr/local/bin/praetore-mcp wrap --dir /Users/me/.praetore/mcp --name filesystem --mode enforce -- npx -y @modelcontextprotocol/server-filesystem /tmp
     mode enforce: DENY is not forwarded
WARN filesystem: project scope (/Users/me/repo/.mcp.json, not approved yet) runs npx -y @modelcontextprotocol/server-filesystem /tmp: a raw definition; it wins over the wrapped one the moment the project's servers are approved
FAIL git: local scope (/Users/me/.claude.json) runs uvx mcp-server-git: NOT governed (raw definition from local scope)
     fix: claude mcp remove git -s local
summary: 2 server(s): 1 governed, 1 not governed, 0 not defined, 1 warning(s)
OK   Claude Code's own tools: hook in /Users/me/repo/.claude/settings.local.json
     mode enforce: DENY blocks the tool
     not covered: files named with @ in a prompt, what an allowed Bash command does, and a session started with --settings that turns hooks off
WARN Claude Code's own tools: 1 other hook(s) can change a call after it is evaluated: PreToolUse ./rewrite.sh in /Users/me/repo/.claude/settings.json
     what ran then gets its own receipt, and verify fails when the policy does not permit it; it is not blocked. Hooks of plugins, skills and --settings are not listed
```

The last lines are about the [hook](#claude-codes-own-tools). Without one
they start with `not covered` (exit 0), or with `FAIL` when the policy has
rules for `claude-code`. A hook that a settings file turns off, that was
edited, or that runs another binary, home or `--mode` is a `FAIL`. Of the
managed settings only `managed-settings.json` is read.

`FAIL` is a raw definition, a wrap for another home or name, one that is
not in the `--mode` you ask for, or a policy target with no definition; each one ends with the command that
fixes it (`claude mcp remove NAME -s SCOPE` when a wrap sits below it,
otherwise the `install` line for that file). `WARN` is a raw definition
below the winner, a `.mcp.json` entry not approved yet (it becomes the
winner the moment the user approves it) and `enableAllProjectMcpServers`
in any of the files above. Exit 0 when every winner is a wrap for DIR (in
`--mode`, if you pass it; without it either mode is accepted and printed,
and a fix keeps the mode the entry has), 1 on any `FAIL`, 2 on a usage error or a file
that is not strict JSON. `doctor` reads files and writes nothing.
`--claude-config FILE` names the `~/.claude.json` to read (the tests use
it; `CLAUDE_CONFIG_DIR` is not followed). `claude-code` is the only client
in this version.

## What a receipt is

Each evaluated `tools/call` produces one JSON line in
`DIR/receipts/<UTC date>.jsonl`, fsynced after every line (and the directory
when a new daily file is created). Each line is
`{"seq":N,"prev":"<64 hex>","evidence":{...}}`, the line format of
`praetore_core::journal_chain` (see
[`docs/proposals/journal-chain-jsonl.md`](../../docs/proposals/journal-chain-jsonl.md)):
`seq` counts from 0 across all daily files and `prev` is the hash link of the
previous entry. `praetore-mcp verify` reports an entry that was removed,
duplicated or reordered before the last one, and prints the head (entry
count and last link). Entries removed at the end of the journal leave a
valid shorter chain: they are only detected with `verify --expected-head`
against a head kept where the wrapped servers cannot write. Without that,
the journal shows what is in it, not that nothing is missing. `verify`
rebuilds the chain from the head backwards (the `--expected-head`, or the
last entry without it) and fails unless the lines of the journal are
exactly that chain, in order: a line outside it is not covered by the
head. A line written by 0.3.3 or earlier (a bare evidence document) has no
`seq` or `prev`, so it is outside every chain and fails `verify` wherever
it is; before, such lines verified when they came before the first chained
entry, and a signed receipt could be added there without changing the
head. Move a 0.3.3 journal out of `receipts/` to keep it. The v0.3.3
`praetore-mcp verify` does not read 0.3.4 receipts: it reads each line as
a bare evidence document, and a 0.3.4 line is not one. A chained line is
read only in the byte form `wrap` writes: `{"seq":N,"prev":"<64
hex>","evidence":<canonical evidence>}`, with no other spacing, key order
or JSON escape, as the approval journal already requires of its lines.
Integrity and the chain link are computed over the canonical evidence, so a
line written again in another byte form would otherwise verify while a
reader of the text sees other bytes. `verify` and `receipts` report such a
line as `not in canonical form`, and `wrap` holds an approved call it
meets while reading which approvals were used. Concurrent
wrappers serialize appends with a lock file (`receipts/.journal.lock`,
`flock`, on Linux and macOS). A wrapper waits at most 10 s for that lock;
after that the receipt is not written, so the call is refused in both
modes. If the last line is incomplete (an
interrupted write), nothing more is appended: both modes refuse every call
until the journal is checked. A call is forwarded only once its receipt
is on disk, in observe as in enforce: a journal that cannot take the
receipt (a blank or cut last line, a symlink, a read-only file, a held
lock, a full disk) still reads back intact, so forwarding anyway would
leave calls that ran with nothing for `verify` to see. `verify` finds the
next position with the same function as `wrap`: when `wrap` cannot append
(a blank line at the end of the daily file, a whitespace-only later
`*.jsonl` file, a symlink in place of `receipts/` or of the daily file,
an unreadable last line), `verify` reports
`FAIL journal: wrap cannot append the next receipt` and exits 1, with or
without the heads: every call is refused, in both modes, until the journal
is repaired, while the chain and its head stay intact. `verify` sees this
only while the journal stays in that state: once it is repaired, `verify`
with the heads kept earlier says OK again, so this check does not on its
own show that calls were refused in between. A daily file that exists but
does not open for append right now (for example read-only) is a
`WARNING journal:` line, not a failure: permissions can change before the
next call. A daily file that starts at
`seq` 0 (and has at most 4096 entries) also verifies with `praetore-verify
journal --journal FILE --attester-pin attester-public-key.hex`, with the same
head.

The two verifiers report a missing head differently. `praetore-mcp verify`
without `--expected-head` and `--expected-approval-head` exits 3
(`UNANCHORED`): every check passed, but nothing shows that the journal was not
cut at the end or rewritten with the home's keys, so it is not a pass.
`praetore-verify journal` without `--expected-head` exits 0 and prints the
`head_not_anchored` warning. It exits 1 when `--expected-head` is given and the
head differs (`JOURNAL_HEAD_MISMATCH`), or when the opt-in `--require-anchored`
is given and no head is (`JOURNAL_NOT_ANCHORED`). A script that checks only the
exit code must therefore call `praetore-verify journal` with `--expected-head`
or `--require-anchored`. `praetore-verify journal` reads one file that starts
at `seq` 0 and does not read the approval journal; for a home, `praetore-mcp
verify` with both saved heads is the complete check.

Each `evidence` is a complete
PRÆTORE HighAssurance (`v2`) `Evidence` document:

* `action`: `action_type` `mcp.tools/call`, `target` = server name,
  `capability` `mcp:tools/call`, and `parameters`
  `{"server", "tool", "arguments", "arguments.<key>"...}`;
* `decision`: ALLOW / DENY / REQUIRE_APPROVAL, the matching rule ids and the
  reason;
* `context["praetore.mode"]`: `"observe"` or `"enforce"`, and
  `context["praetore.proxy"]`: `"praetore-mcp/<version>"`;
* `policy_digest`, signed v2 intent (`audience` `praetore-mcp-local`),
  `decided_at`, authority digest, and the attester signature.

The mode is part of the request context. That context is covered by the agent's
v2 intent signature, the evidence integrity hash and the attester signature.
An observe receipt therefore cannot be relabeled as enforce without breaking
`verify`. Observe receipts record a decision that was **not** enforced.

When `arguments` is larger than 8 KiB, or cannot be represented within core
limits (for example, nesting that is too deep or integers above 2^53), it is
replaced by `arguments_sha256`, `arguments_bytes` and `arguments_omitted: true`.
This keeps every receipt under the 64 KiB evidence limit. Rules keyed on
missing argument fields then behave as described below: they fail safe.

### Verifying one receipt with `praetore-verify`

`init` writes `issuer-pins.jsonl` and `attester-public-key.hex` in exactly the
formats `praetore-verify` reads:

```sh
D=~/.praetore/mcp
# The receipt is the "evidence" member of the journal line, byte for byte.
sed -n 1p "$D"/receipts/2026-10-30.jsonl |
  sed -e 's/^{"seq":[0-9]*,"prev":"[0-9a-f]*","evidence"://' -e 's/}$//' > /tmp/receipt.json
praetore-verify evidence \
  --evidence /tmp/receipt.json \
  --attester-pin "$D"/attester-public-key.hex \
  --issuer-pins "$D"/issuer-pins.jsonl \
  --require-intent
# OK evidence OK authority_verified=true ... intent_verified=true ...
praetore-verify policy-digest --policy "$D"/policy.json   # compare with the receipt's policy_digest
```

Both `praetore-verify evidence --issuer-pins` and `praetore-mcp verify` check
the authority at the receipt's signed `decided_at`, so historical receipts
still verify after the local authority expires. This shows the authority was
valid when the decision was recorded, not that it is valid now; the decision
time is only as trustworthy as the attester key that signed it.

## Writing policy

`DIR/policy.json` is a PRÆTORE policy, format 2 with semantics v2 (see
[`docs/policy-language.md`](../../docs/policy-language.md)). The policy
`init` writes from 0.3.5 has no ALLOW rule and no `allow-all-mcp-tool-calls`
rule (from the next release it has the `detect-*` rules described in
"Content detectors"), and declares the action type `mcp.tools/call` as `Mission` in
`action_classes`.

**Default deny in enforce (from 0.3.5).** With no rule matching, a
`tools/call` is DENY. In enforce mode, every tool that is not allowed is
denied, including tools a server adds in a later version. Observe mode
records DENY and forwards the call, except what both modes refuse: a
`tools/call` the policy does not classify, a client line it cannot parse
that may name a `safety*` tool, a client line over 32 MiB, and a whole
batch when a `tools/call` in it is refused. When the home cannot be loaded
(before `init`, for example), both modes refuse every `tools/call` and
every client line they cannot parse. `init` needs no rule
for the client to start the server: only `tools/call` is evaluated, so
`initialize`, `tools/list`, notifications and every other message pass
through. Allow tools one by one:

```sh
praetore-mcp policy allow --id allow-read --server filesystem --tool read_text_file
praetore-mcp policy allow --id allow-list --server filesystem --tool list_directory
```

A home created by `init` in 0.3.4 or earlier has the rule
`allow-all-mcp-tool-calls`, which allows every `tools/call` that no other
rule matches. With that rule, DENY rules that name tools leave every other
tool allowed: on `@modelcontextprotocol/server-filesystem@2.3.0`, DENY
rules for `write_file` and `edit_file` leave `copy_file` and `append_file`
allowed. Running `init` again on such a home does not remove the rule; it
prints a warning with the command. `policy check` warns when an allow-all
rule sits next to DENY or REQUIRE_APPROVAL rules for specific tools. To
move to default deny, add the ALLOW rules you need, then:

```sh
praetore-mcp policy remove --id allow-all-mcp-tool-calls
```

**`policy coverage`** (from 0.3.5) starts the server given after `--`,
sends `initialize` and `tools/list` (every page), closes it, and prints
one row per tool: the decision (ALLOW, DENY, REQUIRE_APPROVAL), the rule
that gives
it or `default deny`, and whether another rule depends on an argument (for
example a `--arg-path-prefix` rule). Tools that only an allow-all rule
allows are listed apart, with the command to remove it. Tools that no
rule names, and that have no argument-dependent rule, are listed with the
`policy allow` line that allows each one, ready to run as printed; it
writes nothing until you run a line. It sends no
`tools/call` and writes nothing under `DIR`. `--server` is the name `wrap
--name` uses; without it, the command's file name, as in `wrap`.

```sh
praetore-mcp policy coverage [--dir DIR] [--server NAME] -- <command> [args...]
```

Exit code 0 when no tool is allowed only by an allow-all rule, 1 when one
is, and 2 on a usage error or when the server cannot be started or does not
answer within 60 seconds. The decisions are read from the rules for a call
where no argument condition matches; a call's arguments, the mode and path
resolution can still change the receipt's outcome. The list is the one the
server returned for that run. A home created before G7 has a format 1 policy, which no
longer loads, so **migrate it before upgrading the binary**: after the
upgrade every call is refused, `safety:*` included, until the policy is
migrated. Add `"format_version": 2` and
`"action_classes": {"mcp.tools/call": "Mission"}` (`policy check` prints this
hint). Receipts written before keep verifying against the old document with
`praetore-verify --policy`.

**Safety actions (G7).** A `tools/call` whose tool name starts with `safety:`
has that name as its action type. If the policy declares it `Safety`, the
gate answers `SAFETY_ACTION_NOT_GOVERNED` before path resolution, signing,
the engine or the receipts journal, and the proxy forwards the call to the
wrapped server unchanged and without a receipt, in enforce and in observe
mode: PRÆTORE decides and signs nothing about it. An undeclared `safety:*`
tool is refused in both modes and is not forwarded; the engine leaves a
signed DENY receipt for it (reason `unclassified`, engine guard
`unclassified_action`), and the client sees the same text as for any DENY.
Declaring a tool `Safety` takes it out of governance entirely, and that trust
rests with the policy author. The name is not bound to a server: a tool
called `safety:halt` on any wrapped server matches the entry. The stderr
line written for such a call is a diagnostic, not evidence.
If `policy.json` cannot be read, every call is refused, `safety:*` included
(see `docs/threat-model.md`).

Manage rules with `praetore-mcp policy` instead of editing JSON by hand:

```sh
praetore-mcp policy list                     # id, effect, server, tool, other conditions
praetore-mcp policy check                    # validate, print digest, lint; exit 1 if invalid
praetore-mcp policy coverage [--server NAME] -- <server command>   # decision per listed tool
praetore-mcp policy deny             --id ID [--server NAME] [--tool NAME] [conditions...]
praetore-mcp policy require-approval --id ID [--server NAME] [--tool NAME] [conditions...]
praetore-mcp policy allow            --id ID [--server NAME] [--tool NAME] [conditions...]
praetore-mcp policy remove --id ID

# conditions (repeatable, all ANDed; KEY is a top-level tool argument):
#   --arg-exact KEY=VALUE          VALUE is JSON if it parses (5, true, "5", [1]), else a string
#   --arg-path-prefix KEY=/abs/dir segment-aware path prefix (rejects .., %, NUL)
#   --arg-prefix KEY=VALUE         plain string prefix
#   --any-tool                     allow a rule with no --server/--tool (see below)
```

`--server` matches the name given to `wrap --name` (the receipt's `target`).
`--tool` matches `params.name`. Argument conditions apply to
`arguments.<KEY>`.

Every generated rule is complete: action `mcp.tools/call`,
`required_capability` `mcp:tools/call`, and every field present. The local
authority grants that capability and the proxy always sets the server as the
target, so generated rules are always *bound*. In current core, a restrictive
match that is unbound (the authority lacks the rule's capability, or the action
has no target) always contributes DENY. A hand-written REQUIRE_APPROVAL rule
without `required_capability` would therefore never produce approval.

Each command validates the whole resulting policy with `Policy::from_json`
before writing. It then writes the file atomically, keeps a timestamped backup
next to it, bumps the policy `version`, and prints the new digest. Invalid
input (a duplicate id, a malformed `KEY=VALUE`, a relative path prefix, an
unknown flag) never writes anything. `policy check` also starts the same
HighAssurance engine `wrap` uses, and warns about rules that will behave in
surprising ways.

**Path arguments are resolved before evaluation (T-014).** This is
**defense in depth for local servers on the same host and in the same mount
namespace as `wrap`, not a guarantee.** The proxy can only check a path
string against its own view of the filesystem; the server opens it later,
in its own process, and every filesystem has its own rules for which names
are the same entry. The structural fix is to confine the server itself
(T-013B, PR #61: open inside a confined root, component by component, and
check the opened descriptor). Known limits, all documented below: hard
links, TOCTOU, Linux bind mounts of a subdirectory, servers in another
namespace or on another host (**not supported**), network and FUSE mounts
that loop back to the same disk (**not supported**), and any decoding the
server applies to the path (`%2F`, `file://`, `~`, trimming). Core's
`PathPrefix` is lexical by design. For every argument that some rule matches
with `--arg-path-prefix` (any rule, any effect), `wrap` first resolves an
absolute value through the filesystem (`canonicalize`; for a file that does
not exist yet, its parent). Unless the value resolves to itself, the engine
sees the placeholder `praetore-mcp:path-check-failed` instead, which core
treats as an unsafe path: every DENY / REQUIRE_APPROVAL `PathPrefix` rule
matches it and no ALLOW `PathPrefix` rule does. "Does not resolve to itself"
means a symlink anywhere in the path, a `.`/`..` segment, a dangling symlink,
or a parent that does not exist. The receipt records
`context["praetore.path_check"][KEY] = {"lexical", "resolved", "status"}`
(`same`, `differs`, `unresolved` or `ambiguous`), and the bytes forwarded to
the server are never changed. Consequences:

* Write rules and arguments with resolved paths. On macOS `/tmp` and `/var`
  are symlinks to `/private/tmp` and `/private/var`, so `/tmp/x` is refused by
  a restrictive rule on that key and never allowed by an ALLOW rule.
  `policy deny|allow|require-approval` write a prefix that exists and
  resolves to another path as the resolved path, and print a note that says
  so (`--arg-path-prefix path=/tmp/secret` writes `/private/tmp/secret`).
  `policy check` warns about such a prefix in a policy edited by hand (a
  DENY rule on `/tmp/secret` refuses `/private/tmp/secret/x` only as
  `ambiguous`, and an ALLOW rule never matches it). Both warn when a prefix
  is `/System`, `/System/Volumes`, or at or under `/System/Volumes/Data`
  (it is, or contains, a firmlink target, so arguments in the usual
  spelling such as `/Users/...` are `ambiguous` against it).
* Case and Unicode normalization. For an existing entry `realpath` returns
  the stored spelling, so on APFS `/x/SECRET/f` (stored `secret`) or an NFD
  `cafe\u{301}` (stored NFC `café`) is `differs`. A name that does not exist
  yet cannot be checked that way, so a path that resolves to itself is also
  compared with every `--arg-path-prefix` value of the policy: if it is at
  or under one only once names are compared the way the filesystem compares
  them (case folding and/or NFC), and not byte for byte, it is `ambiguous`
  and the engine sees the placeholder. Case folding is Unicode full case
  folding (CaseFolding.txt C+F, crate `caseless`) followed by upper- and
  lower-casing, repeated to a fixed point, so `ẞ`, `ß`, `ss` and `SS` are one
  name; it is broader than APFS (`ı`/`I` and `İ`/`i` are also refused as
  `ambiguous` although APFS keeps them apart). Each differing segment uses the
  sensitivity of its directory: on macOS `pathconf(_PC_CASE_SENSITIVE)`
  decides case, normalization is always ignored (APFS, HFS+); on Linux only
  ext4/f2fs/tmpfs directories without the casefold flag, and btrfs, count
  as byte for byte; anything else (XFS too, which may be `ascii-ci`), or a
  failed probe, folds both (fail closed). When case is folded, trailing `.`
  and ` ` are ignored as well (Linux vfat/exfat drop them; macOS FAT keeps
  them, so there it only costs a few extra refusals). On a case-sensitive filesystem `/x/SECRET` is an ordinary path and
  is not refused by a rule on `/x/secret`.
* Other spellings of the same directory. `realpath` does not cross macOS
  firmlinks: `/System/Volumes/Data/Users/u/.ssh` resolves to itself and is
  the same directory as `/Users/u/.ssh`. So the deepest existing ancestor of
  each policy prefix is also compared by `(st_dev, st_ino)` with every
  existing ancestor of the argument; on a match, the rest of the argument
  must start with the prefix's missing tail (names folded as above). Such a
  path is `ambiguous`. This also covers a bind mount of the prefix itself
  (or of one of its ancestors), a prefix written through a symlink, and a
  hard link to a file that is itself a prefix. On macOS the argument's other
  spelling (`/System/Volumes/Data` added or removed, when its deepest
  existing ancestor is the same `(st_dev, st_ino)` both ways) is also
  compared with every prefix, so DENY `/System/Volumes/Data` covers
  `/Users/u/.ssh/x` and DENY `/usr` covers `/System/Volumes/Data/usr/local/x`.
  Not covered: a Linux bind mount of a *subdirectory* of a prefix mounted
  elsewhere (DENY `/home/u` with `/srv/x` bound from `/home/u/project`:
  `/proc/self/mountinfo` is not read).
* **Hard links are not covered.** A hard link to a file inside a prefix
  (`ln <prefix>/secret /elsewhere/f`) is the same file under an unrelated
  name, and there is no way to find the other names of a file: the gate
  sees `/elsewhere/f` as an ordinary path. An agent needs a tool that
  creates hard links to exploit this; whoever created an existing link
  already had access to the data. Only a hard link to a file that is itself
  a prefix is caught (same `(st_dev, st_ino)`).
* Per-process and system roots are `unresolved` on every OS: anything under
  `/dev` or `/proc` (`/dev/fd/N`, `/dev/stdin`, `/proc/self/fd/N`,
  `/proc/<pid>/root`, `/proc/<pid>/cwd`), compared with folding (so
  `/DEV/fd/4` on a case-insensitive root), before and after resolution. The
  gate would resolve `/dev/fd/N` with its own descriptors; the server opens
  it with its own, where N may be a file inside a DENY prefix. Accepted
  over-rejection: a tool that writes to `/dev/null` (or reads `/dev/stdin`)
  through an argument a `PathPrefix` rule covers is refused by restrictive
  rules and never allowed by ALLOW ones. On macOS the same holds for
  `/System/Volumes/<X>` with X other than `Data` (`Update/mnt1` is the live
  system volume under another `st_dev`; `Preboot`, `VM`, `Recovery`, ...
  hold no user files).
* macOS path-resolution aliases. `realpath` leaves `/.nofollow/<path>` (the
  same entry, without following symlinks) as it is, and `/.resolve/...` and
  `/.vol/<dev>/<ino>` are aliases too. On macOS every absolute argument whose
  first segment starts with `.` is `unresolved` (fail closed, also for
  unknown magic directories and for `/.NOFOLLOW`). A stock Mac has nothing
  else there (`/.file` is an empty mode-000 file, `/.VolumeIcon.icns` a
  symlink).
* Cost: per covered argument and call, a few `stat`s per ancestor of the
  argument and per distinct ancestor of the policy prefixes (memoized for
  the call, stopping at the first missing one), plus the name comparisons.
  Measured on a debug build: about 20-30 ms with 1000 prefixes, about 3 ms
  with 60 prefixes of 1000 bytes. The policy is trusted; keep it small.
* **Not supported: a server in another mount namespace or on another host**
  (`wrap -- docker run -v ...`, `podman`, `ssh`, a chroot). The check runs
  in the proxy's view of the filesystem, and the server may resolve the same
  string to a different file. Example: with DENY `/usr/bin`, `/bin/curl`
  is `same` on a Mac (where `/bin` is a real directory) but is
  `/usr/bin/curl` inside a merged-usr Debian image. `wrap` prints a
  warning at startup when the command looks like `docker`, `podman`,
  `nerdctl`, `ssh`, `chroot`, `kubectl`, `bwrap`, ... (also behind
  `env`/`sudo`) and the policy has path rules; the heuristic does not see
  wrapper scripts.
* **Not supported: network and FUSE mounts that expose the same files**
  under another `st_dev` (SMB/NFS to `localhost`, `bindfs`/`sshfs` with
  macFUSE or FSKit, Linux `/run/user/<uid>/doc` or `gvfs`). They are the same
  family as a bind mount of a subdirectory.
* Server-side decoding (`%2F`, `file://`, `~`/`$HOME` expansion, trimming)
  happens after the decision and is invisible to the gate. Non-absolute
  forms are already unsafe for core; an absolute path the server decodes
  further is not covered.
* Ignorable characters: when a filesystem folds names, every Unicode 16
  `Default_Ignorable_Code_Point` and the SFM private-use range U+F000-F0FF
  are dropped from the fold key (HFS+ ignores U+200C-200F, U+202A-202E,
  U+206A-206F and U+FEFF anywhere in a name; macOS ExFAT a leading U+FEFF
  and trailing U+F000-range characters), and a segment made only of them is
  `unresolved`. Checked on a real HFS+ image against the 48 HFS+ aliases a
  reviewer found.
* Relative values are not resolved; core already treats them as unsafe.
* The check happens when the proxy decides. The server opens the path later,
  so a symlink created or swapped in between is not seen (TOCTOU, see
  Limitations).

**Running wrappers do not reload the policy.** Each `wrap` process reads
`policy.json` once, when it starts. Every `policy` command prints a reminder to
restart the MCP client (or the wrapped servers). In enforce mode, an invalid
policy makes every `tools/call` fail closed. Run `policy check` before
restarting.

Things to know:

* **v2 treats a missing or mistyped field as unknown, and unknown matches DENY
  and REQUIRE_APPROVAL rules.** A rule on `arguments.path` with no tool
  selector also matches every call that has no `path` argument. For this
  reason `policy deny|require-approval|allow` refuses `--arg-*` without
  `--tool` or `--server`, and refuses rules with no selector at all, unless
  you pass `--any-tool`. Even with `--tool read_file`, a `read_file` call that
  omits `path` matches the rule; that is the fail-safe direction.
* The outcome folds as DENY > REQUIRE_APPROVAL > ALLOW. If no rule matches, the
  result is DENY. In a home that still has `allow-all-mcp-tool-calls`, a
  `policy allow` rule changes nothing until you remove that rule.
* A hand-written rule can also match on the mode through
  `context_conditions` on `praetore.mode`.
* Every receipt records the policy digest. Compare it with
  `praetore-mcp policy check` or `praetore-verify policy-digest`.

### Content detectors

The gate runs five deterministic detectors over the full arguments of every
`tools/call` (keys and string values, after NFKC, removal of invisible
format characters and case folding) and writes each result into the signed
action as a boolean parameter. The receipt records it; a detector never
decides by itself.

| Parameter | Fires on | Rule `init` writes |
|---|---|---|
| `detect.secret` | private key blocks, AWS/GitHub/Slack/Anthropic/OpenAI token shapes, `aws_secret_access_key` | `detect-secret`: DENY |
| `detect.credential_path` | `.ssh/id_`, `.aws/credentials`, `.netrc`, `/etc/shadow`, `.kube/config`, ... | `detect-credential_path`: REQUIRE_APPROVAL |
| `detect.prompt_injection` | "ignore / disregard / forget / override" + a scope word + "instructions / rules / prompt" within five words | `detect-prompt_injection`: REQUIRE_APPROVAL |
| `detect.exfiltration` | a pipe into `curl`/`wget`/`nc`/..., or `curl -d @file`, `--upload-file`, `wget --post-file` | `detect-exfiltration`: DENY |
| `detect.piped_exec` | decoded or downloaded content piped into a shell (`base64 -d \| sh`, `curl ... \| bash`) | `detect-piped_exec`: DENY |

DENY and REQUIRE_APPROVAL take precedence over ALLOW, so a call to an
allowed tool whose arguments fire a detector is still refused or held.
Arguments too large to inline are scanned all the same. Add a detector rule
of your own, scoped or not:

```sh
praetore-mcp policy deny --id no-secrets-to-slack --server slack --detect secret
praetore-mcp policy require-approval --id hold-injection --detect prompt_injection
```

A `detect.<name>` condition must name one of the five detectors and be
`Exact` `true` or `false`; `wrap --mode enforce` refuses to load any other,
and `policy check` reports it. A home created before this release has no
`detect-*` rules; `policy coverage` says so and prints the command to add one.

### Response inspection

What a server returns can carry an attack the call did not: a fetched page
with hidden instructions, a file with a key in it. Response inspection is
off by default. Turn it on per home:

```sh
praetore-mcp policy inspect-results
```

It declares the action type `mcp.tools/result` and adds
`allow-tool-results` and one DENY rule per detector
(`detect-result-secret`, `detect-result-prompt_injection`,
`detect-result-exfiltration`, `detect-result-piped_exec`). From then on
`wrap` evaluates the response to every forwarded `tools/call` before the
client reads it, and journals a receipt for it. The receipt carries the
server, the tool, the evidence id of the call's receipt, the response's
SHA-256 and size, and every `detect.<name>` result over the whole response
(result or error). The response itself is not kept.

| Decision | enforce | observe |
|---|---|---|
| ALLOW | relayed unchanged | relayed unchanged |
| DENY | replaced by a tool error `Response withheld by PRÆTORE. Evidence id: ...` | relayed, with a warning |
| no decision, or the receipt could not be written | withheld | withheld |

A response rule decides on the response, not the call:

```sh
praetore-mcp policy deny --id no-keys-from-fetch --result --tool fetch --detect secret
```

`--result` takes DENY and ALLOW only (a response cannot wait for approval)
and refuses `--arg-*` (a response has no arguments); enforce and
`policy check` refuse a hand-written rule that does either. On a home that
did not inspect responses, the first `--result` rule also adds what
`policy inspect-results` adds, so a declared `mcp.tools/result` always has
its ALLOW rule. A server line that is not strict JSON (invalid, or with a
duplicated key) while calls are pending is dropped in enforce, and each
pending call it names gets the withheld error. Responses are matched to
calls by JSON-RPC id, with a number matched by value (`1` and `1.0` are
one id). The flow and its invariant are in
[`docs/formal/ResultInspection.tla`](../../docs/formal/ResultInspection.tla).

## Message handling

* Messages are newline-delimited JSON-RPC 2.0 (the MCP stdio transport). All
  traffic is forwarded **byte-for-byte** except client→server `tools/call`.
  Server→client output is never parsed or delayed. The server's stderr passes
  through.
* A `tools/call` is identified by `"method": "tools/call"` in a single message
  or inside a JSON-RPC batch (array). Requests with string, numeric or `null`
  ids get replies with the same id. Notifications (no `id`) that are blocked
  get no reply.
* Batches are all or nothing in enforce. If any `tools/call` in a batch is
  blocked, **nothing in the batch is forwarded**. The client gets one reply
  array: blocked tool calls get their `isError` reason, other tool calls get
  `isError` "not executed", and other requests get JSON-RPC error `-32600`.
  Allowed calls in a refused batch still have ALLOW receipts, because a
  receipt records the decision, not execution. A batch with nothing blocked is
  forwarded byte-for-byte; elements are never re-serialized. Nested arrays
  inside a batch are treated as ambiguous (see below). This also applies to
  a declared Safety call (G7): in a batch with a blocked call it is not
  forwarded either. Do not batch safety calls; send each one on its own
  line.
* Blocked reply: `{"jsonrpc":"2.0","id":ID,"result":{"content":[{"type":"text","text":"Denied by PRÆTORE. Evidence id: ..."}],"isError":true}}`. The text is the same for every DENY, whatever decided it (a rule, an engine guard, or an action type the policy does not declare); the rule and reason are written to stderr and to the signed receipt.
* Client lines are parsed strictly. **Duplicate object keys** (for example two
  `method` members), invalid UTF-8 and invalid JSON are unparseable. Such a
  line could hide a `tools/call` from the proxy while the server still reads
  it as one. **Enforce does not forward unparseable lines** and answers with
  JSON-RPC error `-32700`, with the line's `id` when it has one complete
  top-level `id` and `null` otherwise. Observe forwards them unchanged.
* **Ambiguous lines** are lines that this proxy and the server could split or
  read differently. Enforce refuses them with `-32700` (the line's `id` when
  it can be read, as above, otherwise `null`). Observe
  forwards them unchanged, warns with the SHA-256 and the length of the
  line, and evaluates and records **every**
  `tools/call` reading it can find. If the receipt of one of those readings
  cannot be recorded, observe refuses the whole line instead. Three kinds
  are detected:
  * **Bare carriage returns.** The proxy frames on `\n`, and JSON treats
    `\r` as whitespace. Universal-newline readers end a line at `\r`, `\n`
    or `\r\n`: the MCP Python SDK (`TextIOWrapper`, `newline=None`) and
    Node `readline`. Any `\r` except one trailing `\r\n` therefore makes a
    line ambiguous. In observe, each `\r`-separated segment is classified on
    its own. Other separators that `str.splitlines` knows (`\v`, `\f`,
    `\x1c`-`\x1e`, U+0085, U+2028, U+2029) are not line breaks for those
    readers. They are also not JSON whitespace, so a raw one outside a string
    makes the line unparseable; inside a string it is harmless.
  * **Case-insensitive keys.** Go `encoding/json` (used by mcp-go) matches
    struct fields case-insensitively, and the last match wins. A line is
    ambiguous if two keys fold to the same string under simple case folding.
    This is checked at the message level, in `params`, and anywhere inside
    `params.arguments`. It covers Go's orbits such as `s`/`S`/`ſ`,
    `k`/`K`/`K` (Kelvin), `ß`/`ẞ` and `σ`/`ς`/`Σ`. A line is also ambiguous
    if a message-level or `params` key is a case variant of `method`,
    `params`, `id`, `jsonrpc`, `name` or `arguments`. In observe, both the
    exact-key and the Go (case-folded, last-wins) readings are recorded.
  * **Numbers not in canonical form.** The server gets the client's bytes
    and parses each number itself. A number in the `params` of a
    `tools/call` is canonical when its text is exactly what the value
    prints as: `50`, `50.0`, `49.99999999999999`, `0.1`. Any other text
    makes the line ambiguous: more digits than an f64 holds
    (`49.9999999999999965` is 50.0 as an f64, and another value for a
    decimal parser), `50.00`, an exponent form such as `1e2` or `1e+21`,
    `-0`, and an integer above 2^64 - 1. The stderr line names the number
    and the form to send. In observe the value recorded is the correctly
    rounded f64. A client that prints large or small floats with an
    exponent (JavaScript and Python do, for example `1e+21`) is refused in
    enforce for those values.
* Client lines over 32 MiB are refused in both modes. They are not parsed
  and not forwarded, so they cannot be checked for a `safety*` tool (G7).
  The client gets a JSON-RPC error instead of waiting: `-32600` with the
  request `id` when that value is complete in the first 32 MiB, otherwise
  `-32700` with `id` null. The following line is handled normally. A stderr
  line names the refusal.
* If the home cannot be loaded when `wrap` starts (not initialized, or
  missing or invalid keys, pins, authority or policy), **both modes refuse
  every `tools/call` (fail closed)** and gate the remaining traffic as
  enforce does; other MCP messages still reach the server. Fix the home
  (`praetore-mcp init`, `praetore-mcp policy check`) and restart the client.
* Keys are read only from a real `DIR/keys`. A home does not load, and
  `init`, `verify` and `policy check` exit non-zero, when `DIR/keys` is a
  symlink, when a key file is a symlink, has a second name (a hard link) or
  is not owned by the user running praetore-mcp, or when a directory above
  `DIR/keys` is a symlink that a user made. A symlink owned by root (`/tmp`
  and `/var` on macOS) is accepted. Otherwise a scratch home with links to
  another home's keys and a policy of its own would sign receipts with
  those keys. This does not stop a process that reads the key files and
  copies them; see the trust model.
* Errors while evaluating one call after a successful start (clock, replay
  guard): **both modes refuse the call (fail closed).** A call that was not
  evaluated has no decision to record, and observe records decisions. The
  client gets an MCP tool error that says no receipt could be recorded;
  the stderr line names the mode. The same holds for an unclassified
  action type and any `safety*` tool name that is not exactly a declared
  Safety action (G7), even when the name would fail validation or the line
  is ambiguous. If a receipt cannot be written (`JournalError::Unavailable`:
  the journal cannot be read back, locked or appended), **both modes refuse
  the call** and the reply carries the evidence id; an ambiguous line with
  such a reading is refused whole. Earlier versions of observe
  forwarded such calls with a warning and no receipt; a journal that
  could not be appended but still read back intact then passed `verify`
  with the heads kept earlier, saying nothing about the calls that ran.
* Before a receipt is written, its journal line is read back and checked as
  `verify` would check it. If it does not read back as the receipt that was
  signed (for example a float argument that prints as text which parses to
  another float), nothing is written and **both modes refuse that call**:
  it could never have a receipt, and the line would stop every later
  append. The stderr line says so; later calls are recorded as usual.
* Client lines that praetore-mcp cannot parse (not UTF-8, not JSON, a
  duplicate key, a lone UTF-16 surrogate escape, nesting deeper than 128)
  are never forwarded silently. Other parsers may accept them, so they are
  handled without a receipt:
  * a line that may name a `safety*` tool is **refused in both modes**, even
    for a declared Safety action, because it cannot be checked against the
    policy (G7). The raw text, a JSON5 string (single or double quotes, `\u`
    and `\x` escapes, a backslash before a line break) or an unquoted key
    contains `safety` in any ASCII case. Comments and trailing commas are
    skipped while reading those names; an escape inside a comment is not a
    name. The client gets JSON-RPC error `-32700`;
  * any other such line is refused in enforce, and forwarded in observe with
    a stderr warning that gives the parse error, the SHA-256 and the length
    of the line.

  The same `safety*` rule applies to a line with bare `\r` separators when
  one of its parts cannot be parsed.

## Local approval

A `require-approval` rule matches in enforce mode before the call is
forwarded. The client receives an MCP tool error that a person can read
and that an agent can follow. It contains the approval id and the exact
command:

```sh
praetore-mcp policy require-approval --id approve-ssh --tool read_file \
  --arg-path-prefix path=/Users/me/.ssh
# restart the MCP client, then let it attempt the call

praetore-mcp approvals
praetore-mcp approve <id> --dir ~/.praetore/mcp
praetore-mcp reject <id> --dir ~/.praetore/mcp
```

`approve` prints the server, the tool, the UTC expiry, and the full
canonical arguments, then a short code, and waits for that code on stdin.
It does this only when stdin and stderr are both terminals. The code is
not stored. If the pending file changes after that print, `approve` does
not sign it.
The check is cooperative: any process that can act as this user can open a
terminal and approve. It is not a guarantee that a person reviewed the call.

What is signed, with the approver key from `init`:

* the approval id (32 random bytes, hex)
* approve or reject, the approver key id, and the time
* the server, the tool and the canonical arguments of the pending call
* when the pending call was created and when it expires

Default expiry is 10 minutes from the hold. Set `approval_ttl_seconds`
(an integer from 1 to 86400) in `DIR/config.toml` for the home, or
`PRAETORE_MCP_APPROVAL_TTL_SECONDS` for one `wrap`; the environment
variable wins, then the config, then the older `DIR/approvals/ttl-seconds`.
`hook run` does not read the variable: the settings of a project can set it.
An MCP client may start `wrap` with a filtered environment, so prefer the
config line there. Every source that is set is checked: a bad value in
any of them stops `wrap` at startup (exit 2) and names the source, even
when a higher one is valid; see the GUIDE section "Approval TTL".

After `approve`, the agent retries the same `tools/call`. The proxy
signs that call again with the approval id in its context
(`context["praetore.approval_id"]`), journals the receipt, appends an
execution record signed with the attester key, and forwards it once. A
second retry asks for a new approval. An approval counts as used when the
approval journal has its execution or a receipt in the receipts journal
names it; see [the evasion matrix](../../docs/security/evasion-matrix.md). A different argument
value does not match, including a different JSON value for the same field.
Key order in the argument object does not matter: the binding is canonical
JSON. A rejected or expired approval does not forward the call.

The receipt is written before the execution record. If `wrap` stops
between the two (a crash, a full disk, an approval journal it cannot
write), the call is not forwarded, and from then on `verify` reports that
receipt, every time: `receipt ... names approval ... and the approval
journal has no execution of it for that receipt` (exit 1). The approval is
spent, because the receipt names it: the same call is held again under a
new pending id. To go on, check the disk or the file mode of
`approvals/journal.jsonl`, let the agent retry, and approve the new id.
The failure of the old receipt stays in `verify`; note why it happened
next to the heads you keep.

`praetore-mcp receipts` prints an `APPROVAL` column: `pending`,
`approve by <key id prefix>`, `reject by …`, `executed once`, or, in
observe mode, `enforce would ask`. Observe still forwards the call. The
signed receipt is the usual `REQUIRE_APPROVAL` evidence with
`praetore.mode` `observe`; the column is how `receipts` shows that.

`praetore-mcp verify` checks the approval journal as well as the receipts
journal: approver signature, approver key id against
`approver-public-key.hex`, binding to the held receipt (server, tool,
canonical arguments), `created_at <= decided_at <= expires_at`,
`decided_at <= executed_at <= expires_at`, and one execution per approval.
Decisions live in `approvals/journal.jsonl`, not in `receipts/*.jsonl`; the
receipt of a forwarded call adds only the `praetore.approval_id` context
key. For each receipt that names an approval, `verify` also checks that no
other receipt names it, that the approval journal has a signed approve
decision for it, and an execution of it for that receipt. So deleting the
approval journal after an approved call ran, or cutting its execution
record, fails `verify`. Receipts without the key (v0.3.6 and before) and a
home with no approval journal and no such receipt (v0.3.3) verify as
before. The approval journal is hash-linked. Records no receipt depends
on, such as an approval not used yet, can still be cut from its end
without plain `verify` noticing, and so can the end of both journals
together (the execution and the forwarded receipt), which lets that
approval run again.
`verify --expected-approval-head HEX` checks that `approvals/journal.jsonl`
still ends at a head printed earlier, as `--expected-head` does for the
receipts journal. Keep the head off this machine:

```sh
# DIR is the home, for example ~/.praetore/mcp.
# After a run you trust: print the approval head; keep it off this machine.
praetore-mcp verify --dir "$DIR" | sed -n 's/^approval journal: .* head \([0-9a-f]\{64\}\).*/\1/p'

# Later, with that value and the receipts head saved the same way
# (`verify` exits 0 only when both are given and both match):
HEAD=<receipts head kept off this machine>
SAVED=<approval head kept off this machine>
if praetore-mcp verify --dir "$DIR" --expected-head "$HEAD" --expected-approval-head "$SAVED" > /dev/null; then
  echo "approval journal still ends at $SAVED"
else
  echo "approval journal changed or verify failed"
fi
```

A new approval moves the head, so save it again after each run you trust.

`verify` has three results. `OK` (exit 0) needs both `--expected-head` and
`--expected-approval-head`, and both journals ending exactly there; use
`none` for a journal that does not exist yet. `UNANCHORED` (exit 3) means
every check passed but a head was not given: the keys are files in the home,
so a journal rewritten with them from the first entry, or cut at the end,
passes every check that reads only the home, and `verify` says so instead of
`OK`. `FAIL` is exit 1. The heads are worth what the place they are kept in
is worth: if the process that can read the keys can also write the saved
heads, it can replace both.
Cutting the journal or deleting it fails the check. The session report
prints the same command with both heads at close, and `dashboard` takes
the same flag.

`praetore-verify` does not read this approval journal. It still verifies
each evidence receipt on its own. Its `journal` command exits 0 when no head
is given (with a `head_not_anchored` warning), where `praetore-mcp verify`
exits 3; the opt-in `--expected-head` or `--require-anchored` makes a wrong or
missing head a failure (exit 1).

## Trust model

* **The proxy's own LOCAL/DEV agent key signs each request.** A receipt
  attests that *this praetore-mcp installation observed (observe) or
  authorized (enforce) this tool call under this policy*. It does **not** show
  that the upstream agent, LLM or user signed or intended the call. The
  client is not authenticated.
* `init` creates four LOCAL/DEV Ed25519 keys under `DIR/keys/` (mode 0600,
  never printed): an issuer, which signs the authority; an agent, which signs
  intents; an evidence attester, which signs receipts; and an approver, which
  signs `approve` / `reject`. They live on the same machine, so anyone who
  can read `DIR/keys` can mint receipts and approvals that verify. Use them
  for local adoption and demos, not as a production trust anchor. A home
  created before the approver key existed gets that key from a later
  `init`; the other keys and the receipts journal are left in place.
* The replay guard is in-memory per wrapper process. Request ids are fresh
  UUIDv4s minted by the proxy, and the guard refuses rather than evicts when
  full. It is not durable across restarts.
* Freshness is local: there is no revocation source, so each check grants a
  one-minute lease. The authority is valid for 364 days from `init` (the
  HighAssurance maximum is 365). After that, every call fails closed in
  enforce. Run `init` again in a new `--dir` and reinstall.
* The host clock is trusted (`SystemClock`).

## Limitations

* stdio transport only. HTTP / SSE / Streamable HTTP MCP servers are not
  proxied yet; `install` skips them.
* Content detectors are deterministic patterns, not a classifier. They
  see the arguments of a `tools/call` and, with `policy inspect-results`,
  the server's response to it. An attacker who knows the patterns can
  phrase around them. They narrow what an allowed tool runs; the ALLOW
  rules are still the boundary.
* Response inspection covers responses to forwarded `tools/call` requests
  only. Requests the server sends on its own (sampling, elicitation),
  notifications, and the tool descriptions in `tools/list` are relayed
  unread. A second response with an id already answered is relayed
  unread.
* Path checks are point-in-time (TOCTOU). Arguments covered by a
  `PathPrefix` rule are resolved when the proxy decides; the MCP server opens
  the path afterwards. Replacing a directory with a symlink between the two
  is not detected, nor is a filesystem mounted, or a policy prefix created,
  in between (filesystem sensitivity and identities are read at decision
  time too). Arguments no `PathPrefix` rule covers are never resolved.
* The hook for Claude Code's own tools sees tool calls only:
  * A file named with `@` in a prompt is read by Claude Code with no tool
    call, so with no decision and no receipt.
  * It sees the text of a `Bash` command, not what the command does. A rule
    that allows `Bash` by a prefix of its command allows what follows it.
  * It can be turned off by whoever starts Claude Code (`--settings`) or
    edits `.claude/settings.local.json`, including an allowed `Write`,
    `Edit` or `Bash`. A session moved to another project with `/cd` uses
    that project's hooks.
  * A `Read` allowed with no path condition can read the keys in `DIR`.
  * A call that another hook changed is found after it ran, not blocked. If
    the hook after the tool does not run (killed, timed out, session ended),
    Claude Code tells Claude at most, there is no receipt of the change, and
    `verify` does not see it. The same is true of an event so broken that it
    does not say whether the tool ran, and when `DIR` cannot be read or its
    journal takes no receipt.
  * `doctor` does not check the version of Claude Code. It reads files: the
    `claude` on `PATH` may not be the one that runs the project (Claude
    Desktop brings its own), and Claude Code documents no variable that
    tells a hook its version.
  * `arguments` over 8 KiB are recorded as a digest, and no ALLOW rule with
    an argument condition matches them: a large `Write` is denied in
    enforce even under an allowed path.
  * Subagents sign as the same agent, and an MCP server wrapped under the
    name `claude-code` shares its rules.
* Local approval is cooperative. `approve` refuses to run unless stdin and
  stderr are terminals, and it asks the person to type a short code.
  A process that can act as this user can open a terminal, read
  `DIR/approvals/`, and approve. That is not a guarantee that a person
  reviewed the call. The approval expires (default 10 minutes) and is
  consumed by one later call with the same server, tool and canonical
  arguments (see [the evasion matrix](../../docs/security/evasion-matrix.md)).
  Cutting or deleting `approvals/journal.jsonl` alone does not free a used
  approval, and `verify` fails on the forwarded receipt that names it.
  Cutting the end of the receipts journal too (the forwarded receipt) frees
  it. `verify` detects that only with `--expected-head HEX` or
  `--expected-approval-head HEX`, a head printed earlier and kept off this
  machine; the command is in Local approval.
* The keys are LOCAL/DEV keys. See the trust model.
* Observe is not enforcement. Observe receipts are labeled with the signed
  `praetore.mode: observe`.
* The proxy is cooperative. Anyone who can edit the client config can remove
  the wrapper (`uninstall`, or a manual edit) and bypass it. The proxy also
  cannot see tools the server runs on its own initiative.
* Only top-level argument fields can be matched individually
  (`arguments.<key>`). `policy` commands refuse keys containing `.`,
  because `arguments.opts.path` would match a literal top-level key
  `"opts.path"` that the caller controls, not the nested field. A
  hand-written rule that still uses such a key makes `policy check` exit
  1, and `wrap --mode enforce` refuses to load the policy. Nested fields
  can only be matched through an `Exact` match on a whole value.
* Several wrappers (one per server) append to the same daily journal file
  with single `O_APPEND` writes. This is safe on local filesystems; network
  filesystems are not supported.
* `install` follows a symlinked config (for example one managed by a dotfile
  manager): it rewrites the real target atomically and leaves the link in
  place. Backups are created 0600 and are never overwritten. The temp file has
  a random name, is created exclusively, and gets the original file's mode.
* `init` creates missing directories as 0700 and never changes the
  permissions of an existing `--dir` / `PRAETORE_MCP_HOME`. Symlinked `keys/`
  and `receipts/` directories and symlinked journal files are refused.
* On Windows, `wrap` resolves a bare command through `PATH` and `PATHEXT`
  (so `npx` finds `npx.cmd`). `install` writes paths without the `\\?\`
  verbatim prefix. This Windows-specific code is unit-tested but has not been
  run on Windows.
* File permissions are enforced on Unix only. On Windows, protect `DIR/keys`
  yourself.
* JSONC client configs and the VS Code `settings.json` `"mcp"` key are not
  rewritten.

## Files

| Path | Content |
| --- | --- |
| `keys/{issuer,agent,attester,approver}.local-dev.key` | LOCAL/DEV Ed25519 secrets (0600) |
| `agent.json`, `authority.json` | agent identity and its signed authority (`mcp:tools/call`) |
| `issuer-pins.jsonl` | issuer pin (`praetore-verify --issuer-pins`) |
| `attester-public-key.hex` | attester public key (`praetore-verify --attester-pin`) |
| `approver-public-key.hex` | approver public key. `praetore-mcp verify` checks approval signatures against it |
| `approvals/pending/<id>.json` | one held call waiting for `approve` or `reject` (0600) |
| `approvals/journal.jsonl` | hash-linked approval decisions and the one execution that consumed each approval |
| `approvals/ttl-seconds` | optional lifetime, in seconds, used when neither `PRAETORE_MCP_APPROVAL_TTL_SECONDS` nor `approval_ttl_seconds` in `config.toml` is set |
| `policy.json` | v2 policy |
| `receipts/YYYY-MM-DD.jsonl` | hash-linked evidence journal (`seq`, `prev`, `evidence`) |
| `receipts/.journal.lock` | lock held while one entry is appended |
| `reports/session-<start UTC>-<id>.json`, `.pdf` | report of one `wrap` session, written when it ends (0600); a view of the journal, see GUIDE.md |
| `config.toml` | optional flat `key = value` file; `report = false` turns the session reports off; `approval_ttl_seconds = <1..86400>` sets the approval lifetime. A `[table]` header stops `wrap` (exit 2) |
