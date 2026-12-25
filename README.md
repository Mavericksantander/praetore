# PRÆTORE

[![Assurance gates](https://github.com/Mavericksantander/praetore/actions/workflows/assurance.yml/badge.svg?branch=main)](https://github.com/Mavericksantander/praetore/actions/workflows/assurance.yml)
[![Rust](https://img.shields.io/badge/Rust-core-000000?logo=rust)](https://www.rust-lang.org/)
[![Python](https://img.shields.io/badge/Python-bindings-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-replay%20adapter-4169E1?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![M8ven Score](https://m8ven.ai/badge/mcp/mavericksantander-praetore-cerobx?v=034ab20dcc67a3e1577c0a8f894c8f61)](https://m8ven.ai/mcp/mavericksantander-praetore-cerobx?s=readme)

**Deterministic authorization and governance primitives for AI-enabled
systems.**

PRÆTORE Core is a Rust library for evaluating signed authorization requests
against declarative policy and delegated authority. It keeps identity,
authority, policy, decisions, and evidence as separate concepts and defaults
to deny when a policy has no applicable rule.

```mermaid
flowchart LR
    A[Agent] --> B[Authority]
    B --> C[Action]
    C --> D[Policy]
    D --> E[Decision]
    E --> F[Evidence]
```

> **Status:** under active development. Not independently audited or
> accredited. Passing the repository's tests is not a substitute for your own
> threat model, deployment validation and security assessment.

---

## Contents

- [Quickstart](#quickstart)
- [Install a prebuilt binary (no Rust)](docs/install-prebuilt.md)
- [Install with your AI coding agent](#install-with-your-ai-coding-agent)
- [Third-party verification demo](#third-party-verification-demo)
- [Human approval with `praetore approve`](#human-approval-with-praetore-approve)
- [Claude Code hook: visual evidence](#claude-code-hook-visual-evidence)
- [Verify evidence offline](#verify-evidence-offline)
- [Workspace crates](#workspace-crates)
- **Reference**
  - [Status](#status)
  - [Current state on `main`](#current-state-on-main)
  - [Limitations](#limitations)
  - [Not verified](#not-verified)
  - [In development](#in-development)
  - [What it is — and is not](#what-it-is--and-is-not)
  - [Local PostgreSQL gateway demo](#local-postgresql-gateway-demo)
  - [Documentation](#documentation)
  - [Core Concepts](#core-concepts)
  - [Design Principles](#design-principles)
  - [Repository Structure](#repository-structure)
  - [Security and production use](#security-and-production-use)
  - [Development](#development)
  - [Architecture](#architecture)
  - [Authorization Model](#authorization-model)
  - [Evidence and Integrity](#evidence-and-integrity)
  - [Verify evidence offline (reference)](#verify-evidence-offline-reference)
  - [End-to-end examples](#end-to-end-examples)
  - [Security](#security)
  - [License](#license)
  - [Trademarks](#trademarks)
  - [Copyright](#copyright)

---

## Quickstart

Requirements: Rust 1.88 or newer and Cargo.

To install the prebuilt `praetore-mcp` of the latest release, with no Rust
(macOS, or Linux x86_64):

```sh
curl -fsSL https://raw.githubusercontent.com/Mavericksantander/praetore/main/install.sh | sh
```

It checks the archive against the release's `SHA256SUMS` and writes one file,
`~/.local/bin/praetore-mcp`. To do each step by hand against digests written
in this repository, see
[Install a prebuilt binary by hand](docs/install-prebuilt.md).
The commands in this Quickstart stay a from-source path.
For `praetore-mcp` in front of an MCP server in Claude Code, from nothing to
two verified receipts in six commands and no Rust, see
[Quickstart: Claude Code](crates/praetore-mcp/README.md#quickstart-claude-code-from-nothing-to-verified-receipts).

Run the self-contained example from the repository root:

```sh
git clone https://github.com/Mavericksantander/praetore.git
cd praetore
cargo run -p praetore-core --example quickstart
```

Expected output:

```text
Strict: ALLOW; request intent, issuer authority, and evidence integrity verified.
HighAssurance: ALLOW; intent, issuer authority, attester signature, and evidence integrity verified.
```

The example creates an agent keypair, issues an authority bound to that key,
signs requests, evaluates them in **Strict** and **HighAssurance** modes and
verifies the resulting evidence. It uses ephemeral keys, an in-memory replay
guard and a demonstration freshness provider.

It creates an agent keypair, issues an authority bound to that key, signs
requests, evaluates them in both **Strict** and **HighAssurance** modes, and
verifies the resulting evidence. The example uses ephemeral keys, an
in-memory replay guard, and a demonstration freshness provider; none is
suitable for production. See the [policy language guide](docs/policy-language.md)
for declarative rules and the [crypto and policy guide](docs/crypto-and-policy.md)
for signing and verification details.

For the HighAssurance-only variant:

```sh
cargo run -p praetore-core --example high_assurance
```

For a guided walkthrough (three agent actions, the decision for each, the
hash-linked evidence chain and tamper detection), run `make demo`; see
[docs/DEMO.md](docs/DEMO.md).

---

## Install with your AI coding agent

This section is for a person who wants an assistant to install the published
`praetore-mcp` v0.3.8 binary. The same steps are written out in
[Install a prebuilt binary by hand](docs/install-prebuilt.md). Copy the prompt
below and paste it into the assistant. The assistant should explain every
step and wait for an explicit yes before it changes anything on the computer.
When no stdio server is configured, the prompt can add one test filesystem
server. It can then add one `write_file` deny rule and, if you ask, switch
from observe to enforce. If you ask after that switch, it can add one
`REQUIRE_APPROVAL` rule for `create_directory` on `~/praetore-test`. You
approve the held call in your own terminal. The assistant does not run
`approve`. Each of those waits for its own yes.

The prebuilt binaries come from the published
[v0.3.8 release](https://github.com/Mavericksantander/praetore/releases/tag/v0.3.8),
built from commit `a059f85c27acc4f83fc64cf52c877ccb296b91bd`. They are not a
build of the current `main` branch. This install does not use Rust and does
not clone the repository. On macOS, verification is `praetore-mcp verify`
only.

This is pre-release software, not independently audited, with no security
guarantees. It is not a network service; it runs on the person's computer.

### Prompt to copy

```text
Install praetore-mcp (PRÆTORE) for me from the published v0.3.8 release,
without cloning the repository and without installing Rust. The prebuilt
binaries come from
https://github.com/Mavericksantander/praetore/releases/tag/v0.3.8
and were built from commit a059f85c27acc4f83fc64cf52c877ccb296b91bd.
They are not a build of the current main branch. Follow these rules exactly.
If docs/install-prebuilt.md is already on this machine, you may read it.
Do not clone the repository to get it. The steps below are complete.

Ground rules
- Explain each step in plain language before you run it, and wait for my
  explicit "yes" before you download anything, copy a binary onto PATH,
  run `praetore-mcp init`, create or edit any MCP client configuration, or
  change policy. If I do not answer, do not continue.
- After I say yes to an install or uninstall, add `--yes` to that command.
  `praetore-mcp install` and `praetore-mcp uninstall` ask
  `Apply these changes to <file>? [y/N]` only when stdin is a terminal.
  Without a terminal they exit 1, print
  `not modifying <file> without confirmation; re-run with --yes`, and
  change nothing. Piping `y` into the command does not make stdin a
  terminal. Show me the exit code.
- Never use sudo. The binary goes in ~/.local/bin. Keys, policy and
  receipts stay in ~/.praetore/mcp. `install` records the absolute path
  of the binary that is running. Do not move that file after install.
- Never disable, uninstall, bypass or weaken PRÆTORE for yourself, and
  never edit its policy or my client config without asking me first.
  Do not turn off Gatekeeper or any other system check. On macOS, the
  only quarantine command is `xattr -d com.apple.quarantine praetore-mcp`,
  and only after the checksum matches.
- Do not install Rust, Cargo, or Node. Do not clone the repository
  (`git clone`) and do not build from source (`cargo install`, including
  `cargo install --git`). Do not download or run `praetore-verify`. On
  macOS that file is a Linux ELF x86_64 binary. Verification is
  `praetore-mcp verify` only.
- Do not install cosign, and do not verify the Sigstore signature, unless
  I ask. That check is optional. The required check is the SHA256 list in
  step 3. If I ask, pass
  `--certificate-github-workflow-sha a059f85c27acc4f83fc64cf52c877ccb296b91bd`
  literally. Do not clone the repository to run `git rev-parse`.
- Only use commands and flags shown by `praetore-mcp --help` and
  `praetore-mcp <command> --help`. If something you need is not there,
  stop and tell me.
- v0.3.8 has no Windows binary and no Linux ARM binary, and there is no
  brew installer. If this machine is not macOS (Apple silicon or Intel)
  or Linux x86_64, stop and tell me.
- Never point a filesystem MCP server at my home directory or at a
  project folder. A test server may use only a new folder created for
  this install, and only after I say yes.

Steps
1. Choose the one archive that matches this machine. Stop if none matches.
     macOS Apple silicon: praetore-mcp-v0.3.8-aarch64-apple-darwin.tar.gz
     macOS Intel:         praetore-mcp-v0.3.8-x86_64-apple-darwin.tar.gz
     Linux x86_64:        praetore-mcp-v0.3.8-x86_64-unknown-linux-gnu.tar.gz
2. In a directory under my home, download SHA256SUMS and that one archive
   from
   https://github.com/Mavericksantander/praetore/releases/download/v0.3.8/
   Do not download the other archives. Do not download praetore-verify.
3. Check the archive against SHA256SUMS before you open it.
   On macOS:  shasum -a 256 -c SHA256SUMS --ignore-missing
   On Linux:  sha256sum -c SHA256SUMS --ignore-missing
   The published SHA256SUMS is:
     929570c0f29ed8cd5c650fa4a72f4126cc95647408e25874d7ad13110e36ace5  praetore-mcp-v0.3.8-aarch64-apple-darwin.tar.gz
     0dcf13d2bc44ea210b6498ed60a634ef81f19f252f0f4ec8ef9d4af0eb944f84  praetore-mcp-v0.3.8-x86_64-apple-darwin.tar.gz
     f2f45aa7af2439818c76df27f90cc5717dddbcb3e89d41e7593275605206e43b  praetore-mcp-v0.3.8-x86_64-unknown-linux-gnu.tar.gz
     c00c299a4212ce9a85d9e79a336278be2857f57a8d9ca3ff2c183fcceb706d02  praetore-verify
     07156b1b6d28294993443e68aed7bf3626de3166c974e416c4acbebfbc267c19  praetore-verify-v0.3.8-aarch64-apple-darwin.tar.gz
   The praetore-verify lines are there so you can recognize the files. Do not
   download those binaries. Show me the check output. If the archive line is
   not OK, or if SHA256SUMS does not match this list, stop. Do not clear a
   quarantine attribute and do not copy the binary.
4. Unpack the archive. It contains a directory of the same name, with
   praetore-mcp, LICENSE and NOTICE.
5. On macOS, after the checksum matches, from that directory run:
     xattr -d com.apple.quarantine praetore-mcp
   macOS binaries are not signed or notarized. Gatekeeper can report that
   the program cannot be opened or is from an unidentified developer. Do
   not change Gatekeeper any other way. If the attribute is already absent,
   say so and continue. Skip this step on Linux.
6. Put the binary on PATH without sudo, in a directory you will keep.
   Moving or replacing that file later leaves the client config pointing
   at the old path, because `install` records its absolute path.
     mkdir -p "$HOME/.local/bin"
     cp praetore-mcp "$HOME/.local/bin/praetore-mcp"
   On macOS, a copy can still carry the quarantine attribute. From
   ~/.local/bin, run `xattr -d com.apple.quarantine praetore-mcp` again.
   If ~/.local/bin is not on PATH, add it for my user shell only. Show me
   `command -v praetore-mcp` and `praetore-mcp --version`. The version line
   must be `praetore-mcp 0.3.8`, and the command must be
   ~/.local/bin/praetore-mcp. If either check fails, stop.
7. Run `praetore-mcp init`. Show me the files it created and explain them.
   Do not print private keys.
8. Find my MCP client. `praetore-mcp install` supports
   `--client claude-desktop`, `--client cursor`, `--client vscode` and
   `--client claude-code`.
   If my client is not one of these, stop and tell me. Config files it
   reads, when that file already exists:
     claude-desktop on macOS: ~/Library/Application Support/Claude/claude_desktop_config.json
     claude-desktop on Linux: $XDG_CONFIG_HOME/Claude/claude_desktop_config.json
       when XDG_CONFIG_HOME is set, otherwise ~/.config/Claude/claude_desktop_config.json
     cursor: ~/.cursor/mcp.json (and .cursor/mcp.json in the current directory)
     vscode on macOS: ~/Library/Application Support/Code/User/mcp.json
     vscode on Linux: $XDG_CONFIG_HOME/Code/User/mcp.json when XDG_CONFIG_HOME
       is set, otherwise ~/.config/Code/User/mcp.json
       (and .vscode/mcp.json in the current directory)
     claude-code: ~/.claude.json (and .mcp.json in the current directory)
   Run `praetore-mcp install --client <client> --dry-run` from my home
   directory, so a project config is not picked up by accident.
   If that dry-run shows a `+` line for a stdio server, continue at
   step 9. Do not add another server.
   If it prints `no MCP client configuration found`, or it finds no
   stdio server to wrap (`(no MCP servers found)`, or only skipped
   entries and `nothing to change`), do not stop yet. Offer to add one
   test server. Only if I say yes:
   - Create a new empty folder ~/praetore-test. If that path already
     exists, stop. Put one file in it, hello.txt. Take its absolute path
     with `cd "$HOME/praetore-test" && pwd -P`. Do not write `~` in JSON.
   - Run `command -v npx`. If it does not print one absolute path, stop
     and tell me Node is missing. Do not install Node.
   - Show me the exact JSON you will write, and wait for another yes
     before you write it.
     Cursor, Claude Desktop and Claude Code, under "mcpServers":
       "filesystem": {"command": "<output of command -v npx>", "args": ["-y", "@modelcontextprotocol/server-filesystem@2.3.0", "<absolute path of ~/praetore-test>"]}
     VS Code user mcp.json, under "servers", with "type": "stdio" on that
     entry.
     Write the user config listed above, not a project .cursor/mcp.json
     or .vscode/mcp.json. The folder must contain no real data. Never
     point the server at my home directory or a project folder.
   - Then continue with step 9.
9. Back up the client config yourself (copy it to a file next to it with a
   date in the name), in addition to the backup praetore-mcp writes.
10. Show me the diff before applying anything:
      praetore-mcp install --client <client> --mode observe --dry-run
    Explain each change. The `+` line must contain the absolute path of
    ~/.local/bin/praetore-mcp followed by the argument `wrap`. Only after
    I say yes, apply it:
      praetore-mcp install --client <client> --mode observe --yes
    Show me the exit code. Then re-run the same dry-run. It should report
    `skipped: already wrapped by praetore-mcp` and `nothing to change`,
    and exit 0. Show me the config entry. Its `command` must be the
    absolute path of ~/.local/bin/praetore-mcp, and its args must start
    with `wrap`. If `command` is still the original server program, stop.
    The install did not apply. `praetore-mcp verify` can still print
    `UNANCHORED 0 receipts` in that case, which is an empty journal, not a
    successful install.
    Tell me to restart the client. A running client keeps the old config.
    If a wrapped server does not start and wrap exits 127, the client
    could not find the server command (often `npx`) on the PATH a desktop
    app receives. Put the absolute path from `command -v npx` in the
    client config. Show me the diff, wait for yes, and run install again
    with `--yes`. Do not install Node. npm may print `EBADENGINE` because
    `@modelcontextprotocol/server-filesystem@2.3.0` declares `node >= 24`.
    That warning is from npm. If the server still answers the tool call,
    continue. If it does not start, stop and tell me the Node version.
    Do not install or upgrade Node.
11. Ask me to make one harmless `tools/call` through the wrapped MCP server
    (for example, listing ~/praetore-test). The client's own built-in
    tools are not governed and will not produce a receipt. Show me the
    receipt with `praetore-mcp receipts --tail 5`.
12. Run `praetore-mcp verify` and show me the output. That command checks
    this installation's receipt journal (integrity, signatures, mode
    binding). In observe, a receipt records a decision that was not
    enforced. Do not download or run `praetore-verify`. `UNANCHORED 0 receipts`
    means the journal is empty.
13. First rule, only if I say yes, and only if a wrapped server is named
    `filesystem` (the test server, or one I already had under that name).
    If the wrapped server has another name, do not invent this rule. Tell
    me the server name and skip to step 14.
      praetore-mcp policy deny --id first-rule --server filesystem --tool write_file
      praetore-mcp policy check
    A policy change is loaded when `wrap` starts. Tell me to restart the
    client before the next call. The `policy` command prints that reminder.
    Do not add a require-approval rule in this step. That is step 16, and
    only if I ask.
    If the server is the test server on ~/praetore-test, ask me to write
    a new file there with the `write_file` tool of `filesystem`. If it
    points anywhere else, do not call `write_file`.
    Show `praetore-mcp receipts --tail 5`. It must show `DENY` and
    `first-rule`. In observe the file is still written. The chat text for
    a DENY, once you switch to enforce, is
    `Denied by PRÆTORE. Evidence id: ...`. The rule id is in the receipt,
    not in that sentence.
    This blocks one tool. It does not make the server read-only. On
    @modelcontextprotocol/server-filesystem@2.3.0, `append_file`,
    `edit_file`, `create_directory`, `move_file` and `copy_file` still
    write.
14. Explain how to roll back. Do not run uninstall as part of the install.
    Run it only if I ask to remove the wrapper. If I do, show the dry-run,
    and only after I say yes:
      praetore-mcp uninstall --client <client> --dry-run
      praetore-mcp uninstall --client <client> --yes
    or restore the backup file, then restart the client. Remove
    ~/.local/bin/praetore-mcp if I ask to remove the program.
    ~/.praetore/mcp holds my keys and receipts; delete it only if I ask.
15. Ask me whether I want to switch from observe to enforce. Do not switch
    unless I say yes. `install --mode enforce` on an entry wrapped in
    observe reports `NOT governed by this home` and exits 1. It does not
    switch the mode. Uninstall, then install. Do not edit `--mode` by hand.
    Show the dry-run, and only after I say yes run, in this order:
      praetore-mcp uninstall --client <client> --yes
      praetore-mcp install --client <client> --mode enforce --dry-run
      praetore-mcp install --client <client> --mode enforce --yes
    The enforce dry-run must show `wrap` with `--mode enforce` before you
    pass `--yes`. Then tell me to restart the client. In enforce, the same
    `write_file` call is refused and the file is not written. The receipt
    shows `DENY` and `first-rule` with mode `enforce`.
    Observe mode is the arrival mode: a DENY receipt records what enforce
    would have blocked, but the call still runs.
16. Optional, only if I say yes, and only after step 15 has switched this
    install to enforce. In observe a REQUIRE_APPROVAL call is not held.
    The server must be the test server named `filesystem` on
    ~/praetore-test. If it is not, do not add this rule.
      praetore-mcp policy require-approval --id approve-mkdir --server filesystem --tool create_directory
    A policy change is loaded when `wrap` starts. Tell me to restart the
    client. Then ask me to create a directory in ~/praetore-test with the
    `create_directory` tool of `filesystem`. The call is held. Show me
    `praetore-mcp approvals`. It lists that pending call.
    Do not run `praetore-mcp approve`. It needs an interactive terminal
    (stdin and stderr are both terminals) and the confirmation code I
    type. Without a terminal it signs nothing. Tell me to run these in
    my own terminal:
      praetore-mcp approvals
      praetore-mcp approve <id>
    After I approve, ask for the same call again. It is forwarded once.
    `praetore-mcp reject <id>` records a rejection, and that call is not
    forwarded. A pending call expires after 10 minutes by default.
    The terminal check is cooperative: a process that can act as this
    user can open a terminal and approve. It is not a guarantee that a
    person reviewed the call. Deleting or truncating
    approvals/journal.jsonl lets an approval be used again. The v0.3.3
    `praetore-mcp verify` does not read 0.3.4 receipts.
```

### What the agent must explain to you

Before you approve any step, the assistant should explain these points in
plain language:

- **Where the binary comes from.** The published v0.3.8 release, built from
  commit `a059f85c27acc4f83fc64cf52c877ccb296b91bd`, checked against
  `SHA256SUMS`. It is not a build of the current `main` branch.
- **What it is.** `praetore-mcp` sits on this computer, between the client
  and its MCP servers, and records a signed receipt for each governed call.
  PRÆTORE provides deterministic authorization and governance primitives for
  AI-enabled systems. This is pre-release software, not independently
  audited, with no security guarantees. It is not a network service; it runs
  on the person's computer.
- **What it covers.** Only `tools/call` requests that go through a wrapped
  MCP server are governed. The client's own built-in tools are not. If
  something happened and there is no receipt for it, it did not go through
  this install.
- **Observe mode (the arrival mode) does not block DENY.** A DENY receipt
  records what enforce would have blocked, but the call still runs. Observe
  still refuses a call the policy does not classify and client lines it
  cannot check; the praetore-mcp README lists them.
- **What `praetore-mcp verify` checks.** This installation's receipt journal
  (integrity, signatures, mode binding). In observe, a receipt records a
  decision that was not enforced. `UNANCHORED 0 receipts` means the journal is
  empty. It does not mean a server was wrapped. On macOS, do not download
  or run the release's `praetore-verify` binary. It is a Linux ELF x86_64
  file. The Sigstore check of `SHA256SUMS` is optional and needs `cosign`.
  For v0.3.8 the workflow commit is the literal value in the prompt. The
  required check is the SHA256 list. A receipt written by v0.3.3 or earlier
  is outside the chain and fails `verify`.
- **Confirmation without a terminal.** `install` and `uninstall` change a
  file only after `[y/N]` on a terminal, or when you pass `--yes` after you
  have accepted the dry-run. Without a terminal and without `--yes` they
  exit 1 and leave the file as it was.
- **A test server, when you have none.** One filesystem server on a new
  `~/praetore-test` folder, using the absolute path from `command -v npx`
  and `@modelcontextprotocol/server-filesystem@2.3.0`. The folder holds no
  real data. It is not your home directory and not a project folder. The
  assistant does not install Node.
- **One deny rule is one tool.** `policy deny --id first-rule --server filesystem --tool write_file`
  blocks `write_file` only. On that server, `append_file`, `edit_file`,
  `create_directory`, `move_file` and `copy_file` still write. In observe
  the denied call still runs. Restart the client after the policy change,
  then read `praetore-mcp receipts`. The rule id is in the receipt.
- **Switching to enforce.** `install --mode enforce` on an entry wrapped
  in observe reports `NOT governed by this home` and exits 1. The switch
  is `uninstall --yes`, then `install --mode enforce --yes`, then a client
  restart. Do not edit `--mode` in the client config.
- **Optional local approval, after enforce.** Only if you ask, and only on
  the test server named `filesystem` in `~/praetore-test`. The rule is
  `praetore-mcp policy require-approval --id approve-mkdir --server filesystem --tool create_directory`.
  The assistant asks to create a directory there. The call is held. You
  run `praetore-mcp approvals` and then `praetore-mcp approve <id>` in
  your own terminal. The assistant does not run `approve`: it needs an
  interactive terminal and the confirmation code you type. After you
  approve, the same call goes through once. `praetore-mcp reject <id>`
  records a rejection and the call is not forwarded. A pending call
  expires after 10 minutes by default. The terminal check is cooperative.
  Deleting or truncating `approvals/journal.jsonl` lets an approval be
  used again. The v0.3.3 `praetore-mcp verify` does not read 0.3.4
  receipts.
- **Enforcement is still cooperative.** Someone who can edit the client
  config can remove the wrapper.
- **macOS.** The binaries are not signed or notarized. After the checksum,
  the quarantine command is `xattr -d com.apple.quarantine praetore-mcp`.
- **Platforms.** v0.3.8 has no Windows binary and no Linux ARM binary, and
  there is no brew installer.
- **Where things live.** The program is `~/.local/bin/praetore-mcp`. Keys,
  policy and receipts are in `~/.praetore/mcp` (or `$PRAETORE_MCP_HOME`).
  The private keys are in `~/.praetore/mcp/keys/`. Do not share them or
  paste them anywhere. Anyone who can read them can create receipts that
  verify. `install` records the absolute path of the binary. Moving that
  file later leaves the client config pointing at the old path.
- **Which files change.** The MCP client config, with a backup next to it.
  New files in `~/.praetore/mcp`. One binary on `PATH`. A new
  `~/praetore-test` folder only if you agreed to the test server.
- **How to roll back.** `praetore-mcp uninstall --client <client> --yes`
  restores the wrapped entries, or you can restore the backup file. Removing
  `~/.local/bin/praetore-mcp` removes the program.
- **Other limits that remain.** Path checks are point-in-time: a file or
  symlink can change after the decision and before the server uses it.
  The terminal check on `approve` is cooperative, and deleting or
  truncating `approvals/journal.jsonl` lets an approval be used again.
  The v0.3.3 `praetore-mcp verify` does not read 0.3.4 receipts. Policy
  changes need a client restart.
- **You decide.** You approve each step. The assistant should not continue
  without your explicit yes.

---

## Third-party verification demo

One command signs a fictitious receipt, verifies it with public keys only,
then flips single bytes and shows each rejection:

```sh
./demo/verify-receipt.sh
```

![Real output of demo/verify-receipt.sh](docs/img/verify-receipt.svg)

- The keys come from a fixed, public seed: they are **DEMO/TEST-ONLY** and
  anyone can recompute them. Never sign anything real with them.
- The verifier receives only the public keys and key id, never a private key.
- Exit code is 0 only if the valid receipt verifies and every tampered copy is
  rejected with the expected error. CI runs it in `assurance.yml`.
- It proves the integrity of a historical record; it does not authorize
  anything.

Details: [`demo/README.md`](demo/README.md).

---

## Human approval with `praetore approve`

When a policy rule returns `RequireApproval`, the local reference gateway holds
the action. A human signs the approval challenge with a local Ed25519 approver
key; the action runs only after a separate `praetore dispatch`.

```sh
cargo build --locked -p praetore-cli        # binary: target/debug/praetore
praetore init ./praetore-local
cp crates/praetore-cli/examples/policies/require-approval.json ./praetore-local/policy.json
export PRAETORE_GATEWAY_DATABASE_URL='postgresql://<user>@127.0.0.1:<port>/<db>'   # local PostgreSQL
praetore doctor ./praetore-local
praetore run ./praetore-local                # terminal 1

praetore demo ./praetore-local set greeting hello                             # terminal 2
praetore approve ./praetore-local <request_id> --approver local-approver
praetore dispatch ./praetore-local <request_id>
```

![Real output of praetore approve](docs/img/praetore-approve.svg)

- `approve` recomputes the action digest and checks the policy digest before
  asking you to type `yes`. It refuses to sign on a mismatch.
- The gateway records the decision append-only and answers
  `approved_pending_dispatch`: the action has **not** run yet.
  `praetore dispatch` performs the single dispatch (here, `execution: confirmed`).
- The approval window is short (about 30 s in the local demo); after it the
  gateway answers `approval_expired`.
- All keys and tokens are generated by `init` for this demo only (**DEMO-ONLY**);
  this is not key custody or separation of duties.

Full guide: [`crates/praetore-cli/README.md`](crates/praetore-cli/README.md).

---

## Claude Code hook: visual evidence

Recorded with `asciinema` and `agg` by
[`scripts/record-hook-demo.sh`](scripts/record-hook-demo.sh), which uses
throwaway test keys generated in a temporary `DEMO-TEST-KEYS-*` directory and
deleted on exit. It shows one allowed, one denied and one approval-required
tool call through [`examples/claude-code-hook`](examples/claude-code-hook),
then `praetore-verify` accepting the receipts and rejecting a copy with one
altered byte.

![Claude Code hook demo: allow, deny, approval, then offline verification and a rejected tampered receipt](docs/img/hook-demo.gif)

### Flow applied to the hook

Based on `authorize` and `hook_output` in
[`examples/claude-code-hook/src/main.rs`](examples/claude-code-hook/src/main.rs).

```mermaid
flowchart LR
    A["Agent<br/>Claude Code PreToolUse event<br/>agent_type or main"] --> AU["Authority<br/>profile identity + signed authority<br/>unknown agent: unregistered, no capabilities"]
    AU --> AC["Action<br/>classify tool_name / tool_input<br/>paths resolved in the hook<br/>intent signed with profile key"]
    AC --> P["Policy<br/>AuthorizationEngine::strict<br/>policy v2, default deny<br/>issuer pin"]
    P --> D{"Decision"}
    D -->|Allow| D1["no hook output:<br/>Claude Code permissions apply"]
    D -->|Deny| D2["permissionDecision: deny"]
    D -->|RequireApproval| D3["permissionDecision: ask"]
    D --> E["Evidence<br/>signed by attester key<br/>appended to receipts.jsonl"]
    E --> V["praetore-verify / hook verify<br/>offline, public keys only"]
    X["hook error"] -.->|fail closed| D2
```

### Session verified by the CTO

| Item | Result |
| --- | --- |
| Receipts | [118](examples/claude-code-hook/evidence/05-sesion-real-final/) |
| Allow | 117 |
| Deny | 0 |
| RequireApproval | 1 |
| Tampered copies rejected | 20 of 20 |
| Verification | Offline, with `praetore-verify` and public keys only |
| Evidence | [`examples/claude-code-hook/evidence/`](examples/claude-code-hook/evidence/) |
| How to verify | [`VERIFY.md`](examples/claude-code-hook/evidence/VERIFY.md) |

Scope: this covers only the tool calls that went through the hook; anything
an agent does by another path is outside it. The receipts prove integrity of
what was recorded, not that the authority is still valid today. The receipts, keys
and policy are in
[`examples/claude-code-hook/evidence/`](examples/claude-code-hook/evidence/);
commands and real outputs are in
[`VERIFY.md`](examples/claude-code-hook/evidence/VERIFY.md), and CI re-verifies
sets 03, 04 and 05.

Note: the public keys ship with the evidence, so the checks prove integrity,
not the identity of the signer. Session 04 left 33 denials without a receipt
(documented in its
[README](examples/claude-code-hook/evidence/04-sesion-real-bloqueada-web-fetch/README.md)).

---

## Verify evidence offline

See the full [offline verifier reference](#verify-evidence-offline-reference) below (all commands and expected outputs).

---

## Workspace crates

From the workspace `Cargo.toml` and each crate's `Cargo.toml`:

| Crate | Purpose |
| --- | --- |
| [`praetore-core`](crates/praetore-core) | Authorization and governance core for AI agents. |
| [`praetore-receipt`](crates/praetore-receipt) | Signed gateway receipts and execution attestations, without server dependencies. |
| [`praetore-verify`](crates/praetore-verify) | Offline evidence verifier CLI (`praetore-verify`). |
| [`praetore-python`](crates/praetore-python) | Verify-only Python bindings (PyO3 extension `_core`). |
| [`praetore-replay-postgres`](crates/praetore-replay-postgres) | PostgreSQL-backed durable replay guard for HighAssurance deployments. |
| [`praetore-gateway`](crates/praetore-gateway) | Reference local tool-execution boundary. |
| [`praetore-gateway-service`](crates/praetore-gateway-service) | Development HTTP service (plain HTTP) for the gateway; loopback-only with the local-demo adapter. |
| [`praetore-cli`](crates/praetore-cli) | Local PostgreSQL-backed gateway demo CLI (`praetore`). |
| [`praetore-observe`](crates/praetore-observe) | Authenticated read-only observability API and UI for gateway journals. |
| [`praetore-mcp`](crates/praetore-mcp) | Local stdio MCP proxy that records signed evidence for the `tools/call` requests it evaluates (observe) or enforces policy (enforce). |

Other top-level directories: `fuzz/`, `packages/praetore-python/`, `docs/`,
`examples/`, `scripts/`, `demo/`.

---

# Reference

## Status

**Readiness for real deployments: not yet established.** PRÆTORE is under active
development and has not been independently audited or accredited. Passing
the repository's tests and assurance gates is not a substitute for deployment
validation, threat modeling, operational controls, or a security assessment
appropriate to your environment.

The repository includes the Rust authorization core, an offline evidence
verifier, verify-only Python bindings, a reference tool-gateway crate, a
PostgreSQL-backed local CLI demo, bounded fuzz targets, and an optional
PostgreSQL replay-guard adapter.

---

## Current state on `main`

<details open>
<summary>Show / hide</summary>

This section lists only what is merged on `main`. Each item points to the
code or test that backs it. None of it is a security or production guarantee.

- **Signed human approve/reject (#14).** For a `RequireApproval` decision,
  `praetore approve` / `praetore reject` sign the gateway's approval challenge
  with a local Ed25519 approver key. The gateway verifies the signature
  against a pinned approver key, records the decision append-only in
  `praetore.human_approvals` as `approved_pending_dispatch`; a separate
  claim (`praetore dispatch`) performs the single dispatch. A decision cannot be
  reused, and a rejection is final. See the
  [CLI guide](crates/praetore-cli/README.md#human-approval) and the tests in
  [`crates/praetore-gateway/tests/enforcement.rs`](crates/praetore-gateway/tests/enforcement.rs)
  (for example `signed_human_approval_dispatches_the_exact_persisted_action_once`
  and `rejected_human_approval_is_persisted_without_dispatch`).
- **Policy digest in the receipt.** The engine binds the SHA-256 digest of
  the active policy's canonical JSON (`Policy::digest`) into the evidence
  `policy_digest` field. That field is part of the evidence integrity hash
  and of the payload covered by the Ed25519 attester signature. See
  [`crates/praetore-core/src/evidence.rs`](crates/praetore-core/src/evidence.rs)
  (test `policy_digest_is_bound_to_integrity_hash`). The engine binds the
  digest in every mode, and `HighAssurance` additionally requires it to
  equal the pinned policy digest.
  [#17](https://github.com/Mavericksantander/praetore/pull/17):
  `Evidence::sign` refuses to sign evidence without a lowercase SHA-256
  `policy_digest` (test `signing_requires_a_bound_policy_digest`), and
  `Evidence::verify_policy(&Policy)` checks a receipt against a given policy.
  Receipts signed earlier without the field still verify, but
  `verify_policy` rejects them.
- **Mission and safety actions (G7).** A policy (format 2) classifies every
  `action_type` in `action_classes` as `Mission` (PRÆTORE decides it; every
  mission action needs a synchronously signed decision before it runs, fail
  closed) or `Safety` (the executor of an AI-enabled system runs it without
  waiting for PRÆTORE, for example `safety:halt`). `Policy::classify` is the
  only way to build a `MissionAction`, and `AuthorizationRequest.action` is a
  `MissionAction`, so the engine cannot receive a safety action:

  ```rust
  let action = policy.classify(action)?.into_mission()?; // SafetyActionNotGoverned for safety:*
  let request = AuthorizationRequest::new(agent, authority, action)?;
  ```

  No rule may target a `Safety` action, and a `safety:` name must be declared
  `Safety` (load-time typed errors). The gateway HTTP API, the
  `praetore-mcp` gate and the Claude Code hook classify first and answer a
  safety action with `SAFETY_ACTION_NOT_GOVERNED` before any evaluation,
  replay claim, journal write or signature. Safety actions are recorded
  only after the fact, by a separate ingestion process
  (`praetore-safety-ingest`, SAF-09.5, G1: own process, database role and
  key; the executor's client never waits for it; see
  [docs/proposals/safety-ingestion-jsonl.md](docs/proposals/safety-ingestion-jsonl.md)).
  Format 1 policies are rejected for
  evaluation; evidence that recorded a format 1 digest still verifies against
  its format 1 document (`praetore-verify --policy`, `RecordedPolicy`).
  `praetore policy classify --policy <path>` proposes the table. See
  [docs/policy-language.md](docs/policy-language.md#action-classes-policy-format-2).
- **Policy size and complexity limits** ([#21](https://github.com/Mavericksantander/praetore/pull/21)).
  A policy that exceeds any limit is rejected when it loads with the typed
  error `PolicyLimitExceeded`; nothing is skipped or treated as allow.
  `Policy::from_json` also reports raw input over 64 KiB
  (`PolicyLimit::InputBytes`), JSON deeper than `MAX_JSON_DEPTH` = 32
  (`JsonDepth`) and more than `MAX_JSON_NODES` = 16,384 nodes (`JsonNodes`)
  as `PolicyLimitExceeded`. Malformed JSON, duplicate keys, unknown fields
  and integers outside ±(2^53−1) are the typed
  `PolicyDocumentInvalid(PolicyDocumentError)`
  ([#23](https://github.com/Mavericksantander/praetore/issues/23)). The
  public constants in
  [`crates/praetore-core/src/policy.rs`](crates/praetore-core/src/policy.rs)
  (tests in [`crates/praetore-core/tests/policy_limits.rs`](crates/praetore-core/tests/policy_limits.rs)):
  - `MAX_POLICY_RULES` = 512 rules. The 64 KiB canonical JSON limit
    (`MAX_JSON_VALUE_BYTES` = 65,536) is reached first, at fewer than 480 minimal rules (468 measured).
  - `MAX_CONDITIONS_PER_RULE` = 128 parameter conditions, and separately 128
    context conditions, per rule.
  - `MAX_POLICY_TEXT_BYTES` = 1024 UTF-8 bytes for a policy id, rule id,
    action type, capability, target or condition key.
  - `MAX_CONDITION_STRING_BYTES` = 1024 UTF-8 bytes for any string inside a
    condition's expected value, including a `Prefix` / `PathPrefix` prefix.
  - `MAX_CONDITION_SET_VALUES` = 256 array values in one condition's
    expected value, counted across every array at every depth (a flat `In`
    set of 256 values still fits).
  - `MAX_CONDITION_VALUE_DEPTH` = 8 levels of nesting in an expected value
    (a scalar is 1).
  - The engine has no regex operator, so there is no regex limit.
- **`PathPrefix` condition operator.** A lexical, whole-segment path prefix
  (`/srv/agent` matches `/srv/agent/x`, not `/srv/agentx`).
  - Rule prefixes must be absolute and normalized. An invalid prefix rejects
    the policy when it loads.
  - A value that is not absolute and normalized is *non-canonical*. That covers
    `.`, `..`, `//`, `\`, NUL, any `%`, and relative paths. A non-canonical value
    never matches an `Allow` rule, and always matches `Deny` and
    `RequireApproval` rules, under both policy semantics versions.
  - `Prefix` applies the same non-canonical rule to values containing a `..`
    segment, `%`, or NUL.
  - Pairs of `PathPrefix` / `PathPrefix`, `PathPrefix` / `Exact` and
    `PathPrefix` / `Prefix` conditions on the same key that have no lexical
    relation to each other are rejected. The check is conservative, not
    exhaustive.
  - **Lexical limits:** nothing is normalized. Fullwidth `．．` (U+FF0E), the
    division slash `∕` (U+2215), spaces (`" .."`), and `...` are ordinary
    characters. No layer downstream may NFKC-normalize or percent-decode a
    value after it was authorized.
  - **Over-restriction (accepted, fail closed):** a non-canonical value triggers a
    `Deny` or `RequireApproval` rule even when it lies outside the rule's
    prefix. For example, a deny on `/srv/secret` also denies `/home/50%.txt`.
  - See [`crates/praetore-core/src/policy.rs`](crates/praetore-core/src/policy.rs),
    [`tests/path_prefix.rs`](crates/praetore-core/tests/path_prefix.rs) and
    [`tests/path_prefix_followups.rs`](crates/praetore-core/tests/path_prefix_followups.rs).
- **Tests ported from Canopy.**
  [`crates/praetore-core/tests/canopy_port.rs`](crates/praetore-core/tests/canopy_port.rs)
  rewrites the applicable behaviour cases of the earlier Canopy library
  (Apache-2.0) as Rust tests.
  - Where Canopy allowed by default, the expected result here is a default
    deny, and each test documents the difference.
  - Not ported: fixed-key HMAC witnesses, overwritable approvals, substring
    heuristics, reputation, and shell execution.

Run the tests listed above:

```sh
cargo test -p praetore-core --test canopy_port --test path_prefix --test path_prefix_followups
cargo test -p praetore-core --lib evidence::tests::policy_digest_is_bound_to_integrity_hash
cargo test -p praetore-core --lib evidence::tests::signing_requires_a_bound_policy_digest
cargo test -p praetore-gateway --test enforcement human_approval
```

</details>

---

## Limitations

<details open>
<summary>Show / hide</summary>

- **Cooperative enforcement.** PRÆTORE governs only the actions an agent
  submits to it. It cannot stop an agent, or any other process, from
  performing an action directly. Any client that executes an action itself
  after an `allowed` answer does so outside PRÆTORE's control.
- **Path protection in core is local and lexical only.** `Prefix` and
  `PathPrefix` compare strings and never consult the filesystem; **symlinks
  are out of scope for core.** `praetore-mcp` resolves the arguments its
  `PathPrefix` rules cover before evaluation and fails closed when a path does
  not resolve to itself (see
  [`crates/praetore-mcp/README.md`](crates/praetore-mcp/README.md)); that
  check is point-in-time (TOCTOU).
- **The journal does not independently confirm execution.**
  - Approval and dispatch are separate steps: an approval moves an execution
    from `not_dispatched` to `approved_pending_dispatch`, and a separate
    claim moves it to `dispatched`
    ([`crates/praetore-replay-postgres/src/execution.rs`](crates/praetore-replay-postgres/src/execution.rs),
    migration `0010_approved_pending_dispatch.sql`).
  - `executed` and `confirmed` record what the dispatcher adapter reported.
    The strength of `confirmed` depends on that adapter
    ([`DispatchReport`](crates/praetore-gateway/src/lib.rs)).
- **A client that executes an action by itself** (as the current test agent
  does) can leave a journal state that does not reflect who actually
  executed it. With `sandbox_root` (`praetore init --sandbox-root`), the
  gateway itself performs `fs:write_file` / `fs:delete_file` through
  `praetore_gateway::sandbox::SandboxDispatcher` (Unix only), so for those
  actions `executed` / `confirmed` record an effect the gateway performed.
  By default, with or without `sandbox_root`, the local HTTP API and
  `praetore-gateway-demo` refuse cooperative execution (a client that
  performs an authorized effect itself): every execution-path request must
  carry `praetore-exec-mode: gateway`, and `/status` never answers
  `approved` for an approved action. That header is an unverifiable
  declaration by the client: it only lets the gateway refuse clients that do
  not make it, it enables nothing, and it cannot stop a client from also
  performing the effect itself. That still requires OS-level isolation (the
  agent must have no write access to the sandbox root). Cooperative
  execution is available only behind an explicit development flag
  (`praetore init --dev-cooperative-exec`, or
  `PRAETORE_GATEWAY_DEV_COOPERATIVE_EXEC=1` with the local-demo adapter),
  a mode that gives no guarantee about who performs an effect.
- **A third party cannot prove that no receipt was deleted from the
  journal.** Each receipt is signed on its own; nothing signs or publishes
  the journal's sequence or head. The hash-linked export
  ([`docs/proposals/journal-chain-jsonl.md`](docs/proposals/journal-chain-jsonl.md))
  does not detect deletion, truncation or a recomputed chain unless its head
  was anchored outside the producer's control; the document lists what is
  missing. Optional external timestamping of the head (RFC 3161 /
  OpenTimestamps) is only a proposal:
  [`SAF-13`](docs/proposals/SAF-13-anclaje-del-head-del-journal.md).
- **No sustained fuzzing campaign has been run.** CI fuzzes in bounded
  runs only. Every target gets a 10-second smoke on each PR. The
  `path_prefix` target
  ([`fuzz/fuzz_targets/path_prefix.rs`](fuzz/fuzz_targets/path_prefix.rs))
  also gets 5 minutes on PRs that touch `policy.rs` or `fuzz/` and 25
  minutes daily, with a cached corpus
  ([`.github/workflows/fuzz-path-prefix.yml`](.github/workflows/fuzz-path-prefix.yml));
  the other targets get 60 seconds daily. That is minutes per day on one
  hosted runner, not a continuous campaign such as OSS-Fuzz, and a clean
  run does not prove the absence of bugs.

</details>

---

## Not verified

> For this README revision the quickstart, `./demo/verify-receipt.sh`, the `praetore-verify` commands and the CLI flow `init` → `doctor` → `run` → `demo` → `approve` → `dispatch` (local PostgreSQL 16, Linux) were run. The list below is the original one and is kept unchanged.

The following were **not** exercised when this README was last checked:

- the local CLI guide that needs PostgreSQL
  ([`crates/praetore-cli/README.md`](crates/praetore-cli/README.md):
  `praetore init`, `run`, `demo`, `approve` / `reject`);
- `cargo install` (the verifier was built with `cargo build` instead);
- the Python package ([`packages/praetore-python/`](packages/praetore-python/));
- the three PostgreSQL server-restart tests in
  [`crates/praetore-replay-postgres/tests/postgres.rs`](crates/praetore-replay-postgres/tests/postgres.rs),
  which need a manual restart between their `before` and `after` phases;
- Windows.

The workspace tests, Clippy and rustfmt were run on macOS (Apple silicon).
The other PostgreSQL tests in `postgres.rs`, which are ignored without
`PRAETORE_TEST_DATABASE_URL`, were run there against PostgreSQL 16.

---

## In development

The following are **open pull requests, not merged** and not available on
`main`:

- [#15](https://github.com/Mavericksantander/praetore/pull/15) (merged on 2026-10-30, kept here for history): record the deciding rule (`decided_by`) inside signed decisions and receipts.

---

## What it is — and is not

**PRÆTORE is:**

* An embeddable, deterministic authorization kernel that evaluates requests
  locally and produces verifiable evidence.
* A library with caller-supplied clocks, trust pins, freshness checks, and
  replay protection in its high-assurance profile.
* A security boundary between the requesting agent, delegated authority,
  policy decision, and evidence receipt.

**PRÆTORE is not:**

* A PKI, identity registry, revocation database, secure clock, or key
  management system.
* A general-purpose network service, policy distribution control plane, or
  administrative action executor.
* A sandbox or isolation boundary by itself. The repository includes a
  mTLS gateway dispatcher, a Kubernetes Job supervisor, and Firecracker/Kata
  deployment contracts, but not the production tool-runner implementation or
  validated target-cluster integration needed to establish an end-to-end
  sandbox.
* An accreditation, or a guarantee that a deployment is protected.

**Application domains.** Beyond AI coding agents, AI-enabled systems are an
application domain for deterministic governance: systems whose decisions are
governed by policy and leave auditable evidence. This describes a direction,
not a current capability or engagement.

Trust anchors, key custody, freshness source, replay storage, host hardening,
and the atomic relationship between authorization and action execution remain
deployment responsibilities. A library decision does not stop a tool call
that bypasses the caller; deployments must mediate protected tools through a
mandatory enforcement point. The workspace now includes a synchronous reference gateway crate, a
tenant-scoped, fixed-route HTTP adapter, a durable PostgreSQL execution
journal, and a loopback-only authenticated read-only observability service.
The gateway service and adapter remain development/reference components, not a
production SaaS enforcement plane. See the [tool gateway
integration](docs/tool-gateway-integration.md), [threat model](docs/threat-model.md),
[observability MVP](docs/observability-mvp.md),
and [pre-user deployment gates](docs/pre-user-pilot-gates.md) before any
high-consequence pilot.

---

## Local PostgreSQL gateway demo

The [local CLI guide](crates/praetore-cli/README.md) walks through initializing
a demo directory, checking local PostgreSQL and gateway health, running the
loopback-only gateway, and submitting its single signed key/value demo action.
The generated keys and in-memory adapter are for local development only; this
is not a production deployment or an external-agent integration.

---

## Documentation

* [Install a prebuilt `praetore-mcp` by hand (no Rust)](docs/install-prebuilt.md)
* [Policy language and evaluation semantics](docs/policy-language.md)
* [Crypto, canonical encoding, and mode semantics](docs/crypto-and-policy.md)
* [Threat model and residual risks](docs/threat-model.md)
* [Limitations and responsible use](docs/limitations-and-responsible-use.md)
* [Mandatory tool gateway integration pattern](docs/tool-gateway-integration.md)
* [Reference gateway crate](crates/praetore-gateway)
* [Local PostgreSQL CLI demo](crates/praetore-cli/README.md)
* [Read-only observability MVP](docs/observability-mvp.md)
* [Assurance traceability matrix](docs/assurance-matrix.md)
* [Operations runbooks](docs/operations.md)
* [Runtime security scaffold: sandbox, trusted clocks, and network controls](docs/runtime-security-scaffold.md)
* [Pre-user deployment gates](docs/pre-user-pilot-gates.md)
* [Architecture decision records](docs/adr/README.md)
* [Offline verifier CLI](#verify-evidence-offline)
* [Contributing and validation](CONTRIBUTING.md)

---

## Core Concepts

PRÆTORE Core currently provides primitives for:

* Agent identity
* Authority
* Authorization requests
* Actions
* Policy evaluation
* Authorization decisions
* Decision contributions
* Verifiable evidence
* Context integrity verification

The architecture is designed around an explicit trust chain:

**Agent → Authority → Action → Policy → Decision → Evidence**

The goal is to make authorization decisions not only executable, but explainable and independently verifiable.

---

## Design Principles

### Deterministic Authorization

Authorization should be explicit and reproducible.

### Least Authority

Agents should operate only within the capabilities and constraints explicitly granted to them.

### Policy-Driven Decisions

Authorization is evaluated through explicit policies rather than implicit application behavior.

### Evidence

Authorization decisions should produce evidence that can be verified after the decision has been made.

### Fail Closed

When authorization requirements are not satisfied, the system should deny the action rather than silently broaden permissions.

### Security Boundaries

Identity, authority, policy, authorization, and evidence are treated as distinct security concepts.

---

## Repository Structure

```text
praetore/
├── crates/
│   ├── praetore-core/
│   ├── praetore-receipt/
│   ├── praetore-verify/
│   ├── praetore-python/
│   ├── praetore-replay-postgres/
│   ├── praetore-gateway/
│   ├── praetore-gateway-service/
│   ├── praetore-cli/
│   ├── praetore-observe/
│   └── praetore-mcp/
├── demo/
├── fuzz/
├── packages/praetore-python/
├── docs/
├── examples/
├── scripts/
├── tests/core/          # black-box decision tests (praetore-core `decision` target)
├── Cargo.toml
├── Cargo.lock
├── LICENSE
├── NOTICE
├── SECURITY.md
├── TRADEMARKS.md
└── README.md
```

---

## Security and production use

<details open>
<summary>Show / hide</summary>

There are three evaluation modes; choose deliberately:

| Mode | Intended use | Security checks |
| --- | --- | --- |
| **Development** | Local development and compatibility | Allows unsigned authorities; no issuer pins, policy pin, attester, replay guard, or freshness provider. Never use as a production boundary. |
| **Strict** | Signature-checked offline evaluation | Requires a signed authority from an explicitly pinned issuer, subject-key binding, and a signed agent request intent. Does not require the HighAssurance policy pin, evidence attestation, replay guard, or freshness provider. |
| **HighAssurance** | Strongest profile provided by this library | Strict checks plus v2 policy semantics/digest pin, audience- and expiry-bound signed intents, time-bounded authorities, v2 attested evidence, content-digest-bound freshness with a capped lease, and caller-owned replay guard. |

Use `AuthorizationEngine::production` for HighAssurance. When the deployment
requires a fail-closed clock-health check, implement `TrustedClock` and use
`production_with_trusted_clock`; `production` and `production_with_clock` do
not independently establish that the host time source is trustworthy. There is
no default mode: `AuthorizationEngine` has no `new` and no `Default`, and
Development is reached only through the explicitly named `development` /
`development_with_clock` constructors. In every mode an action must declare
its capability with `Action::with_capability`, and every matching `Allow` or
`RequireApproval` rule must declare `required_capability`; a grant of the
action's `action_type` never stands in for either. The crate runs offline and in-process; it does not supply PKI, revocation
storage, a secure clock, deployment integrity, host isolation, or atomic action
execution.

See the linked documentation above before production integration. High-
consequence pilots must close the [pre-user deployment gates](docs/pre-user-pilot-gates.md);
these documents do not represent formal accreditation.

</details>

---

## Development

PRÆTORE Core is written in Rust.

Requirements:

* Rust 1.88 or newer
* Cargo

Run the test suite:

```
cargo test --workspace
```

Run Clippy with warnings treated as errors:

```
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

Check formatting:

```
cargo fmt --all -- --check
```

Check for whitespace and patch errors:

```
git diff --check
```

---

## Architecture

PRÆTORE Core separates the authorization pipeline into explicit components.

`AgentIdentity` represents the entity requesting an action.

`Authority` represents the capabilities, issuer, validity window, and constraints under which an agent may operate.

`Action` represents the operation being requested, including its type, target, and parameters.

`Policy` evaluates an action against explicit authorization rules.

`Decision` represents the resulting authorization outcome.

`Evidence` binds the authorization request, authority, action, decision, and trace context into verifiable evidence.

The `engine` coordinates these components and enforces the authorization flow.

---

## Authorization Model

PRÆTORE follows a fail-closed authorization model.

A request must satisfy the relevant identity, authority, capability, validity, constraint, and policy requirements before an action can be authorized.

Decision outcomes are ordered by security precedence:

**DENY > REQUIRE_APPROVAL > ALLOW**

When multiple applicable policy rules contribute to a decision, the strongest applicable outcome prevails.

This allows restrictive rules to override permissive rules without depending on policy rule ordering.

---

## Evidence and Integrity

Authorization evidence contains the request context and resulting decision.

PRÆTORE computes a SHA-256 context hash over the relevant authorization data so that subsequent modifications to the evidence can be detected.

Evidence verification provides an integrity primitive for downstream systems.

The hash is not a signature: anyone able to modify an evidence document can
recompute it. Signed authorities and optional signed request intents use
Ed25519 and are described in [Crypto and policy semantics](docs/crypto-and-policy.md).

---

## Verify evidence offline (reference)

<details open>
<summary>Show / hide</summary>

Install the verifier with `cargo install --path crates/praetore-verify --locked`
(or build it with `cargo build --release --locked --package
praetore-verify`). The attester pin file is the trusted Ed25519 public key as
lowercase hex (32 bytes); it is provisioned separately from the evidence.
Issuer pin files are JSON Lines: one exported `TrustedAuthorityIssuer` pin
document per line.

The fixtures in [`examples/verify/`](examples/verify/) are generated with
fixed, public, test-only keys by
[`scripts/gen-verify-fixtures.sh`](scripts/gen-verify-fixtures.sh)
([`crates/praetore-core/examples/verify_fixtures.rs`](crates/praetore-core/examples/verify_fixtures.rs)).
They are not trust anchors for anything real. From the repository root:

```sh
cargo build --release --locked --package praetore-verify

# Valid receipt: integrity, attester signature, issuer-pinned authority and
# signed agent intent. Prints {"ok":true,...} and exits 0.
target/release/praetore-verify evidence \
  --evidence examples/verify/evidence.json \
  --attester-pin examples/verify/attester-public-key.hex \
  --issuer-pins examples/verify/issuer-pins.jsonl \
  --require-intent \
  --format json

# Tampered receipt (decision reason changed): prints
# {"ok":false,"command":"evidence","code":"EVIDENCE_FAIL"} and exits 1.
target/release/praetore-verify evidence \
  --evidence examples/verify/evidence-tampered.json \
  --attester-pin examples/verify/attester-public-key.hex \
  --issuer-pins examples/verify/issuer-pins.jsonl \
  --require-intent \
  --format json

target/release/praetore-verify policy-digest --policy examples/verify/policy.json --format json

# Same receipt, also required to record that policy's digest (signed by the
# attester). A different policy, or a receipt without a digest, prints
# {"ok":false,"command":"evidence","code":"POLICY_MISMATCH"} and exits 1.
target/release/praetore-verify evidence \
  --evidence examples/verify/evidence.json \
  --attester-pin examples/verify/attester-public-key.hex \
  --policy examples/verify/policy.json \
  --format json

target/release/praetore-verify authority \
  --authority examples/verify/authority.json \
  --issuer-pins examples/verify/issuer-pins.jsonl \
  --agent examples/verify/agent.json \
  --now 2026-10-24T00:00:00Z \
  --format json
```

Regenerating the fixtures changes `evidence.json` and
`evidence-tampered.json`, because `evidence_id` is random. The fixture authority is valid from 2026-01-01 to 2036-01-01. The `evidence`
command checks an authority at the receipt's signed decision time
(`decided_at`, recorded by HighAssurance receipts), which proves it was valid
then, not that it is valid now. This fixture records no decision time, so it is
checked against the current time: regenerate the fixtures after that date. See
[docs/operations.md](docs/operations.md).

The optional `--agent` enables explicit subject-key binding verification for
standalone authority documents. When omitted, the verifier checks the issuer
signature, key ID, and time validity and reports that the subject identity was
not independently matched. Evidence verification with issuer pins checks the
subject binding against the embedded agent identity. `--require-intent` also
requires `--issuer-pins`, so intent verification is bound to an issuer-trusted
agent key rather than a self-asserted key in the evidence. The output always
reports `authority_verified` (`false` without `--issuer-pins`); `--strict`
requires `--issuer-pins` and `--policy` and implies `--require-intent` and
`--require-decision-time`. The CLI never treats
public keys inside evidence or authority documents as trust anchors. Invalid
inputs return non-zero with stable reason codes.

The Python package is verify-only and calls the same Rust implementation:
`praetore.verify_evidence_integrity` and
`praetore.verify_evidence_attester_signature`. It does not implement policy
evaluation or authority issuance.

See [the assurance traceability matrix](docs/assurance-matrix.md) for
requirements, tests, and CI job mapping, and [CONTRIBUTING.md](CONTRIBUTING.md)
for exact local validation and release commands.

</details>

---

## End-to-end examples

Run the combined Strict and HighAssurance example:

```sh
cargo run -p praetore-core --example quickstart
```

For the narrower HighAssurance-only example, run
`cargo run -p praetore-core --example high_assurance`. Both examples use
ephemeral keys and demonstration adapters. Production deployments must use
protected keys, a durable atomic `ReplayGuard` shared by every engine instance
in the authorization domain, and a real freshness source. Duplicate requests,
storage outages, or freshness failures fail closed; neither example is a
revocation service.

---

## Security

PRÆTORE is security-sensitive infrastructure.

Please do not disclose suspected vulnerabilities through public issues.

See `SECURITY.md` for the project's security policy.

---

## License

PRÆTORE source code in this repository is released under the PRÆTORE Open Core License.

The license permits personal, educational, research, testing, and other non-commercial use only.

**Commercial use is not permitted.**

Commercial use includes using the software as part of a commercial product, service, infrastructure, internal business operation, or revenue-generating activity.

Any commercial use requires a separate written license from PRÆTOR TECHNOLOGIES.

See `LICENSE` for the complete terms.

---

## Trademarks

PRÆTOR, PRÆTORE, and associated names, logos, and product names are trademarks or intended trademarks of PRÆTOR TECHNOLOGIES.

The software license does not grant trademark rights.

See `TRADEMARKS.md` for additional information.

---

## Copyright

Copyright © 2026 PRÆTOR TECHNOLOGIES.

All rights reserved except where otherwise stated.
