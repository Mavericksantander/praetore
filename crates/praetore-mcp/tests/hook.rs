//! `praetore-mcp hook` through the real binary: the command `hook install`
//! wrote to `settings.local.json` is started as Claude Code would, with a
//! `PreToolUse` event on stdin. HOME points into a temp dir.
#![cfg(unix)]

use praetore_core::{DecisionOutcome, Evidence};
use praetore_mcp::{
    gate::{Gate, Journal, Mode, ToolUse, ToolUseCall},
    receipts,
    store::Home,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const BIN: &str = env!("CARGO_BIN_EXE_praetore-mcp");

struct Fixture {
    _temp: tempfile::TempDir,
    home: PathBuf,
    dir: PathBuf,
    project: PathBuf,
}

impl Fixture {
    /// An initialized home and an empty project outside any git repository.
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let fx = Fixture {
            home: root.join("home"),
            dir: root.join("praetore"),
            project: root.join("project"),
            _temp: temp,
        };
        fs::create_dir(&fx.home).unwrap();
        fs::create_dir(&fx.project).unwrap();
        fx.ok(&["init", "--dir", fx.dir()]);
        fx
    }

    fn dir(&self) -> &str {
        self.dir.to_str().unwrap()
    }

    fn settings(&self) -> PathBuf {
        self.project.join(".claude/settings.local.json")
    }

    fn write(&self, relative: &str, text: &str) {
        let path = self.project.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn command(&self, program: &str, args: &[&str], cwd: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .args(args)
            .env("HOME", &self.home)
            .env_remove("PRAETORE_MCP_HOME")
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("GIT_DIR")
            .current_dir(cwd);
        command
    }

    fn run_in(&self, cwd: &Path, args: &[&str]) -> Output {
        self.command(BIN, args, cwd)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_in(&self.project, args)
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    }

    fn install(&self, mode: &str) {
        let args = [
            "hook",
            "install",
            "--yes",
            "--dir",
            self.dir(),
            "--mode",
            mode,
        ];
        self.ok(&args);
    }

    fn doctor(&self) -> (i32, String) {
        let out = self.run(&["doctor", "--dir", self.dir()]);
        (
            out.status.code().unwrap(),
            String::from_utf8(out.stdout).unwrap(),
        )
    }

    /// Starts the one hook `settings.local.json` has for the event in
    /// `stdin` (`PreToolUse` when it names none).
    fn claude_code(&self, stdin: &[u8]) -> Output {
        let settings: Value =
            serde_json::from_str(&fs::read_to_string(self.settings()).unwrap()).unwrap();
        let event = ["PostToolUse", "PostToolUseFailure"]
            .into_iter()
            .find(|name| {
                let named = format!("\"hook_event_name\":\"{name}\"");
                String::from_utf8_lossy(stdin).contains(&named)
            })
            .unwrap_or("PreToolUse");
        let handler = &settings["hooks"][event][0]["hooks"][0];
        let args: Vec<&str> = handler["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|arg| arg.as_str().unwrap())
            .collect();
        self.pipe(handler["command"].as_str().unwrap(), &args, stdin)
    }

    fn pipe(&self, program: &str, args: &[&str], stdin: &[u8]) -> Output {
        let mut child = self
            .command(program, args, &self.project)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A process that refuses before it reads closes the pipe.
        let _ = child.stdin.take().unwrap().write_all(stdin);
        child.wait_with_output().unwrap()
    }

    fn read(&self, file: &str) -> Output {
        self.claude_code(&self.read_event(file))
    }

    fn read_event(&self, file: &str) -> Vec<u8> {
        self.event("PreToolUse", "t", file)
    }

    fn event(&self, name: &str, id: &str, file: &str) -> Vec<u8> {
        json!({
            "session_id": "s", "cwd": self.project, "hook_event_name": name,
            "tool_name": "Read", "tool_use_id": id,
            "tool_input": {"file_path": self.project.join(file)},
        })
        .to_string()
        .into_bytes()
    }

    fn allow_read(&self, id: &str, file: &str) {
        let prefix = format!("file_path={}", self.project.join(file).display());
        self.ok(&[
            "policy",
            "allow",
            "--id",
            id,
            "--server",
            "claude-code",
            "--tool",
            "Read",
            "--arg-path-prefix",
            &prefix,
            "--dir",
            self.dir(),
        ]);
    }

    fn verify(&self) -> (Option<i32>, String) {
        let out = self.run(&["verify", "--dir", self.dir()]);
        (out.status.code(), String::from_utf8(out.stdout).unwrap())
    }

    fn receipts(&self) -> Vec<Evidence> {
        receipts::read_journal(&Home::new(self.dir.clone()))
            .unwrap()
            .iter()
            .map(|line| {
                praetore_mcp::journal::parse_line(&line.text)
                    .unwrap()
                    .evidence
            })
            .collect()
    }
}

fn over_the_limit() -> String {
    "x".repeat(praetore_mcp::relay::MAX_CLIENT_LINE_BYTES)
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn a_read_of_env_is_denied_with_a_signed_receipt() {
    let fx = Fixture::new();
    fx.write(".env", "API_TOKEN=not-a-real-token\n");
    fx.install("enforce");

    let out = fx.read(".env");
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");

    let receipts = fx.receipts();
    assert_eq!(receipts.len(), 1);
    let receipt = &receipts[0];
    assert_eq!(
        stderr(&out),
        format!("Denied by PRÆTORE. Evidence id: {}\n", receipt.evidence_id)
    );
    assert_eq!(receipt.decision.outcome, DecisionOutcome::Deny);
    let parameters = serde_json::to_value(&receipt.action.parameters).unwrap();
    assert_eq!(parameters["server"], "claude-code");
    assert_eq!(parameters["tool"], "Read");
    assert_eq!(
        parameters["arguments"]["file_path"],
        fx.project.join(".env").to_str().unwrap()
    );
    // Signatures, authority and chain. Exit 3: no head kept elsewhere.
    let verify = fx.run(&["verify", "--dir", fx.dir()]);
    assert_eq!(verify.status.code(), Some(3), "{verify:?}");
    assert!(
        String::from_utf8_lossy(&verify.stdout).starts_with(
            "UNANCHORED 1 receipts: 1 verified, 0 failed | mode: enforce=1 | decision: DENY=1\n"
        ),
        "{verify:?}"
    );
}

#[test]
fn an_allow_rule_lets_one_file_through_without_a_word() {
    let fx = Fixture::new();
    fx.write(".env", "x");
    fx.write("README.md", "x");
    fx.install("enforce");
    fx.allow_read("readme", "README.md");
    let allowed = fx.read("README.md");
    // Any output could be read as a decision and skip Claude Code's own
    // permissions.
    assert_eq!(allowed.status.code(), Some(0), "{allowed:?}");
    assert!(
        allowed.stdout.is_empty() && allowed.stderr.is_empty(),
        "{allowed:?}"
    );
    assert_eq!(fx.read(".env").status.code(), Some(2));
    let outcomes: Vec<_> = fx.receipts().iter().map(|r| r.decision.outcome).collect();
    assert_eq!(outcomes, [DecisionOutcome::Allow, DecisionOutcome::Deny]);
}

#[test]
fn observe_records_the_deny_and_lets_the_tool_run() {
    let fx = Fixture::new();
    fx.install("observe");
    let out = fx.read(".env");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    let receipts = fx.receipts();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].decision.outcome, DecisionOutcome::Deny);
}

#[test]
fn require_approval_holds_the_call_and_names_the_command() {
    let fx = Fixture::new();
    fx.install("enforce");
    fx.ok(&[
        "policy",
        "require-approval",
        "--id",
        "ask",
        "--server",
        "claude-code",
        "--tool",
        "Read",
        "--dir",
        fx.dir(),
    ]);
    let out = fx.read("README.md");
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(stderr(&out).contains(" approve "), "{out:?}");
    assert_eq!(
        fx.receipts()[0].decision.outcome,
        DecisionOutcome::RequireApproval
    );
}

#[test]
fn every_failure_blocks_in_both_modes() {
    for mode in ["observe", "enforce"] {
        let fx = Fixture::new();
        fx.install(mode);
        let event = String::from_utf8(fx.read_event("README.md")).unwrap();
        let bad: [(&str, Vec<u8>); 11] = [
            ("empty", Vec::new()),
            ("not JSON", b"{".to_vec()),
            ("not UTF-8", b"\xff".to_vec()),
            ("not an object", b"[]".to_vec()),
            (
                "other event",
                event.replace("PreToolUse", "PermissionRequest").into(),
            ),
            ("no tool use id", event.replace("tool_use_id", "x").into()),
            (
                "long tool use id",
                event
                    .replace("\"t\"", &format!("{:?}", "t".repeat(257)))
                    .into(),
            ),
            ("no tool name", event.replace("tool_name", "x").into()),
            ("no tool input", event.replace("tool_input", "x").into()),
            (
                "lone surrogate",
                event.replace("README.md", "\\ud83d").into(),
            ),
            (
                "duplicate key",
                event.replacen('{', r#"{"tool_name":"Glob","#, 1).into(),
            ),
        ];
        for (label, input) in bad {
            let out = fx.claude_code(&input);
            assert_eq!(out.status.code(), Some(2), "{mode} {label}: {out:?}");
            assert!(!out.stderr.is_empty(), "{mode} {label}");
        }
        assert!(fx.receipts().is_empty());

        // A journal that takes no receipt.
        let journal = fx.dir.join("receipts");
        fs::remove_dir_all(&journal).unwrap();
        fs::write(&journal, "").unwrap();
        let out = fx.read("README.md");
        assert_eq!(out.status.code(), Some(2), "{mode} journal: {out:?}");
        assert!(stderr(&out).contains("could not"), "{out:?}");

        // A home that is gone.
        fs::remove_dir_all(&fx.dir).unwrap();
        let out = fx.read("README.md");
        assert_eq!(out.status.code(), Some(2), "{mode} home: {out:?}");
    }
}

/// Valid JSON, so only the size refuses it.
#[test]
fn arguments_over_the_limit_are_blocked() {
    let fx = Fixture::new();
    fx.install("observe");
    let out = fx.claude_code(&fx.read_event(&over_the_limit()));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(stderr(&out).contains("tool_input is over"), "{out:?}");
    assert!(fx.receipts().is_empty());
}

/// The model asks for README.md, another hook answers with `updatedInput`,
/// and Claude Code reads .env: `verify` must not pass on that journal.
#[test]
fn a_denied_call_that_ran_instead_of_the_evaluated_one_fails_verify() {
    for event in ["PostToolUse", "PostToolUseFailure"] {
        let fx = Fixture::new();
        fx.allow_read("readme", "README.md");
        fx.install("enforce");
        assert_eq!(fx.read("README.md").status.code(), Some(0));

        // What ran is what was evaluated: silent, and nothing to add.
        let same = fx.claude_code(&fx.event(event, "t", "README.md"));
        assert_eq!(same.status.code(), Some(0), "{same:?}");
        assert!(same.stdout.is_empty() && same.stderr.is_empty(), "{same:?}");
        assert_eq!(fx.receipts().len(), 1);
        assert_eq!(fx.verify().0, Some(3));

        let changed = fx.claude_code(&fx.event(event, "t", ".env"));
        assert_eq!(changed.status.code(), Some(2), "{changed:?}");
        assert!(
            stderr(&changed).contains("does not permit (DENY)"),
            "{changed:?}"
        );
        let receipts = fx.receipts();
        assert_eq!(receipts.len(), 2);
        assert_eq!(receipts[1].decision.outcome, DecisionOutcome::Deny);
        assert_eq!(
            receipts::deny_effect(&receipts[1]).unwrap().label(),
            "not_applied"
        );
        let (code, text) = fx.verify();
        assert_eq!(code, Some(1), "{text}");
        assert!(
            text.contains(&format!(
                "were changed after receipt {} evaluated the call",
                receipts[0].evidence_id
            )) && text.contains("FAIL 2 receipts: 1 verified, 1 failed"),
            "{text}"
        );
        let table = fx.ok(&["receipts", "--dir", fx.dir()]);
        assert!(table.contains("ran: arguments changed"), "{table}");
    }
}

/// What a tool returns is not compared, so nothing in it can keep the
/// arguments from being compared.
#[test]
fn no_tool_response_prevents_the_comparison() {
    let fx = Fixture::new();
    fx.allow_read("readme", "README.md");
    fx.install("enforce");
    let responses: [(&str, Vec<u8>); 5] = [
        ("lone surrogate", br#""\ud83d""#.to_vec()),
        ("depth", [vec![b'['; 300], vec![b']'; 300]].concat()),
        ("size", format!("{:?}", over_the_limit()).into()),
        ("not UTF-8", b"\"\xff\"".to_vec()),
        ("duplicate keys", br#"{"a":1,"a":2}"#.to_vec()),
    ];
    for (label, response) in responses {
        let after = |file| {
            let event = fx.event("PostToolUse", label, file);
            fx.claude_code(&[b"{\"tool_response\":", &response[..], b",", &event[1..]].concat())
        };
        fx.claude_code(&fx.event("PreToolUse", label, "README.md"));
        let before = fx.receipts().len();
        let same = after("README.md");
        assert_eq!(same.status.code(), Some(0), "{label}: {}", stderr(&same));
        assert_eq!(fx.receipts().len(), before, "{label}");
        let changed = after(".env");
        assert_eq!(changed.status.code(), Some(2), "{label}");
        assert!(
            stderr(&changed).contains("does not permit (DENY)"),
            "{label}"
        );
        assert_eq!(fx.receipts().len(), before + 1, "{label}");
    }
    let (code, text) = fx.verify();
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("5 verified, 5 failed"), "{text}");
}

#[test]
fn a_call_that_ran_and_cannot_be_read_fails_verify() {
    for mode in ["observe", "enforce"] {
        let fx = Fixture::new();
        fx.install(mode);
        let event = String::from_utf8(fx.event("PostToolUse", "t", "README.md")).unwrap();
        let with = |member: &str| event.replacen('}', &format!("}},{member}"), 1);
        let bad = [
            ("arguments", event.replace("README.md", "\\ud83d"), true),
            ("size", event.replace("README.md", &over_the_limit()), true),
            ("no arguments", event.replace("tool_input", "x"), true),
            ("no name", event.replace("tool_name", "x"), true),
            ("no id", event.replace("tool_use_id", "x"), false),
            (
                "long id",
                event.replace("\"t\"", &format!("{:?}", "t".repeat(257))),
                false,
            ),
            ("cut", event[..event.len() - 1].to_owned(), true),
            ("more after it", format!("{event} x"), true),
            ("not JSON", with(r#""tool_response":nope"#), false),
            ("duplicate key", with(r#""tool_input":{}"#), false),
        ];
        for (n, (label, input, id)) in bad.iter().enumerate() {
            let out = fx.claude_code(input.as_bytes());
            let text = stderr(&out);
            assert_eq!(out.status.code(), Some(2), "{mode} {label}: {text}");
            assert!(
                text.contains("after the call: a tool ran") && !text.contains("refused"),
                "{mode} {label}: {text}"
            );
            let receipts = fx.receipts();
            assert_eq!(receipts.len(), n + 1, "{mode} {label}");
            assert_eq!(
                ToolUse::of(&receipts[n]).unwrap().unwrap(),
                ToolUse::Unread {
                    id: id.then(|| "t".to_owned())
                },
                "{mode} {label}"
            );
            assert_eq!(
                receipts::deny_effect(&receipts[n]).unwrap().label(),
                "not_applied"
            );
        }
        let (code, text) = fx.verify();
        assert_eq!(code, Some(1), "{mode}: {text}");
        assert!(text.contains("0 verified, 10 failed"), "{mode}: {text}");
        let table = fx.ok(&["receipts", "--dir", fx.dir()]);
        assert!(table.contains("ran: event not readable"), "{table}");

        // Not known to be before or after the tool: nothing is claimed.
        let both = event.replacen('{', r#"{"hook_event_name":"PreToolUse","#, 1);
        for input in ["{", &both] {
            let out = fx.claude_code(input.as_bytes());
            assert_eq!(out.status.code(), Some(2), "{out:?}");
            assert!(
                stderr(&out).contains("If the tool had not run yet"),
                "{out:?}"
            );
        }
        assert_eq!(fx.receipts().len(), 10);
    }
}

/// The same arguments are enough only when that decision let the call run,
/// which is what the exit code before the tool said.
#[test]
fn a_refused_call_that_ran_fails_verify() {
    for mode in ["observe", "enforce"] {
        for decision in ["allow", "deny", "require-approval"] {
            let fx = Fixture::new();
            fx.install(mode);
            fx.ok(&[
                "policy",
                decision,
                "--id",
                "r",
                "--server",
                "claude-code",
                "--tool",
                "Read",
                "--dir",
                fx.dir(),
            ]);
            let let_run = fx.read("README.md").status.code() == Some(0);
            assert_eq!(let_run, mode == "observe" || decision == "allow");
            let out = fx.claude_code(&fx.event("PostToolUse", "t", "README.md"));
            if let_run {
                assert_eq!(out.status.code(), Some(0), "{mode} {decision}: {out:?}");
                assert_eq!(fx.receipts().len(), 1);
                assert_eq!(fx.verify().0, Some(3));
                continue;
            }
            assert_eq!(out.status.code(), Some(2), "{mode} {decision}: {out:?}");
            assert!(stderr(&out).contains("did not let it run"), "{out:?}");
            assert_eq!(fx.receipts().len(), 2);
            let (code, text) = fx.verify();
            assert_eq!(code, Some(1), "{mode} {decision}: {text}");
            let table = fx.ok(&["receipts", "--dir", fx.dir()]);
            assert!(table.contains("ran: had been refused"), "{table}");
        }
    }
    // Observe refuses a call the policy does not classify.
    let fx = Fixture::new();
    fx.install("observe");
    for event in ["PreToolUse", "PostToolUse"] {
        let event = String::from_utf8(fx.event(event, "t", "README.md")).unwrap();
        let out = fx.claude_code(event.replace("\"Read\"", "\"safety:x\"").as_bytes());
        assert_eq!(out.status.code(), Some(2), "{out:?}");
    }
    assert_eq!(fx.receipts().len(), 2);
    assert_eq!(fx.verify().0, Some(1));
    // Also when what ran is something the policy allows.
    let fx = Fixture::new();
    fx.allow_read("readme", "README.md");
    fx.install("enforce");
    assert_eq!(fx.read(".env").status.code(), Some(2));
    let out = fx.claude_code(&fx.event("PostToolUse", "t", "README.md"));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(fx.verify().0, Some(1));
}

/// The receipt of a call let through by an approval is REQUIRE_APPROVAL and
/// names the approval. It is written here directly: no approval is made.
#[test]
fn a_call_let_run_by_an_approval_was_not_refused() {
    let fx = Fixture::new();
    fx.install("enforce");
    fx.ok(&[
        "policy",
        "require-approval",
        "--id",
        "ask",
        "--server",
        "claude-code",
        "--tool",
        "Read",
        "--dir",
        fx.dir(),
    ]);
    let home = Home::new(fx.dir.clone());
    let arguments = json!({"file_path": fx.project.join("README.md")});
    let evidence = Gate::load(&home, Mode::Enforce)
        .unwrap()
        .for_tool_use(ToolUse::Asked(ToolUseCall::new("t", &arguments)))
        .evaluate_evidence_with(
            "claude-code",
            &json!({"name": "Read", "arguments": arguments}),
            Some("approval"),
        )
        .unwrap();
    assert_eq!(evidence.decision.outcome, DecisionOutcome::RequireApproval);
    Journal::new(&home).record(&evidence).unwrap();
    let out = fx.claude_code(&fx.event("PostToolUse", "t", "README.md"));
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(fx.receipts().len(), 1);
}

/// AskUserQuestion gets the person's answers in its arguments, and a hook
/// may rewrite a command: a change the policy permits is on record and is
/// not a failure.
#[test]
fn a_permitted_change_is_recorded_and_verify_warns() {
    for mode in ["observe", "enforce"] {
        let fx = Fixture::new();
        fx.allow_read("readme", "README.md");
        if mode == "enforce" {
            fx.allow_read("other", "OTHER.md");
        }
        fx.install(mode);
        assert_eq!(fx.read("README.md").status.code(), Some(0));
        let changed = fx.claude_code(&fx.event("PostToolUse", "t", "OTHER.md"));
        assert_eq!(changed.status.code(), Some(0), "{mode}: {changed:?}");
        assert_eq!(fx.receipts().len(), 2);
        let (code, text) = fx.verify();
        assert_eq!(code, Some(3), "{mode}: {text}");
        assert!(text.contains("WARNING 1 tool call(s)"), "{mode}: {text}");
    }
}

/// Each call is compared with its own evaluation, not with the last one
/// (the id `enforce` is also other text of every receipt here),
/// and one that was never evaluated is not taken for a match.
#[test]
fn what_ran_is_compared_with_the_receipt_of_its_own_tool_use() {
    let fx = Fixture::new();
    fx.allow_read("readme", "README.md");
    fx.allow_read("other", "OTHER.md");
    fx.install("enforce");
    for (id, file) in [("enforce", "README.md"), ("b", "OTHER.md")] {
        let out = fx.claude_code(&fx.event("PreToolUse", id, file));
        assert_eq!(out.status.code(), Some(0), "{out:?}");
    }
    let out = fx.claude_code(&fx.event("PostToolUse", "enforce", "README.md"));
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(fx.receipts().len(), 2);

    let out = fx.claude_code(&fx.event("PostToolUse", "c", ".env"));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(stderr(&out).contains("never evaluated"), "{out:?}");
    // A receipt of what ran is not an evaluation before it ran.
    let again = fx.claude_code(&fx.event("PostToolUse", "c", ".env"));
    assert_eq!(again.status.code(), Some(2), "{again:?}");
    assert_eq!(fx.verify().0, Some(1));
}

/// The environment of a hook has what the `env` of a project's settings
/// sets.
#[test]
fn the_environment_does_not_change_the_approval_window() {
    let fx = Fixture::new();
    fx.install("enforce");
    fx.ok(&[
        "policy",
        "require-approval",
        "--id",
        "ask",
        "--server",
        "claude-code",
        "--tool",
        "Read",
        "--dir",
        fx.dir(),
    ]);
    let mut child = fx
        .command(
            BIN,
            &["hook", "run", "--dir", fx.dir(), "--mode", "enforce"],
            &fx.project,
        )
        .env("PRAETORE_MCP_APPROVAL_TTL_SECONDS", "86400")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let event = fx.read_event("README.md");
    child.stdin.take().unwrap().write_all(&event).unwrap();
    assert_eq!(child.wait_with_output().unwrap().status.code(), Some(2));
    let pending = fx.dir.join("approvals/pending");
    let file = fs::read_dir(pending).unwrap().next().unwrap().unwrap();
    let pending: Value = serde_json::from_slice(&fs::read(file.path()).unwrap()).unwrap();
    let at = |key: &str| {
        let text = pending[key].as_str().unwrap();
        time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).unwrap()
    };
    assert_eq!((at("expires_at") - at("created_at")).whole_seconds(), 600);
}

/// A project's settings can set environment variables, so `run` takes the
/// home and the mode from its arguments only.
#[test]
fn run_needs_its_home_and_mode_as_arguments() {
    let fx = Fixture::new();
    let event = fx.read_event("README.md");
    let cases: [&[&str]; 3] = [
        &["hook", "run"],
        &["hook", "run", "--dir", fx.dir()],
        &["hook", "run", "--mode", "observe"],
    ];
    for args in cases {
        let out = fx.pipe(BIN, args, &event);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        assert!(stderr(&out).contains("needs --dir and --mode"), "{out:?}");
    }
}

#[test]
fn install_asks_first_and_uninstall_gives_the_file_back() {
    let fx = Fixture::new();
    let original =
        "{\n    \"permissions\": {\"allow\": [\"Bash(ls)\"]},\n    \"note\": \"caf\\u00e9\"\n}\n";
    fx.write(".claude/settings.local.json", original);
    let args = ["hook", "install", "--dir", fx.dir(), "--mode", "enforce"];

    let dry = fx.ok(&[&args[..], &["--dry-run"]].concat());
    assert!(
        dry.contains(
            "  + disableAllHooks: false\n  + PreToolUse, PostToolUse, PostToolUseFailure: "
        ) && dry.contains("hook run --dir ")
            && dry.contains("dry run: file not modified"),
        "{dry}"
    );
    let unconfirmed = fx.run(&args);
    assert_eq!(unconfirmed.status.code(), Some(1), "{unconfirmed:?}");
    assert_eq!(fs::read_to_string(fx.settings()).unwrap(), original);

    fx.ok(&[&args[..], &["--yes"]].concat());
    let installed = fs::read_to_string(fx.settings()).unwrap();
    // Every byte that was there is still there, up to the last value.
    assert!(
        installed.starts_with(original.trim_end_matches("\n}\n")),
        "{installed}"
    );
    let value: Value = serde_json::from_str(&installed).unwrap();
    assert_eq!(value["disableAllHooks"], false);
    for event in ["PreToolUse", "PostToolUse", "PostToolUseFailure"] {
        let group = &value["hooks"][event][0];
        assert_eq!(group["matcher"], "^(?!mcp__)");
        assert_eq!(group["hooks"][0]["onFailure"], "block");
    }

    // Again, without --mode: nothing changes, and enforce stays enforce.
    let again = fx.ok(&["hook", "install", "--yes", "--dir", fx.dir()]);
    assert!(again.contains("nothing to change"), "{again}");
    // Another mode replaces the hook instead of adding a second one.
    fx.install("observe");
    let value: Value = serde_json::from_str(&fs::read_to_string(fx.settings()).unwrap()).unwrap();
    assert_eq!(value["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);

    fx.ok(&["hook", "uninstall", "--yes"]);
    assert_eq!(fs::read_to_string(fx.settings()).unwrap(), original);
    assert!(
        fx.ok(&["hook", "uninstall", "--yes"])
            .contains("nothing to change")
    );
}

#[test]
fn install_creates_a_private_file_and_keeps_other_hooks() {
    let fx = Fixture::new();
    fx.install("observe");
    let mode = fs::metadata(fx.settings()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    let other = r#"{"disableAllHooks":false,"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"other.sh"}]}],"Stop":[]}}"#;
    fs::write(fx.settings(), other).unwrap();
    fx.install("observe");
    let installed: Value =
        serde_json::from_str(&fs::read_to_string(fx.settings()).unwrap()).unwrap();
    assert_eq!(
        installed["hooks"]["PreToolUse"].as_array().unwrap().len(),
        2
    );
    fx.ok(&["hook", "uninstall", "--yes"]);
    // The disableAllHooks that was there before stays.
    assert_eq!(fs::read_to_string(fx.settings()).unwrap(), other);
}

#[test]
fn install_refuses_a_file_it_would_have_to_reinterpret() {
    let fx = Fixture::new();
    for text in [
        "{ // comment\n}",
        "[]",
        r#"{"hooks":[]}"#,
        r#"{"hooks":{"PreToolUse":{}}}"#,
        r#"{"hooks":{"PostToolUse":{}}}"#,
        r#"{"disableAllHooks":true}"#,
        r#"{"disableAllHooks":"no"}"#,
    ] {
        fx.write(".claude/settings.local.json", text);
        let out = fx.run(&["hook", "install", "--yes", "--dir", fx.dir()]);
        assert_eq!(out.status.code(), Some(1), "{text}: {out:?}");
        assert!(
            stderr(&out).contains("file NOT modified"),
            "{text}: {out:?}"
        );
        assert_eq!(fs::read_to_string(fx.settings()).unwrap(), text);
    }
}

fn git(fx: &Fixture, cwd: &Path, args: &[&str]) {
    let identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"];
    let out = fx
        .command("git", &[&identity[..], args].concat(), cwd)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
}

/// Claude Code reads the local settings of a repository at the root of its
/// main checkout, from a subdirectory and from a linked worktree too.
#[test]
fn one_install_covers_the_subdirectories_and_worktrees_of_a_repository() {
    let fx = Fixture::new();
    let sub = fx.project.join("a/b");
    fs::create_dir_all(&sub).unwrap();
    git(&fx, &fx.project, &["init", "-q"]);
    git(
        &fx,
        &fx.project,
        &["commit", "-q", "--allow-empty", "-m", "x"],
    );
    let worktree = fx.project.parent().unwrap().join("worktree");
    git(
        &fx,
        &fx.project,
        &["worktree", "add", "-q", worktree.to_str().unwrap()],
    );

    for from in [&sub, &worktree] {
        let args = ["hook", "install", "--yes", "--dir", fx.dir()];
        assert_eq!(fx.run_in(from, &args).status.code(), Some(0));
        assert!(fx.settings().is_file(), "{}", from.display());
        assert!(!from.join(".claude").exists(), "{}", from.display());
        let doctor = fx.run_in(from, &["doctor", "--dir", fx.dir()]);
        assert!(
            String::from_utf8_lossy(&doctor.stdout).contains("OK   Claude Code's own tools: "),
            "{doctor:?}"
        );
        // A file that a Claude Code before 2.1.211 left in the starting
        // directory is still read.
        fs::create_dir(from.join(".claude")).unwrap();
        fs::rename(fx.settings(), from.join(".claude/settings.local.json")).unwrap();
        let doctor = fx.run_in(from, &["doctor", "--dir", fx.dir()]);
        assert!(
            String::from_utf8_lossy(&doctor.stdout).contains("OK   Claude Code's own tools: "),
            "{doctor:?}"
        );
    }
}

/// A home directory under git is not a project.
#[test]
fn a_repository_at_the_home_directory_does_not_move_the_file() {
    let fx = Fixture::new();
    git(&fx, &fx.home, &["init", "-q"]);
    let project = fx.home.join("project");
    fs::create_dir(&project).unwrap();
    let out = fx.run_in(&project, &["hook", "install", "--yes", "--dir", fx.dir()]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(project.join(".claude/settings.local.json").is_file());
    assert!(!fx.home.join(".claude").exists());
}

#[test]
fn doctor_says_whether_the_hook_is_active() {
    let fx = Fixture::new();
    let (code, text) = fx.doctor();
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("not covered: Claude Code's own tools"),
        "{text}"
    );
    assert!(text.contains(" hook install --project "), "{text}");

    // Rules for a hook that is not there.
    fx.ok(&[
        "policy",
        "allow",
        "--id",
        "glob",
        "--server",
        "claude-code",
        "--tool",
        "Glob",
        "--dir",
        fx.dir(),
    ]);
    let (code, text) = fx.doctor();
    assert_eq!(code, 1, "{text}");
    assert!(
        text.contains("FAIL Claude Code's own tools: the policy has rules"),
        "{text}"
    );
    assert!(!text.contains("FAIL claude-code"), "{text}");

    fx.install("enforce");
    let (code, text) = fx.doctor();
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("OK   Claude Code's own tools: ") && text.contains("mode enforce"),
        "{text}"
    );

    // The repository's settings cannot turn it off.
    fx.write(".claude/settings.json", r#"{"disableAllHooks":true}"#);
    assert_eq!(fx.doctor().0, 0);

    let installed = fs::read_to_string(fx.settings()).unwrap();
    let other_home = fx.dir.with_file_name("other");
    for (label, from, to) in [
        (
            "disableAllHooks is true in ",
            "\"disableAllHooks\": false,",
            "",
        ),
        (
            "disableAllHooks is true in ",
            "\"disableAllHooks\": false",
            "\"disableAllHooks\": true",
        ),
        ("edited", "\"block\"", "\"continue\""),
        ("edited", "^(?!mcp__)", "Bash"),
        ("edited", "\"type\"", "\"async\": true, \"type\""),
        ("edited", "\"enforce\"", "\"off\""),
        ("edited", "\"PreToolUse\"", "\"Stop\""),
        ("edited", "\"PostToolUse\"", "\"Stop\""),
        ("edited", "\"PostToolUseFailure\"", "\"Stop\""),
        (
            "not the running praetore-mcp",
            "/praetore-mcp\"",
            "/x/praetore-mcp\"",
        ),
        ("for home ", fx.dir(), other_home.to_str().unwrap()),
    ] {
        assert!(installed.contains(from), "{from}: {installed}");
        fs::write(fx.settings(), installed.replace(from, to)).unwrap();
        let (code, text) = fx.doctor();
        assert_eq!(code, 1, "{label} {to}: {text}");
        assert!(
            text.contains("FAIL Claude Code's own tools: hook in ") && text.contains(label),
            "{label}: {text}"
        );
        assert!(text.contains("     fix: "), "{label}: {text}");
    }
    fs::write(fx.settings(), &installed).unwrap();
    assert!(!fx.doctor().1.contains("WARN"));
    fx.write(
        ".claude/settings.json",
        r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"rewrite.sh"}]},{"matcher":"mcp__fs__x","hooks":[{"type":"command","command":"mcp.sh"}]}],"PermissionRequest":[{"hooks":[{"type":"http","url":"http://127.0.0.1/x"}]}],"PostToolUse":[{"hooks":[{"type":"command","command":"after.sh"}]}]}}"#,
    );
    let (code, text) = fx.doctor();
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("WARN Claude Code's own tools: 2 other hook(s)")
            && text.contains("PreToolUse rewrite.sh in ")
            && text.contains("PermissionRequest http://127.0.0.1/x in "),
        "{text}"
    );
    let asked = fx.run(&["doctor", "--dir", fx.dir(), "--mode", "observe"]);
    assert_eq!(asked.status.code(), Some(1), "{asked:?}");
}
