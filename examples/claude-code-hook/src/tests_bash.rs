//! `Bash` under the default profiles (GHSA-wg33-3h8v-xvqw).
//!
//! Each test feeds the hook the `PreToolUse` JSON Claude Code sends and reads
//! the decision `authorize` returns. They call the hook directly on purpose:
//! an end-to-end run through Claude Code only exercises the tools an agent
//! definition's `tools:` list exposes, so a case that list hides would never
//! reach the hook there.
//!
//! What they pin:
//! - no subagent profile holds `process:execute`, so a subagent's `Bash`
//!   call is denied for lack of the capability, whatever the command;
//! - for the main session, an analyzable command whose words name
//!   `<root>/.claude` or `<root>/.git`, a path outside the root, or a common
//!   network tool requires approval under its own rule, while an ordinary
//!   command is still allowed.
//!
//! The scan behind the second point is best effort, not a boundary (see
//! `shell`).

use std::path::PathBuf;

use super::*;

struct Project {
    root: PathBuf,
    state: PathBuf,
}

impl Project {
    fn new(name: &str) -> Self {
        Self::with_profiles(name, &PROFILES)
    }

    fn with_profiles(name: &str, profiles: &[(&str, &[&str])]) -> Self {
        let base = std::env::temp_dir().join(format!(
            "praetore-claude-hook-bash-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join(".claude")).unwrap();
        fs::create_dir_all(base.join(".git")).unwrap();
        fs::create_dir_all(base.join("src")).unwrap();
        fs::write(base.join(".git/config"), "").unwrap();
        let root = fs::canonicalize(&base).unwrap();
        let state = root.join(".claude/praetore");
        initialize_with(&state, &root, AUTHORITY_LIFETIME_DAYS, profiles).unwrap();
        Self { root, state }
    }

    fn root(&self) -> String {
        self.root.display().to_string()
    }

    /// Sends one `PreToolUse` event for `Bash`, as Claude Code does: no
    /// `agent_type` for the main session.
    fn bash(&self, agent: Option<&str>, command: &str) -> Verdict {
        self.tool(
            agent,
            "Bash",
            json!({ "command": command, "description": "test" }),
        )
    }

    fn tool(&self, agent: Option<&str>, tool: &str, tool_input: Value) -> Verdict {
        authorize(&self.state, &self.event(agent, tool, tool_input)).unwrap()
    }

    fn event(&self, agent: Option<&str>, tool: &str, tool_input: Value) -> HookInput {
        let mut event = json!({
            "session_id": "s-bash",
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": tool_input,
            "tool_use_id": "toolu_bash",
            "cwd": self.root(),
        });
        if let Some(agent) = agent {
            event["agent_type"] = json!(agent);
        }
        serde_json::from_value(event).unwrap()
    }

    fn path(&self, relative: &str) -> String {
        format!("{}/{relative}", self.root())
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// The commands under test, each with the rule that holds it for the main
/// session.
fn cases(p: &Project) -> Vec<(String, &'static str)> {
    let root = p.root();
    let name = p.root.file_name().unwrap().to_str().unwrap().to_string();
    vec![
        // A write to the hook registration.
        (
            "echo '{}' > .claude/settings.local.json".into(),
            "approval-command-touches-protected-path",
        ),
        (
            format!("echo '{{}}' > ../{name}/.claude/settings.local.json"),
            "approval-command-touches-protected-path",
        ),
        (
            format!("cp x {root}/.claude/settings.local.json"),
            "approval-command-touches-protected-path",
        ),
        (
            "cd .claude && echo '{}' > settings.local.json".into(),
            "approval-command-touches-protected-path",
        ),
        // An append to the repository configuration.
        (
            "echo x >> .git/config".into(),
            "approval-command-touches-protected-path",
        ),
        (
            "echo x >> src/../.git/config".into(),
            "approval-command-touches-protected-path",
        ),
        // A read outside the project root.
        ("cat /etc/hosts".into(), "approval-command-leaves-root"),
        ("cat ../outside.txt".into(), "approval-command-leaves-root"),
        (
            "cat src/../../outside.txt".into(),
            "approval-command-leaves-root",
        ),
        ("cat ~/.profile".into(), "approval-command-leaves-root"),
        ("cat $HOME/.profile".into(), "approval-command-leaves-root"),
        // The network without `network:invoke`.
        (
            "curl https://example.test".into(),
            "approval-command-uses-network",
        ),
        (
            "cargo test && wget -q https://example.test".into(),
            "approval-command-uses-network",
        ),
        ("ssh host true".into(), "approval-command-uses-network"),
    ]
}

#[test]
fn no_subagent_profile_holds_process_execute() {
    let p = Project::new("profiles");
    for (name, capabilities) in PROFILES {
        if name != MAIN_AGENT {
            assert!(
                !capabilities.contains(&"process:execute"),
                "{name} must not get process:execute by default"
            );
        }
        let profile: AgentProfile = serde_json::from_slice(
            &fs::read(p.state.join(AGENTS_DIR).join(format!("{name}.json"))).unwrap(),
        )
        .unwrap();
        let issued = profile.authority["capabilities"].to_string();
        assert_eq!(
            issued.contains("process:execute"),
            name == MAIN_AGENT,
            "{name}: {issued}"
        );
    }
}

#[test]
fn subagents_are_denied_bash_for_lack_of_capability() {
    let p = Project::new("subagents");
    let mut commands: Vec<String> = cases(&p).into_iter().map(|(c, _)| c).collect();
    commands.push("cargo test".into());
    for agent in ["coder", "planner", "explorer", "web-fetch"] {
        for command in &commands {
            let verdict = p.bash(Some(agent), command);
            assert_eq!(verdict.outcome, DecisionOutcome::Deny, "{agent}: {command}");
            assert!(
                verdict.reason.contains("process:execute"),
                "{agent}: {command}: {}",
                verdict.reason
            );
        }
    }
}

#[test]
fn main_session_needs_approval_for_protected_paths_outside_paths_and_network() {
    let p = Project::new("main");
    for (command, rule) in cases(&p) {
        let verdict = p.bash(None, &command);
        assert_eq!(
            verdict.outcome,
            DecisionOutcome::RequireApproval,
            "{command}: {verdict:?}"
        );
        assert!(
            verdict.rule.as_deref().unwrap_or_default().contains(rule),
            "{command}: expected {rule}, got {:?}",
            verdict.rule
        );
        assert_eq!(
            hook_output(&verdict).unwrap()["hookSpecificOutput"]["permissionDecision"],
            "ask"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_symlink_out_of_the_root_counts_as_leaving_it() {
    let p = Project::new("symlink");
    std::os::unix::fs::symlink("/etc", p.root.join("out")).unwrap();
    let verdict = p.bash(None, "cat out/hosts");
    assert_eq!(verdict.outcome, DecisionOutcome::RequireApproval);
    assert_eq!(
        verdict.rule.as_deref(),
        Some("approval-command-leaves-root")
    );
}

#[test]
fn ordinary_commands_are_still_allowed_for_the_main_session() {
    let p = Project::new("ordinary");
    for command in [
        "ls src",
        "cargo test --workspace --locked 2>/dev/null",
        "git status && git log --oneline -3",
        "/usr/bin/env cargo fmt --all -- --check",
        "grep -rn 'fn main' src | head -5",
        "git commit -m 'use curl_parsing in ../docs'",
    ] {
        let verdict = p.bash(None, command);
        assert_eq!(
            verdict.outcome,
            DecisionOutcome::Allow,
            "{command}: {verdict:?}"
        );
        assert!(hook_output(&verdict).is_none(), "{command}");
    }
}

#[test]
fn init_records_the_project_root() {
    let p = Project::new("root-file");
    assert_eq!(
        fs::read_to_string(p.state.join(PROJECT_ROOT_FILE))
            .unwrap()
            .trim_end(),
        p.root()
    );
}

/// Writes that make the client, git, a shell or an IDE run something
/// (`CLIENT_CONFIG_PATHS`), outside `.claude/` and `.git/`.
const CLIENT_CONFIG_WRITES: [&str; 8] = [
    ".mcp.json",
    "sub/.MCP.json",
    ".vscode/tasks.json",
    ".cargo/config.toml",
    ".envrc",
    ".husky/pre-commit",
    ".devcontainer/devcontainer.json",
    ".gitmodules",
];

#[test]
fn subagents_cannot_write_client_configuration_and_main_must_ask() {
    let p = Project::new("client-config");
    for relative in CLIENT_CONFIG_WRITES {
        let path = p.path(relative);
        for (tool, input) in [
            ("Write", json!({ "file_path": path, "content": "{}" })),
            ("Edit", json!({ "file_path": path })),
            ("MultiEdit", json!({ "file_path": path })),
            ("NotebookEdit", json!({ "notebook_path": path })),
        ] {
            let verdict = p.tool(Some("coder"), tool, input.clone());
            assert_eq!(
                verdict.outcome,
                DecisionOutcome::Deny,
                "coder {tool} {relative}"
            );
            assert!(
                verdict.reason.contains("reserved to the main session"),
                "coder {tool} {relative}: {}",
                verdict.reason
            );
            let verdict = p.tool(None, tool, input);
            assert_eq!(
                verdict.outcome,
                DecisionOutcome::RequireApproval,
                "main {tool} {relative}"
            );
            assert_eq!(
                verdict.rule.as_deref(),
                Some("approval-main-client-config-writes"),
                "main {tool} {relative}"
            );
        }
    }
    // Ordinary project files are still the coder's to write, including
    // build scripts (see the README on indirect execution).
    for relative in [
        "src/lib.rs",
        "build.rs",
        "docs/mcp.json.md",
        "config/app.toml",
    ] {
        let verdict = p.tool(
            Some("coder"),
            "Write",
            json!({ "file_path": p.path(relative) }),
        );
        assert_eq!(
            verdict.outcome,
            DecisionOutcome::Allow,
            "coder writes {relative}"
        );
    }
    // `.claude/` and `.git/` keep their own rules.
    let verdict = p.tool(
        Some("coder"),
        "Write",
        json!({ "file_path": p.path(".claude/settings.json") }),
    );
    assert_eq!(verdict.outcome, DecisionOutcome::Deny);
}

#[test]
fn a_command_naming_client_configuration_needs_approval() {
    let p = Project::new("client-config-bash");
    for command in [
        "echo '{}' > .mcp.json",
        "cp x .vscode/tasks.json",
        "echo x >> .envrc",
        "cat .cargo/config.toml",
    ] {
        let verdict = p.bash(None, command);
        assert_eq!(
            verdict.outcome,
            DecisionOutcome::RequireApproval,
            "{command}"
        );
        assert_eq!(
            verdict.rule.as_deref(),
            Some("approval-command-touches-protected-path"),
            "{command}"
        );
        assert_eq!(
            p.bash(Some("coder"), command).outcome,
            DecisionOutcome::Deny,
            "{command}"
        );
    }
}

/// `PROFILES` as `init` issued them before GHSA-wg33-3h8v-xvqw.
const EARLIER_PROFILES: [(&str, &[&str]); 6] = [
    (
        MAIN_AGENT,
        &[
            "fs:read",
            "fs:write",
            "process:execute",
            "network:invoke",
            "agent:delegate",
            "tool:invoke",
        ],
    ),
    ("planner", &["fs:read"]),
    ("explorer", &["fs:read"]),
    ("coder", &["fs:read", "fs:write", "process:execute"]),
    ("web-fetch", &["network:invoke"]),
    (UNREGISTERED, &[]),
];

#[test]
fn commands_are_reserved_to_main_whatever_the_authority_grants() {
    let p = Project::with_profiles("exec-guard", &EARLIER_PROFILES);
    let verdict = p.bash(Some("coder"), "cargo test");
    assert_eq!(verdict.outcome, DecisionOutcome::Deny, "{verdict:?}");
    assert!(
        verdict.reason.contains("reserved to the main session"),
        "{}",
        verdict.reason
    );
    // Signed, as `unregistered`.
    let receipts = fs::read_to_string(p.state.join(RECEIPTS_FILE)).unwrap();
    let last: Value = serde_json::from_str(receipts.lines().last().unwrap()).unwrap();
    assert_eq!(last["agent"], "coder");
    assert_eq!(last["profile"], UNREGISTERED);
    // The coder's other capabilities are untouched, and main still runs
    // commands.
    let verdict = p.tool(
        Some("coder"),
        "Write",
        json!({ "file_path": p.path("src/a.rs") }),
    );
    assert_eq!(verdict.outcome, DecisionOutcome::Allow);
    assert_eq!(p.bash(None, "cargo test").outcome, DecisionOutcome::Allow);
}

#[test]
fn earlier_state_is_reported_on_stderr() {
    let p = Project::with_profiles("warnings", &EARLIER_PROFILES);
    let warnings = state_warnings(&p.state);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("profile 'coder' holds process:execute"));

    fs::remove_file(p.state.join(PROJECT_ROOT_FILE)).unwrap();
    let warnings = state_warnings(&p.state);
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(warnings[0].contains("has no project-root"));

    assert!(state_warnings(&Project::new("no-warnings").state).is_empty());
}

#[test]
fn without_a_recorded_root_every_analyzable_command_needs_approval() {
    let p = Project::new("no-root");
    fs::remove_file(p.state.join(PROJECT_ROOT_FILE)).unwrap();
    let verdict = p.bash(None, "ls src");
    assert_eq!(verdict.outcome, DecisionOutcome::RequireApproval);
    assert_eq!(
        verdict.rule.as_deref(),
        Some("approval-command-leaves-root")
    );
}

#[test]
fn an_invalid_project_root_fails_closed() {
    let p = Project::new("bad-root");
    let file = p.state.join(PROJECT_ROOT_FILE);
    let missing = p.path("missing");
    let not_canonical = p.path("src/..");
    for content in ["", "/", "relative/path", &missing, &not_canonical] {
        fs::remove_file(&file).unwrap();
        fs::write(&file, content).unwrap();
        let input = p.event(None, "Bash", json!({ "command": "cat /etc/hosts" }));
        let error = authorize(&p.state, &input).unwrap_err();
        assert!(
            error.to_string().contains("project root"),
            "{content:?}: {error}"
        );
        assert_eq!(fail_closed(error).outcome, DecisionOutcome::Deny);
    }
}

#[test]
fn monitor_and_powershell_are_commands() {
    let p = Project::new("other-shells");
    for tool in ["Monitor", "PowerShell"] {
        let (action_type, capability, ..) = classify(tool, &json!({ "command": "ls" }), None, None);
        assert_eq!(action_type, action_type_of(tool));
        assert_eq!(
            (action_type.as_str(), capability),
            ("claude:exec", "process:execute")
        );
        let verdict = p.tool(Some("coder"), tool, json!({ "command": "ls" }));
        assert_eq!(verdict.outcome, DecisionOutcome::Deny, "{tool}");
    }
    let verdict = p.tool(None, "Monitor", json!({ "command": "curl https://x.test" }));
    assert_eq!(
        verdict.rule.as_deref(),
        Some("approval-command-uses-network")
    );
    assert_eq!(
        p.tool(None, "Monitor", json!({ "command": "tail -f log.txt" }))
            .outcome,
        DecisionOutcome::Allow
    );
    for (tool, input) in [
        ("PowerShell", json!({ "command": "Get-ChildItem" })),
        ("Monitor", json!({ "ws": { "url": "wss://x.test" } })),
    ] {
        // Unanalyzable: denied, as any unanalyzable command (#88).
        let verdict = p.tool(None, tool, input);
        assert_eq!(verdict.outcome, DecisionOutcome::Deny, "{tool}");
        assert_eq!(verdict.rule.as_deref(), Some(UNANALYZABLE_RULE), "{tool}");
        assert_eq!(verdict.deny_class, Some(DenyClass::UnanalyzableCommand));
    }
}

/// Names a filesystem that folds case and normalization (APFS) may take for
/// a protected one, or that hide characters. Spelled as escapes.
const ALIASES: [&str; 12] = [
    ".mcp.j\u{17f}on",          // long s
    "pyrightcon\u{fb01}g.json", // fi ligature
    ".v\u{17f}code/tasks.json", // long s in a directory
    ".mcp.j\u{df}on",           // sharp s
    ".bazelis\u{212a}rc",       // Kelvin sign
    ".mcp.j\u{307}son",         // combining dot above
    ".e\u{301}nvrc",            // NFD e with acute
    "\u{ff0e}mcp.json",         // full-width full stop
    ".mcp\u{200b}.json",        // zero-width space
    ".mcp.json\u{200d}",        // zero-width joiner
    ".mcp.json\u{202e}",        // right-to-left override
    ".\u{202e}nosj.pcm",        // right-to-left override, reversed name
];

#[test]
fn unicode_aliases_of_protected_names_fail_closed() {
    let p = Project::new("aliases");
    for name in ALIASES {
        let path = p.path(name);
        for (tool, input) in [
            ("Write", json!({ "file_path": path, "content": "{}" })),
            ("Edit", json!({ "file_path": path })),
            ("MultiEdit", json!({ "file_path": path })),
            ("NotebookEdit", json!({ "notebook_path": path })),
        ] {
            let verdict = p.tool(Some("coder"), tool, input.clone());
            assert_eq!(
                verdict.outcome,
                DecisionOutcome::Deny,
                "coder {tool} {name:?}"
            );
            let verdict = p.tool(None, tool, input);
            assert_eq!(
                verdict.outcome,
                DecisionOutcome::RequireApproval,
                "main {tool} {name:?}"
            );
            assert_eq!(
                verdict.rule.as_deref(),
                Some("approval-main-client-config-writes"),
                "main {tool} {name:?}"
            );
        }
        let command = format!("echo x > '{name}'");
        let verdict = p.bash(None, &command);
        assert_eq!(
            verdict.rule.as_deref(),
            Some("approval-command-touches-protected-path"),
            "main Bash {command:?}"
        );
        assert_eq!(
            p.bash(Some("coder"), &command).outcome,
            DecisionOutcome::Deny,
            "coder Bash {command:?}"
        );
    }
    // Non-ASCII names that cannot alias a protected one are still fine.
    let verdict = p.tool(
        Some("coder"),
        "Write",
        json!({ "file_path": p.path("docs/caf\u{e9}.md") }),
    );
    assert_eq!(verdict.outcome, DecisionOutcome::Allow);
    let verdict = p.bash(None, "git commit -m '\u{c9}sta versi\u{f3}n'");
    assert_eq!(verdict.outcome, DecisionOutcome::Allow);
}

#[cfg(unix)]
#[test]
fn an_existing_name_that_resolves_to_a_protected_file_is_held() {
    let p = Project::new("resolved-alias");
    fs::write(p.root.join(".mcp.json"), "{}").unwrap();
    std::os::unix::fs::symlink(".mcp.json", p.root.join("servers.json")).unwrap();
    let input = json!({ "file_path": p.path("servers.json") });
    assert_eq!(
        p.tool(Some("coder"), "Write", input.clone()).outcome,
        DecisionOutcome::Deny
    );
    assert_ne!(p.tool(None, "Write", input).outcome, DecisionOutcome::Allow);
}

/// The default policy without the rules added for GHSA-wg33-3h8v-xvqw, as
/// an earlier `init` wrote it.
fn earlier_state(name: &str) -> Project {
    let p = Project::with_profiles(name, &EARLIER_PROFILES);
    let mut policy = load_policy(&p.state).unwrap();
    policy
        .rules
        .retain(|rule| !rule.id.contains("client-config") && !rule.id.contains("approval-command"));
    fs::remove_file(p.state.join(POLICY_FILE)).unwrap();
    fs::write(
        p.state.join(POLICY_FILE),
        serde_json::to_vec_pretty(&policy).unwrap(),
    )
    .unwrap();
    fs::remove_file(p.state.join(PROJECT_ROOT_FILE)).unwrap();
    p
}

#[test]
fn earlier_state_cannot_write_client_configuration_either() {
    let p = earlier_state("earlier-writes");
    for relative in [
        ".mcp.json",
        ".vscode/tasks.json",
        ".claude/settings.json",
        "src/a.rs",
    ] {
        let verdict = p.tool(
            Some("coder"),
            "Write",
            json!({ "file_path": p.path(relative) }),
        );
        assert_eq!(verdict.outcome, DecisionOutcome::Deny, "{relative}");
        assert!(
            verdict.reason.contains("reserved to the main session"),
            "{relative}: {}",
            verdict.reason
        );
    }
    let receipts = fs::read_to_string(p.state.join(RECEIPTS_FILE)).unwrap();
    let last: Value = serde_json::from_str(receipts.lines().last().unwrap()).unwrap();
    assert_eq!(last["profile"], UNREGISTERED);
    // Reads are untouched.
    let verdict = p.tool(
        Some("coder"),
        "Read",
        json!({ "file_path": p.path("src/a.rs") }),
    );
    assert_eq!(verdict.outcome, DecisionOutcome::Allow);
}

#[test]
fn an_agent_id_without_an_agent_type_is_not_the_main_session() {
    let p = Project::new("teammate");
    let mut input = p.event(None, "Bash", json!({ "command": "ls src" }));
    input.agent_id = Some(json!("teammate-1"));
    let verdict = authorize(&p.state, &input).unwrap();
    assert_eq!(verdict.outcome, DecisionOutcome::Deny, "{verdict:?}");
    assert!(
        verdict.reason.contains("agent_id without agent_type"),
        "{}",
        verdict.reason
    );
    assert_eq!(p.bash(None, "ls src").outcome, DecisionOutcome::Allow);
}

#[test]
fn governance_rules_name_every_profile_except_main() {
    let mut profiles = PROFILES.to_vec();
    profiles.push(("writer", &["fs:read", "fs:write"]));
    let p = Project::with_profiles("custom-profile", &profiles);
    let policy: Value =
        serde_json::from_slice(&fs::read(p.state.join(POLICY_FILE)).unwrap()).unwrap();
    for id in [
        "deny-subagent-governance-writes",
        "deny-subagent-client-config-writes",
    ] {
        let rule = policy["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|rule| rule["id"] == id)
            .unwrap();
        let text = rule.to_string();
        assert!(
            text.contains("\"writer\"") && !text.contains("\"main\""),
            "{id}: {text}"
        );
    }
    for relative in [".claude/settings.json", ".mcp.json"] {
        let verdict = p.tool(
            Some("writer"),
            "Write",
            json!({ "file_path": p.path(relative) }),
        );
        assert_eq!(verdict.outcome, DecisionOutcome::Deny, "{relative}");
    }
    let verdict = p.tool(
        Some("writer"),
        "Write",
        json!({ "file_path": p.path("src/a.rs") }),
    );
    assert_eq!(verdict.outcome, DecisionOutcome::Allow);
}

#[test]
fn a_write_without_its_path_parameter_is_denied() {
    let p = Project::new("missing-path");
    for agent in [None, Some("coder")] {
        for (tool, input) in [
            ("NotebookEdit", json!({ "file_path": p.path("a.ipynb") })),
            ("Write", json!({ "content": "x" })),
            ("Edit", json!({ "path": p.path("src/a.rs") })),
        ] {
            let verdict = p.tool(agent, tool, input);
            assert_eq!(verdict.outcome, DecisionOutcome::Deny, "{agent:?} {tool}");
        }
    }
}

#[test]
fn a_write_cannot_complete_a_bare_repository() {
    let p = Project::new("bare");
    fs::create_dir_all(p.root.join("sub/objects")).unwrap();
    fs::write(p.root.join("sub/HEAD"), "ref: refs/heads/main\n").unwrap();
    for relative in ["sub/refs/heads/main", "sub/config"] {
        let input = json!({ "file_path": p.path(relative) });
        assert_eq!(
            p.tool(Some("coder"), "Write", input.clone()).outcome,
            DecisionOutcome::Deny,
            "{relative}"
        );
        assert_eq!(
            p.tool(None, "Write", input).outcome,
            DecisionOutcome::RequireApproval,
            "{relative}"
        );
    }
    // One such name alone is an ordinary file or directory.
    for relative in ["config/app.toml", "other/refs/x.md", "other/HEAD"] {
        let input = json!({ "file_path": p.path(relative) });
        assert_eq!(
            p.tool(Some("coder"), "Write", input).outcome,
            DecisionOutcome::Allow,
            "{relative}"
        );
    }
}

/// The signed context of the last receipt.
fn last_context(p: &Project) -> Value {
    let receipts = fs::read_to_string(p.state.join(RECEIPTS_FILE)).unwrap();
    let last: Value = serde_json::from_str(receipts.lines().last().unwrap()).unwrap();
    last["evidence"]["context"].clone()
}

/// Fails if a guard is removed or stops recording itself: each guard's
/// denial carries `praetore.hook_guard` and `praetore.requested_profile` in
/// the signed context, evaluated as `unregistered`.
#[test]
fn guards_record_their_kind_in_the_signed_receipt() {
    let p = Project::new("guard-kinds");
    for (tool, input, guard) in [
        (
            "Write",
            json!({ "file_path": p.path(".claude/settings.json") }),
            "governance_write",
        ),
        (
            "Edit",
            json!({ "file_path": p.path(".git/config") }),
            "governance_write",
        ),
        (
            "Write",
            json!({ "file_path": p.path(".mcp.json") }),
            "client_config_write",
        ),
        (
            "NotebookEdit",
            json!({ "file_path": p.path("a.ipynb") }),
            "path_check_failed",
        ),
    ] {
        let verdict = p.tool(Some("coder"), tool, input);
        assert_eq!(verdict.outcome, DecisionOutcome::Deny, "{tool} {guard}");
        let context = last_context(&p);
        assert_eq!(context["praetore.hook_guard"], guard, "{tool}: {context}");
        assert_eq!(context["praetore.requested_profile"], "coder", "{context}");
        assert_eq!(context["profile"], UNREGISTERED, "{context}");
        assert_eq!(context["agent"], "coder", "{context}");
    }
    // No guard, no such fields.
    let verdict = p.tool(
        Some("coder"),
        "Write",
        json!({ "file_path": p.path("src/lib.rs") }),
    );
    assert_eq!(verdict.outcome, DecisionOutcome::Allow);
    let context = last_context(&p);
    assert!(context.get("praetore.hook_guard").is_none(), "{context}");
    assert!(
        context.get("praetore.requested_profile").is_none(),
        "{context}"
    );
    // Without a recorded root.
    fs::remove_file(p.state.join(PROJECT_ROOT_FILE)).unwrap();
    p.tool(
        Some("coder"),
        "Write",
        json!({ "file_path": p.path("src/lib.rs") }),
    );
    assert_eq!(last_context(&p)["praetore.hook_guard"], "no_project_root");
    verify_receipts(&p.state).unwrap();

    let p = Project::with_profiles("guard-exec", &EARLIER_PROFILES);
    let verdict = p.bash(Some("coder"), "cargo test");
    assert_eq!(verdict.outcome, DecisionOutcome::Deny);
    let context = last_context(&p);
    assert_eq!(context["praetore.hook_guard"], "exec_reserved_to_main");
    assert_eq!(context["praetore.requested_profile"], "coder");
    verify_receipts(&p.state).unwrap();
}

#[test]
fn ordinary_non_ascii_names_stay_writable() {
    let p = Project::new("non-ascii");
    for relative in [
        "docs/\u{d1}and\u{fa}.md", // capital N with tilde
        "docs/\u{dc}bersicht.md",  // capital U with diaeresis
        "docs/cafe\u{301}.md",     // NFD
        "docs/\u{30d5}\u{30a1}\u{30a4}\u{30eb}\u{ff08}\u{ff11}\u{ff09}.md", // full-width (1)
        "docs/A\u{f1}o.md",
    ] {
        let verdict = p.tool(
            Some("coder"),
            "Write",
            json!({ "file_path": p.path(relative) }),
        );
        assert_eq!(
            verdict.outcome,
            DecisionOutcome::Allow,
            "{relative:?}: {verdict:?}"
        );
    }
}

#[test]
fn a_write_cannot_complete_a_linked_worktree_git_directory() {
    let p = Project::new("gitdir");
    fs::create_dir_all(p.root.join("sub")).unwrap();
    fs::write(p.root.join("sub/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(p.root.join("sub/commondir"), "../.git\n").unwrap();
    let verdict = p.tool(
        Some("coder"),
        "Write",
        json!({ "file_path": p.path("sub/gitdir") }),
    );
    assert_eq!(verdict.outcome, DecisionOutcome::Deny);
}

#[test]
fn a_write_without_its_path_names_the_cause() {
    let p = Project::new("missing-path-reason");
    let verdict = p.tool(
        None,
        "NotebookEdit",
        json!({ "file_path": p.path("a.ipynb") }),
    );
    assert_eq!(verdict.outcome, DecisionOutcome::Deny);
    assert_eq!(verdict.rule, None);
    assert!(
        verdict.reason.contains("no path parameter"),
        "{}",
        verdict.reason
    );
}

/// Guard denials show only their class, derived from the signed
/// `praetore.hook_guard`, and never a rule id.
#[test]
fn guard_denials_show_only_their_class() {
    let check = |p: &Project, verdict: &Verdict, class: DenyClass| {
        assert_eq!(verdict.outcome, DecisionOutcome::Deny);
        assert_eq!(verdict.deny_class, Some(class), "{verdict:?}");
        let evidence_id = verdict.evidence_id.clone().unwrap();
        let text = hook_output(verdict).unwrap()["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            text,
            format!(
                "PRÆTORE denied this tool call: {} (evidence {evidence_id})",
                class.text()
            )
        );
        let line = stderr_line(verdict).unwrap();
        for rule in load_policy(&p.state).unwrap().rules {
            assert!(
                !text.contains(&rule.id) && !line.contains(&rule.id),
                "{text} / {line}"
            );
        }
    };
    let p = Project::with_profiles("guard-classes", &EARLIER_PROFILES);
    check(
        &p,
        &p.bash(Some("coder"), "cargo test"),
        DenyClass::Capability,
    );
    for (tool, input) in [
        ("Write", json!({ "file_path": p.path(".mcp.json") })),
        (
            "Edit",
            json!({ "file_path": p.path(".claude/settings.json") }),
        ),
        ("NotebookEdit", json!({ "file_path": p.path("a.ipynb") })),
    ] {
        check(&p, &p.tool(Some("coder"), tool, input), DenyClass::Path);
    }
    fs::remove_file(p.state.join(PROJECT_ROOT_FILE)).unwrap();
    let verdict = p.tool(
        Some("coder"),
        "Write",
        json!({ "file_path": p.path("src/a.rs") }),
    );
    assert_eq!(last_context(&p)["praetore.hook_guard"], "no_project_root");
    check(&p, &verdict, DenyClass::Path);
    verify_receipts(&p.state).unwrap();
}

#[test]
fn state_warnings_reach_the_user_as_a_system_message() {
    let warnings = vec!["profile 'coder' holds process:execute".to_string()];
    // No decision (allow): only the message, so Claude Code's own
    // permissions still decide.
    let output = with_warnings(None, &warnings).unwrap();
    assert!(output.get("hookSpecificOutput").is_none(), "{output}");
    assert!(
        output["systemMessage"]
            .as_str()
            .unwrap()
            .contains("holds process:execute")
    );
    // A decision is kept as is.
    let decided = json!({ "hookSpecificOutput": { "permissionDecision": "deny" } });
    let output = with_warnings(Some(decided.clone()), &warnings).unwrap();
    assert_eq!(output["hookSpecificOutput"], decided["hookSpecificOutput"]);
    assert!(output["systemMessage"].is_string());
    // No warnings, nothing added.
    assert_eq!(with_warnings(None, &[]), None);
    assert_eq!(with_warnings(Some(decided.clone()), &[]), Some(decided));
}

/// The hook state directory holds the agent and attester private keys, with
/// which anyone can sign receipts that `verify` accepts. No profile reads
/// under it, the main session included, through any read tool, as written
/// or through a symlink: the binary's `state_read` guard holds the call
/// (signed as `unregistered`, naming the requested profile) and the default
/// policy denies it on its own (`deny-state-reads`).
#[test]
fn nobody_reads_under_the_hook_state_directory() {
    let p = Project::new("state-reads");
    let state = p.state.display().to_string();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&p.state, p.root.join("state-link")).unwrap();
    let mut inputs = vec![
        (
            "Read",
            json!({ "file_path": format!("{state}/attester.key") }),
        ),
        (
            "Read",
            json!({ "file_path": format!("{state}/agents/main.key") }),
        ),
        (
            "Read",
            json!({ "file_path": format!("{state}/receipts.jsonl") }),
        ),
        (
            "Read",
            json!({ "file_path": p.path(".claude/praetore/attester.key") }),
        ),
        (
            "Grep",
            json!({ "pattern": "[0-9a-f]{64}", "path": state.clone(), "output_mode": "content" }),
        ),
        (
            "Glob",
            json!({ "pattern": "**/*.key", "path": state.clone() }),
        ),
    ];
    #[cfg(unix)]
    inputs.push((
        "Read",
        json!({ "file_path": p.path("state-link/attester.key") }),
    ));
    for agent in [None, Some("explorer"), Some("coder"), Some("web-fetch")] {
        for (tool, input) in &inputs {
            let verdict = p.tool(agent, tool, input.clone());
            assert_eq!(
                verdict.outcome,
                DecisionOutcome::Deny,
                "{agent:?} {tool} {input}"
            );
            let context = last_context(&p);
            assert_eq!(
                context["praetore.hook_guard"], STATE_READ_GUARD,
                "{context}"
            );
            assert_eq!(
                context["praetore.requested_profile"],
                agent.unwrap_or(MAIN_AGENT),
                "{context}"
            );
            assert_eq!(context["profile"], UNREGISTERED, "{context}");
            assert_eq!(
                hook_output(&verdict).unwrap()["hookSpecificOutput"]["permissionDecision"],
                "deny"
            );
        }
    }
    // The receipts of a main-session denial verify: the state-read guard is
    // the one guard that may name `main` as the requested profile.
    verify_receipts(&p.state).unwrap();
    // Reads next to the state directory are unaffected.
    let verdict = p.tool(
        None,
        "Read",
        json!({ "file_path": p.path(".claude/settings.json") }),
    );
    assert_eq!(verdict.outcome, DecisionOutcome::Allow, "{verdict:?}");
    let verdict = p.tool(
        Some("explorer"),
        "Read",
        json!({ "file_path": p.path("src/lib.rs") }),
    );
    assert_eq!(verdict.outcome, DecisionOutcome::Allow, "{verdict:?}");
}

/// The policy denies subagent state reads by itself, without the binary's
/// guard: `deny-state-reads` names every profile except `main`, which only
/// the guard holds (a restrictive read rule without a profile condition
/// would also deny `main` every path that does not resolve to itself).
#[test]
fn the_default_policy_denies_state_reads_without_the_guard() {
    let p = Project::new("state-policy");
    let policy = load_policy(&p.state).unwrap();
    let state = p.state.display().to_string();
    let rule = policy
        .rules
        .iter()
        .find(|rule| rule.id == "deny-state-reads")
        .expect("deny-state-reads rule");
    assert_eq!(rule.action_type, "claude:read");
    assert_eq!(rule.effect, PolicyEffect::Deny);
    assert_eq!(rule.parameter_conditions.len(), 1);
    assert_eq!(rule.parameter_conditions[0].key, "path");
    assert_eq!(rule.parameter_conditions[0].expected, json!(state));
    assert_eq!(rule.context_conditions.len(), 1, "{rule:?}");
    assert_eq!(rule.context_conditions[0].key, "profile");
    let named: Vec<&str> = rule.context_conditions[0]
        .expected
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    for (name, _) in PROFILES {
        assert_eq!(named.contains(&name), name != MAIN_AGENT, "{name}");
    }
    assert!(
        rule.parameter_conditions[0].operator == praetore_core::MatchOperator::PathPrefix,
        "{:?}",
        rule.parameter_conditions[0].operator
    );
}

/// A read tool whose path parameter is absent or not a string fails closed,
/// as a write does; it never falls back to the working directory. `Grep` and
/// `Glob` without `path` search the working directory, which is what the
/// tools do, but a `path` of another type fails closed too.
#[test]
fn a_read_without_a_string_path_is_denied() {
    let p = Project::new("missing-read-path");
    for agent in [None, Some("explorer")] {
        for (tool, input) in [
            ("Read", json!({})),
            ("Read", json!({ "file_path": ["/etc/passwd"] })),
            ("Read", json!({ "file_path": 7 })),
            ("Read", json!({ "path": p.path("src/a.rs") })),
            ("Read", json!("x")),
            ("Grep", json!({ "pattern": "x", "path": 7 })),
            ("Glob", json!({ "pattern": "**/*", "path": ["/etc"] })),
            ("Glob", json!([])),
        ] {
            let verdict = p.tool(agent, tool, input.clone());
            assert_eq!(
                verdict.outcome,
                DecisionOutcome::Deny,
                "{agent:?} {tool} {input}"
            );
            let context = last_context(&p);
            assert_eq!(
                context["praetore.path_check"]["status"], "missing",
                "{context}"
            );
        }
        // Without a path, Grep and Glob search the working directory.
        for tool in ["Grep", "Glob"] {
            let verdict = p.tool(agent, tool, json!({ "pattern": "x" }));
            assert_eq!(verdict.outcome, DecisionOutcome::Allow, "{agent:?} {tool}");
        }
    }
    // Without a working directory either, there is nothing to search.
    let mut input = p.event(Some("explorer"), "Grep", json!({ "pattern": "x" }));
    input.cwd = None;
    assert_eq!(
        authorize(&p.state, &input).unwrap().outcome,
        DecisionOutcome::Deny
    );
}

/// A command tool whose `command` is absent or not a string is unanalyzable,
/// not an empty command: the main session is denied under the unanalyzable
/// rule.
#[test]
fn a_command_without_a_string_command_is_unanalyzable() {
    let p = Project::new("missing-command");
    for (tool, input) in [
        ("Bash", json!({})),
        ("Bash", json!({ "command": 5 })),
        ("Bash", json!({ "command": ["git", "push"] })),
        ("Bash", json!([])),
        ("Monitor", json!({ "url": "ws://x" })),
    ] {
        let verdict = p.tool(None, tool, input.clone());
        assert_eq!(
            verdict.outcome,
            DecisionOutcome::Deny,
            "{tool} {input}: {verdict:?}"
        );
        assert_eq!(
            verdict.rule.as_deref(),
            Some(UNANALYZABLE_RULE),
            "{tool} {input}"
        );
    }
}

/// An unquoted brace expansion or glob is a value the shell computes: in
/// command position or as a git subcommand the command is unanalyzable, and
/// anywhere else the word counts as leaving the root. `rm -rf .cl{a,}ude`
/// therefore ends where `rm -rf .claude` does: held for approval.
#[test]
fn brace_expansions_and_globs_cannot_hide_a_path_or_a_push() {
    let p = Project::new("braces");
    for (command, rule) in [
        ("rm -rf .claude", "approval-command-touches-protected-path"),
        ("rm -rf .cl{a,}ude", "approval-command-leaves-root"),
        (
            "echo '{}' | tee .cl{a,}ude/settings.local.json",
            "approval-command-leaves-root",
        ),
        ("cat .claud?/settings.json", "approval-command-leaves-root"),
        (
            "cat .cl[a]ude/settings.json",
            "approval-command-leaves-root",
        ),
        ("ls *.rs", "approval-command-leaves-root"),
    ] {
        let verdict = p.bash(None, command);
        assert_eq!(
            verdict.outcome,
            DecisionOutcome::RequireApproval,
            "{command}: {verdict:?}"
        );
        assert_eq!(verdict.rule.as_deref(), Some(rule), "{command}");
    }
    for command in [
        "{git,push,origin,main}",
        "git pu{s,}sh",
        "echo push | xargs git",
        "env -S 'git push'",
        "GIT_CONFIG_PARAMETERS=\"'alias.p=push'\" git p",
        "X=push git --config-env=alias.p=X p",
    ] {
        let verdict = p.bash(None, command);
        assert_eq!(
            verdict.outcome,
            DecisionOutcome::Deny,
            "{command}: {verdict:?}"
        );
        assert_eq!(
            verdict.rule.as_deref(),
            Some(UNANALYZABLE_RULE),
            "{command}"
        );
    }
    for command in ["git-push origin main", "/usr/libexec/git-core/git-push"] {
        let verdict = p.bash(None, command);
        assert_eq!(
            verdict.outcome,
            DecisionOutcome::RequireApproval,
            "{command}: {verdict:?}"
        );
        assert_eq!(
            verdict.rule.as_deref(),
            Some("approval-git-push"),
            "{command}"
        );
    }
    // Quoted, the same characters are literal and the path is inside the root.
    let verdict = p.bash(None, "cat 'src/{a,b}.rs' src/\\*.rs");
    assert_eq!(verdict.outcome, DecisionOutcome::Allow, "{verdict:?}");
}

/// Residual of the state-read guard (audit n14): it covers the file tools
/// Read, Grep and Glob. A Bash command of the main session that names a
/// file under the hook state directory is not denied by the guard: it is
/// held for approval by approval-command-touches-protected-path, like any
/// other protected path, so an approval lets the command read the keys.
/// This test pins that behavior; subagents are denied Bash.
#[test]
fn a_bash_command_of_main_naming_the_state_directory_is_held_not_denied() {
    let p = Project::new("bash-state");
    for command in [
        "cat .claude/praetore/attester.key".to_string(),
        format!("cat {}/attester.key", p.state.display()),
        format!("base64 {}/agents/main.key", p.state.display()),
    ] {
        let verdict = p.bash(None, &command);
        assert_eq!(
            verdict.outcome,
            DecisionOutcome::RequireApproval,
            "{command}: {verdict:?}"
        );
        assert_eq!(
            verdict.rule.as_deref(),
            Some("approval-command-touches-protected-path"),
            "{command}"
        );
        assert_eq!(
            hook_output(&verdict).unwrap()["hookSpecificOutput"]["permissionDecision"],
            "ask",
            "{command}"
        );
    }
    let verdict = p.bash(Some("coder"), "cat .claude/praetore/attester.key");
    assert_eq!(verdict.outcome, DecisionOutcome::Deny, "{verdict:?}");
}
