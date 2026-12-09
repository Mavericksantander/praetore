//! `praetore-mcp policy ...` command-line behavior.

use praetore_core::{PolicyCondition, PolicyEffect, PolicyRule};
use praetore_mcp::store::{ACTION_TYPE, CAPABILITY};
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_praetore-mcp"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn init() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    assert!(
        run(&["init", "--dir", home.to_str().unwrap()])
            .status
            .success()
    );
    (temp, home)
}

fn backups(home: &Path) -> usize {
    fs::read_dir(home)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .contains(".praetore-backup-")
        })
        .count()
}

fn with_dir<'a>(args: &[&'a str], dir: &'a str) -> Vec<&'a str> {
    let mut all = args.to_vec();
    all.extend(["--dir", dir]);
    all
}

#[test]
fn invalid_input_never_writes() {
    let (_temp, home) = init();
    let dir = home.to_str().unwrap();
    // `init` writes no rules; add one so a duplicate id can be tried.
    let out = run(&with_dir(
        &[
            "policy",
            "allow",
            "--id",
            "allow-read",
            "--tool",
            "read_file",
        ],
        dir,
    ));
    assert!(out.status.success(), "{out:?}");
    let backups_before = backups(&home);
    let policy = home.join("policy.json");
    let before = fs::read(&policy).unwrap();
    let bad: &[&[&str]] = &[
        // duplicate id
        &["policy", "deny", "--id", "allow-read", "--tool", "x"],
        // argument condition without a tool/server selector
        &["policy", "deny", "--id", "a", "--arg-exact", "path=/etc"],
        // no selector at all
        &["policy", "deny", "--id", "b"],
        // relative path prefix (rejected by core validation)
        &[
            "policy",
            "deny",
            "--id",
            "c",
            "--tool",
            "t",
            "--arg-path-prefix",
            "path=etc/x",
        ],
        // malformed KEY=VALUE
        &[
            "policy",
            "deny",
            "--id",
            "d",
            "--tool",
            "t",
            "--arg-exact",
            "novalue",
        ],
        // missing --id, unknown flag, unknown effect
        &["policy", "deny", "--tool", "t"],
        &["policy", "deny", "--id", "e", "--tool", "t", "--value", "x"],
        &["policy", "block", "--id", "f", "--tool", "t"],
        // blank id and blank server
        &["policy", "deny", "--id", " ", "--tool", "t"],
        &["policy", "deny", "--id", "g", "--server", " "],
        // dotted (nested) argument key
        &[
            "policy",
            "deny",
            "--id",
            "h",
            "--tool",
            "t",
            "--arg-path-prefix",
            "opts.path=/etc",
        ],
        // remove a rule that does not exist
        &["policy", "remove", "--id", "nope"],
    ];
    for args in bad {
        let out = run(&with_dir(args, dir));
        assert!(!out.status.success(), "{args:?} should fail: {out:?}");
        assert_eq!(
            fs::read(&policy).unwrap(),
            before,
            "{args:?} modified the policy"
        );
    }
    assert_eq!(backups(&home), backups_before);
}

#[test]
fn add_list_remove_with_backups() {
    let (_temp, home) = init();
    let dir = home.to_str().unwrap();
    let out = run(&with_dir(
        &[
            "policy",
            "deny",
            "--id",
            "deny-rm",
            "--tool",
            "run_shell",
            "--arg-prefix",
            "cmd=rm ",
            "--arg-exact",
            "force=true",
        ],
        dir,
    ));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(backups(&home), 1);
    let policy: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(home.join("policy.json")).unwrap()).unwrap();
    let rule = policy["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["id"] == "deny-rm")
        .unwrap();
    assert_eq!(rule["required_capability"], "mcp:tools/call");
    assert_eq!(rule["parameter_conditions"][2]["expected"], true);
    assert_eq!(policy["version"], 2);

    let list = run(&with_dir(&["policy", "list"], dir));
    let text = String::from_utf8_lossy(&list.stdout);
    assert!(list.status.success());
    assert!(
        text.contains("deny-rm")
            && text.contains("run_shell")
            && text.contains("arguments.cmd Prefix \"rm \""),
        "{text}"
    );
    assert!(text.contains("restart your MCP client"));

    let out = run(&with_dir(&["policy", "remove", "--id", "deny-rm"], dir));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(backups(&home), 2);
    let list = run(&with_dir(&["policy", "list"], dir));
    assert!(!String::from_utf8_lossy(&list.stdout).contains("deny-rm"));
}

#[test]
fn any_tool_allows_explicitly_unscoped_rules() {
    let (_temp, home) = init();
    let out = run(&with_dir(
        &[
            "policy",
            "deny",
            "--id",
            "no-ssh",
            "--arg-path-prefix",
            "path=/home/u/.ssh",
            "--any-tool",
        ],
        home.to_str().unwrap(),
    ));
    assert!(out.status.success(), "{out:?}");
    let check = run(&with_dir(&["policy", "check"], home.to_str().unwrap()));
    // Valid, but the lint explains the unknown-matches-restrictive effect.
    assert!(check.status.success());
    assert!(String::from_utf8_lossy(&check.stdout).contains("warning: rule \"no-ssh\""));
}

#[test]
fn check_reports_hand_written_mistakes() {
    let (_temp, home) = init();
    let dir = home.to_str().unwrap();
    let policy = home.join("policy.json");
    let ok = run(&with_dir(&["policy", "check"], dir));
    let text = String::from_utf8_lossy(&ok.stdout);
    assert!(ok.status.success(), "{text}");
    assert!(text.contains("digest ") && text.contains("HighAssurance engine starts"));

    // `value` instead of `expected`, missing fields: invalid, exit 1.
    fs::write(
        &policy,
        r#"{"format_version":2,"id":"p","version":1,"canonical_version":1,"semantics_version":2,
          "action_classes":{"mcp.tools/call":"Mission"},"rules":[
          {"id":"d","action_type":"mcp.tools/call","effect":"Deny",
           "parameter_conditions":[{"key":"tool","operator":"Exact","value":"x"}]}]}"#,
    )
    .unwrap();
    let bad = run(&with_dir(&["policy", "check"], dir));
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stdout).starts_with("INVALID"));
    // Mutating commands refuse to build on an invalid policy.
    let out = run(&with_dir(
        &["policy", "deny", "--id", "z", "--tool", "t"],
        dir,
    ));
    assert!(!out.status.success());

    // A policy format 1 document (no action_classes, written before G7) is
    // invalid for evaluation, with a migration hint.
    fs::write(
        &policy,
        r#"{"id":"p","version":1,"canonical_version":1,"semantics_version":2,"rules":[]}"#,
    )
    .unwrap();
    let v1 = run(&with_dir(&["policy", "check"], dir));
    assert_eq!(v1.status.code(), Some(1));
    let text = String::from_utf8_lossy(&v1.stdout);
    assert!(
        text.contains("unsupported policy format version 1"),
        "{text}"
    );
    assert!(text.contains("praetore policy classify --policy"), "{text}");

    // Valid JSON, but approval without capability: warned.
    fs::write(
        &policy,
        r#"{"format_version":2,"id":"p","version":1,"canonical_version":1,"semantics_version":2,
          "action_classes":{"mcp.tools/call":"Mission"},"rules":[
          {"id":"allow","action_type":"mcp.tools/call","effect":"Allow","required_capability":"mcp:tools/call",
           "target":null,"parameter_conditions":[],"context_conditions":[]},
          {"id":"ra","action_type":"mcp.tools/call","effect":"RequireApproval","required_capability":null,
           "target":null,"parameter_conditions":[],"context_conditions":[]}]}"#,
    )
    .unwrap();
    let warned = run(&with_dir(&["policy", "check"], dir));
    let text = String::from_utf8_lossy(&warned.stdout);
    assert!(warned.status.success(), "{text}");
    assert!(text.contains("without required_capability"), "{text}");
}

#[test]
fn concurrent_policy_writes_are_locked_out() {
    let (_temp, home) = init();
    let dir = home.to_str().unwrap();
    let before = fs::read(home.join("policy.json")).unwrap();
    fs::write(home.join("policy.json.lock"), "123\n").unwrap();
    let out = run(&with_dir(
        &["policy", "deny", "--id", "x", "--tool", "t"],
        dir,
    ));
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("another praetore-mcp policy command is running")
    );
    assert_eq!(fs::read(home.join("policy.json")).unwrap(), before);
    fs::remove_file(home.join("policy.json.lock")).unwrap();
    let out = run(&with_dir(
        &["policy", "deny", "--id", "x", "--tool", "t"],
        dir,
    ));
    assert!(out.status.success(), "{out:?}");
    assert!(!home.join("policy.json.lock").exists(), "lock released");
}

#[cfg(unix)]
#[test]
fn init_never_chmods_an_existing_home_and_creates_new_dirs_private() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let existing = temp.path().join("existing");
    fs::create_dir(&existing).unwrap();
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        run(&["init", "--dir", existing.to_str().unwrap()])
            .status
            .success()
    );
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&existing), 0o755);
    assert_eq!(mode(&existing.join("keys")), 0o700);
    assert_eq!(mode(&existing.join("receipts")), 0o700);

    let fresh = temp.path().join("a").join("b");
    assert!(
        run(&["init", "--dir", fresh.to_str().unwrap()])
            .status
            .success()
    );
    assert_eq!(mode(&temp.path().join("a")), 0o700);
    assert_eq!(mode(&fresh), 0o700);
}

#[cfg(unix)]
#[test]
fn a_rule_added_with_a_symlinked_path_prefix_is_written_resolved() {
    let (_temp, home) = init();
    let dir = home.to_str().unwrap();
    let base = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(base.path()).unwrap();
    std::fs::create_dir(root.join("real")).unwrap();
    std::os::unix::fs::symlink(root.join("real"), root.join("alias")).unwrap();
    let prefix_of = |id: &str| {
        let policy = praetore_core::Policy::from_json(
            &fs::read_to_string(home.join("policy.json")).unwrap(),
        )
        .unwrap();
        let rule = policy.rules.iter().find(|rule| rule.id == id).unwrap();
        rule.parameter_conditions
            .iter()
            .find(|condition| condition.key == "arguments.path")
            .unwrap()
            .expected
            .as_str()
            .unwrap()
            .to_owned()
    };
    let real = root.join("real").display().to_string();
    for (id, given) in [
        ("via-alias", root.join("alias")),
        ("canonical", root.join("real")),
    ] {
        let out = run(&[
            "policy",
            "deny",
            "--id",
            id,
            "--tool",
            "write_file",
            "--arg-path-prefix",
            &format!("path={}", given.display()),
            "--dir",
            dir,
        ]);
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        // Either way the rule holds the resolved prefix, so `policy check`
        // has nothing to warn about.
        assert_eq!(prefix_of(id), real, "{stdout}");
        assert!(!stdout.contains("warning"), "{stdout}");
        assert_eq!(
            stdout.contains("note: path prefix") && stdout.contains("resolves to"),
            id == "via-alias",
            "{stdout}"
        );
    }
    let out = run(&["policy", "check", "--dir", dir]);
    assert!(out.status.success(), "{out:?}");
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("resolves to"),
        "{out:?}"
    );
}

/// G7: `init` writes a format 2 policy that declares `mcp.tools/call` as
/// Mission, so new homes classify every MCP call (observe refuses
/// unclassified calls).
#[test]
fn init_declares_the_mcp_action_type_as_mission() {
    let (_temp, home) = init();
    let policy =
        praetore_core::Policy::from_json(&fs::read_to_string(home.join("policy.json")).unwrap())
            .unwrap();
    assert_eq!(policy.format_version, 2);
    assert_eq!(
        policy.action_classes.get("mcp.tools/call"),
        Some(&praetore_core::ActionClass::Mission)
    );
}

fn write_dotted_allow(home: &Path) {
    let mut policy = praetore_mcp::store::default_policy();
    policy.rules.push(
        PolicyRule::new("allow-dotted", ACTION_TYPE, PolicyEffect::Allow)
            .with_capability(CAPABILITY)
            .with_parameter_condition(PolicyCondition::exact("tool", json!("echo")))
            .with_parameter_condition(PolicyCondition::exact("arguments.a.b", json!("x"))),
    );
    fs::write(
        home.join("policy.json"),
        serde_json::to_string_pretty(&policy).unwrap(),
    )
    .unwrap();
}

/// A hand-written condition `arguments.a.b` is not a nested field. `policy
/// check` exits 1. An ordinary warning (allow-all next to a tool deny) still
/// exits 0; that case is `policy_check_warns_about_allow_all_with_tool_denies`.
#[test]
fn policy_check_exits_1_when_an_argument_key_contains_a_dot() {
    let (_temp, home) = init();
    let dir = home.to_str().unwrap();
    write_dotted_allow(&home);
    let out = run(&["policy", "check", "--dir", dir]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("INVALID"), "{stdout}");
    assert!(stdout.contains("\"arguments.a.b\""), "{stdout}");
    assert!(
        stdout.contains("allow-dotted") && stdout.contains("nested"),
        "{stdout}"
    );
    assert!(!stdout.contains("OK "), "{stdout}");
}
