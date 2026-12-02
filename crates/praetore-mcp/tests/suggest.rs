//! `praetore-mcp policy suggest`: the table for a server whose `tools/list`
//! carries MCP annotations, that nothing is written without `--apply`, and
//! what `wrap` then does with a call to each tool.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_praetore-mcp")
}

fn fake_server() -> PathBuf {
    let path = Path::new(bin())
        .parent()
        .unwrap()
        .join("examples")
        .join(format!("fake_server{}", std::env::consts::EXE_SUFFIX));
    assert!(
        path.exists(),
        "{} missing: run via `cargo test` so examples are built",
        path.display()
    );
    path
}

/// Runs praetore-mcp with the fake server's annotated tool list and `stdin`.
fn run(args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(bin())
        .args(args)
        .env("FAKE_SERVER_TOOLS", "annotated")
        .env_remove("FAKE_SERVER_PAGE_SIZE")
        .env_remove("FAKE_SERVER_EXIT_AT_START")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The table rows as (tool, suggested, why).
fn rows(stdout: &str) -> Vec<(String, String, String)> {
    stdout
        .lines()
        .skip(2)
        .take_while(|line| !line.is_empty())
        .map(|line| {
            (
                line[..28].trim().to_owned(),
                line[29..46].trim().to_owned(),
                line[47..].to_owned(),
            )
        })
        .collect()
}

fn row(tool: &str, suggested: &str, why: &str) -> (String, String, String) {
    (tool.to_owned(), suggested.to_owned(), why.to_owned())
}

#[test]
fn suggest_shows_a_table_writes_only_with_apply_and_wrap_follows_the_rules() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let dir = home.to_str().unwrap();
    assert!(run(&["init", "--dir", dir], "").status.success());
    let policy = home.join("policy.json");
    let empty = fs::read_to_string(&policy).unwrap();
    let server = fake_server();
    let server = server.to_str().unwrap();
    let suggest = |extra: &[&str]| {
        let mut args = vec!["policy", "suggest", "--dir", dir, "--server", "fake"];
        args.extend(extra);
        args.extend(["--", server]);
        run(&args, "")
    };

    // Without --apply: the table, and nothing written.
    let shown = suggest(&[]);
    assert_eq!(shown.status.code(), Some(0), "{shown:?}");
    let stdout = text(&shown.stdout);
    assert_eq!(
        rows(&stdout),
        [
            row("read_note", "ALLOW", "its name starts with \"read\""),
            row("peek", "ALLOW", "the server marks it read-only"),
            // The server calls it read-only; its name says it purges.
            row(
                "purge_cache",
                "REQUIRE_APPROVAL",
                "its name has the word \"purge\""
            ),
            row(
                "frobnicate",
                "REQUIRE_APPROVAL",
                "the server marks it destructive"
            ),
            row(
                "tidy",
                "REQUIRE_APPROVAL",
                "the server says it is not read-only"
            ),
            // A hint that is not a boolean is no hint.
            row("ponder", "no rule (DENY)", "no sign of what it does"),
            row(
                "safety_stop",
                "unchanged",
                "safety* name not declared Safety: refused in both modes"
            ),
        ],
        "{stdout}"
    );
    assert!(
        stdout.contains("2 ALLOW, 3 REQUIRE_APPROVAL, 1 left to default deny, 1 unchanged"),
        "{stdout}"
    );
    assert!(
        stdout.contains("to add these 5 rule(s): the same command with --apply"),
        "{stdout}"
    );
    assert_eq!(fs::read_to_string(&policy).unwrap(), empty);

    // --apply without a terminal and without --yes: asked, not written.
    let unconfirmed = suggest(&["--apply"]);
    assert_eq!(unconfirmed.status.code(), Some(1), "{unconfirmed:?}");
    assert!(
        text(&unconfirmed.stderr).contains("without confirmation; re-run with --yes"),
        "{unconfirmed:?}"
    );
    assert_eq!(fs::read_to_string(&policy).unwrap(), empty);
    assert!(!home.join("policy.json.lock").exists());

    // --apply --yes: one change with the five rules.
    let applied = suggest(&["--apply", "--yes"]);
    assert_eq!(applied.status.code(), Some(0), "{applied:?}");
    assert!(
        text(&applied.stdout).contains("added 5 suggested rule(s)"),
        "{applied:?}"
    );
    let written: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&policy).unwrap()).unwrap();
    let before: serde_json::Value = serde_json::from_str(&empty).unwrap();
    assert_eq!(
        written["version"].as_u64(),
        before["version"].as_u64().map(|version| version + 1)
    );
    let ids: Vec<&str> = written["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| rule["id"].as_str().unwrap())
        .filter(|id| !id.starts_with("detect-"))
        .collect();
    assert_eq!(
        ids,
        [
            "suggested-fake-read_note",
            "suggested-fake-peek",
            "suggested-fake-purge_cache",
            "suggested-fake-frobnicate",
            "suggested-fake-tidy",
        ]
    );

    // A second run has nothing to add and writes nothing.
    let after = fs::read_to_string(&policy).unwrap();
    let again = suggest(&["--apply", "--yes"]);
    assert_eq!(again.status.code(), Some(0), "{again:?}");
    assert!(text(&again.stdout).contains("nothing to add"), "{again:?}");
    assert_eq!(fs::read_to_string(&policy).unwrap(), after);

    // What enforce does with a call to each tool.
    let call = |id: u64, name: &str| {
        format!(
            "{}\n",
            serde_json::json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
                "params":{"name":name,"arguments":{}}})
        )
    };
    let input = [
        format!(
            "{}\n",
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":"2025-06-18","capabilities":{},
                "clientInfo":{"name":"t","version":"0"}}})
        ),
        call(2, "read_note"),
        call(3, "peek"),
        call(4, "purge_cache"),
        call(5, "ponder"),
    ]
    .concat();
    let wrapped = run(
        &[
            "wrap", "--dir", dir, "--name", "fake", "--mode", "enforce", "--", server,
        ],
        &input,
    );
    assert!(wrapped.status.success(), "{wrapped:?}");
    let executed = text(&wrapped.stderr);
    for (tool, ran) in [
        ("read_note", true),
        ("peek", true),
        ("purge_cache", false),
        ("ponder", false),
    ] {
        assert_eq!(
            executed.contains(&format!("fake_server: EXECUTED {tool}")),
            ran,
            "{tool}: {executed}"
        );
    }
    assert!(
        executed.contains("fake/purge_cache waiting for local approval"),
        "{executed}"
    );
}
