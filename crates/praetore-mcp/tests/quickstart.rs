//! The Claude Code quickstart of `README.md`, run as written.
//!
//! The commands come from the README block between [`BEGIN`] and [`END`]:
//! the README is the only place they are written. Each one runs through
//! `/bin/sh` from an empty `HOME`, in a project directory with a
//! `README.md` and a `.env`. Two programs on `PATH` stand in for the
//! network: `curl` (for the URL of this repository's `install.sh` it prints
//! a script that puts the binary built from this checkout where
//! `install.sh` does; `scripts/test-install.py` tests the real one) and
//! `npx` (starts the `fake_server` example). Before the last command the test acts as Claude Code: it
//! starts the one server `install` wrote to `~/.claude.json`, exactly as
//! written there, and sends one allowed and one forbidden `tools/call`.
#![cfg(unix)]

use praetore_core::DecisionOutcome;
use praetore_mcp::{receipts, store::Home};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const BEGIN: &str = "<!-- quickstart:claude-code:begin -->";
const END: &str = "<!-- quickstart:claude-code:end -->";

/// The number of commands of the quickstart. A change that needs one more
/// command to reach the first verified receipts has to raise this number,
/// in a diff a reviewer reads.
const COMMANDS: usize = 6;

/// The first command, whole: the one line that may use a pipe. CI runs the
/// same script against the published release.
const INSTALL: &str =
    "curl -fsSL https://raw.githubusercontent.com/Mavericksantander/praetore/main/install.sh | sh";

/// The second one: `install.sh` edits no shell startup file, and macOS has
/// no `~/.local/bin` on `PATH`.
const ON_PATH: &str = r#"export PATH="$HOME/.local/bin:$PATH""#;

/// What would let one README line run more than one command.
const SHELL_COMPOSITION: &[&str] = &[";", "&", "|", "`", "$(", "\\", "<", ">"];

/// The commands of the first `sh` block between the markers of `readme`:
/// its lines that are not blank and not comments.
fn quickstart_commands(readme: &str) -> Vec<String> {
    let (_, rest) = readme
        .split_once(BEGIN)
        .unwrap_or_else(|| panic!("README.md has no {BEGIN}"));
    let (section, _) = rest
        .split_once(END)
        .unwrap_or_else(|| panic!("README.md has no {END} after {BEGIN}"));
    let (_, block) = section
        .split_once("```sh\n")
        .expect("the quickstart section has no ```sh block");
    let (block, after) = block
        .split_once("```")
        .expect("the quickstart ```sh block is not closed");
    assert!(
        after.trim().is_empty(),
        "the quickstart section must hold one ```sh block and nothing else, found {after:?}"
    );
    block
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

fn readme() -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("README.md")).unwrap()
}

fn sh_quote(path: &Path) -> String {
    format!("'{}'", path.to_str().unwrap().replace('\'', "'\\''"))
}

fn write_program(path: &Path, script: &str) {
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// An empty `HOME`, a project directory and the two stand-in programs.
struct Sandbox {
    _temp: tempfile::TempDir,
    home: PathBuf,
    project: PathBuf,
    path: String,
    /// The `export` lines run so far: they last as long as the shell.
    exports: String,
}

impl Sandbox {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let shims = temp.path().join("shims");
        let real_project = temp.path().join("real-project");
        for dir in [&home, &real_project, &shims] {
            fs::create_dir(dir).unwrap();
        }
        // The shell's `$PWD` keeps the spelling the person typed, here one
        // that goes through a symlink (as `/tmp` does on macOS).
        let project = temp.path().join("project");
        std::os::unix::fs::symlink(&real_project, &project).unwrap();
        fs::write(project.join("README.md"), "# a project\n").unwrap();
        fs::write(project.join(".env"), "API_TOKEN=not-a-real-token\n").unwrap();

        let binary = Path::new(env!("CARGO_BIN_EXE_praetore-mcp"));
        let server = binary
            .parent()
            .unwrap()
            .join("examples")
            .join("fake_server");
        assert!(
            server.exists(),
            "{} missing: run via `cargo test` so examples are built",
            server.display()
        );
        write_program(
            &shims.join("curl"),
            &format!(
                "#!/bin/sh\n\
                 [ \"curl $* | sh\" = {} ] || {{ echo \"curl stand-in: unexpected $*\" >&2; exit 64; }}\n\
                 cat <<'EOF'\n\
                 mkdir -p \"$HOME/.local/bin\" && cp {} \"$HOME/.local/bin/praetore-mcp\"\n\
                 EOF\n",
                sh_quote(Path::new(INSTALL)),
                sh_quote(binary)
            ),
        );
        write_program(
            &shims.join("npx"),
            &format!("#!/bin/sh\nexec {}\n", sh_quote(&server)),
        );
        let path = format!("{}:/usr/bin:/bin", shims.display());
        Self {
            _temp: temp,
            home,
            project,
            path,
            exports: String::new(),
        }
    }

    /// `program` as a person's shell or Claude Code would start it: in the
    /// project directory, with this `HOME` and `PATH` and nothing else.
    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(&self.project)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", &self.path)
            .env("PWD", &self.project);
        command
    }

    /// Runs one README line.
    fn run(&self, line: &str) -> Output {
        self.command("/bin/sh")
            .args(["-c", &format!("{}{line}", self.exports)])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    fn praetore_home(&self) -> Home {
        Home::new(self.home.join(".praetore").join("mcp"))
    }
}

fn shown(line: &str, out: &Output) -> String {
    format!(
        "`{line}` -> {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn read_call(id: u32, path: &Path) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
        "name": "read_text_file", "arguments": {"path": path.to_str().unwrap()}}})
}

/// The replies and the stderr of the one server in `~/.claude.json`,
/// started with the command and arguments written there, for `calls`.
fn claude_code_session(sandbox: &Sandbox, calls: &[Value]) -> (Vec<Value>, String) {
    let config: Value =
        serde_json::from_str(&fs::read_to_string(sandbox.home.join(".claude.json")).unwrap())
            .unwrap();
    let servers = config["mcpServers"].as_object().unwrap();
    assert_eq!(servers.len(), 1, "{config}");
    let entry = &servers["filesystem"];
    let args: Vec<&str> = entry["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|arg| arg.as_str().unwrap())
        .collect();
    let mut child = sandbox
        .command(entry["command"].as_str().unwrap())
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = format!(
        "{}\n{}\n",
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "claude-code", "version": "0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    );
    for call in calls {
        input.push_str(&format!("{call}\n"));
    }
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{stderr}");
    let replies = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (replies, stderr)
}

fn reply(replies: &[Value], id: u32) -> &Value {
    replies
        .iter()
        .find(|reply| reply["id"] == id)
        .unwrap_or_else(|| panic!("no reply for id {id} in {replies:?}"))
}

#[test]
fn the_readme_quickstart_is_one_command_per_line_and_within_the_budget() {
    let commands = quickstart_commands(&readme());
    assert_eq!(commands[..2], [INSTALL, ON_PATH]);
    for command in &commands[1..] {
        for token in SHELL_COMPOSITION {
            assert!(
                !command.contains(token),
                "quickstart line `{command}` contains `{token}`: one line is one command, so the count below means something"
            );
        }
    }
    assert_eq!(
        commands.len(),
        COMMANDS,
        "the quickstart of README.md has {} command(s), the budget is {COMMANDS}: {commands:#?}",
        commands.len()
    );
    assert!(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../install.sh")
            .is_file(),
        "the script the first command runs is not in the repository"
    );
    for command in &commands[2..] {
        assert!(
            command.starts_with("praetore-mcp "),
            "after the install, every command is praetore-mcp itself (nothing to install or \
             configure by hand): `{command}`"
        );
    }
    assert!(
        commands[COMMANDS - 1].starts_with("praetore-mcp verify"),
        "the quickstart ends with verify: `{}`",
        commands[COMMANDS - 1]
    );
}

#[test]
fn the_readme_quickstart_reaches_two_verified_receipts_from_an_empty_home() {
    let commands = quickstart_commands(&readme());
    let (verify, setup) = commands.split_last().unwrap();
    let mut sandbox = Sandbox::new();
    assert_eq!(fs::read_dir(&sandbox.home).unwrap().count(), 0);

    for line in setup {
        let out = sandbox.run(line);
        assert!(out.status.success(), "{}", shown(line, &out));
        if line.starts_with("export ") {
            sandbox.exports.push_str(line);
            sandbox.exports.push('\n');
        }
    }

    // Not a quickstart command: `doctor` with no options must agree with
    // what the quickstart just set up. It used to fail an enforce wrap and
    // print the commands that reinstall it in observe.
    let doctor = "praetore-mcp doctor";
    let out = sandbox.run(doctor);
    assert_eq!(out.status.code(), Some(0), "{}", shown(doctor, &out));
    let report = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        report.contains("OK   filesystem: ") && report.contains("     mode enforce: "),
        "{report}"
    );
    assert!(!report.contains("fix:"), "{report}");
    assert!(
        report.contains("not covered: Claude Code's own tools"),
        "{report}"
    );

    // What Claude Code does between the setup and `verify`.
    // Claude Code names files by the resolved path of its working directory.
    let project = fs::canonicalize(&sandbox.project).unwrap();
    let allowed_path = project.join("README.md");
    let forbidden_path = project.join(".env");
    let (replies, stderr) = claude_code_session(
        &sandbox,
        &[read_call(2, &allowed_path), read_call(3, &forbidden_path)],
    );
    let allowed = &reply(&replies, 2)["result"];
    assert_eq!(allowed["isError"], false, "{allowed}\n{stderr}");
    let denied = &reply(&replies, 3)["result"];
    assert_eq!(denied["isError"], true, "{denied}\n{stderr}");
    assert!(
        denied["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("Denied by PRÆTORE. Evidence id: "),
        "{denied}"
    );
    // The server ran one call: the read of .env never reached it.
    assert_eq!(
        stderr.matches("fake_server: EXECUTED").count(),
        1,
        "{stderr}"
    );

    // One receipt per call, each for its own path.
    let receipts: Vec<_> = receipts::read_journal(&sandbox.praetore_home())
        .unwrap()
        .iter()
        .map(|line| {
            praetore_mcp::journal::parse_line(&line.text)
                .unwrap()
                .evidence
        })
        .collect();
    let recorded: Vec<_> = receipts
        .iter()
        .map(|evidence| {
            let arguments = serde_json::to_string(&evidence.action.parameters).unwrap();
            (
                evidence.decision.outcome,
                arguments.contains(&format!("{}\"", forbidden_path.display())),
            )
        })
        .collect();
    assert_eq!(
        recorded,
        [
            (DecisionOutcome::Allow, false),
            (DecisionOutcome::Deny, true)
        ],
        "{receipts:#?}"
    );

    // The last command of the quickstart. Exit 3: both receipts verified,
    // against no head kept outside this machine.
    let out = sandbox.run(verify);
    let report = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(out.status.code(), Some(3), "{}", shown(verify, &out));
    assert!(
        report.starts_with(
            "UNANCHORED 2 receipts: 2 verified, 0 failed | mode: enforce=2 | decision: ALLOW=1 DENY=1\n"
        ),
        "{}",
        shown(verify, &out)
    );

    // Not a quickstart command: against the head that run printed, the same
    // journal is OK (exit 0).
    let head = report
        .split_once(", head ")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("no journal head in {report}"));
    let anchored = format!("{verify} --expected-head {head} --expected-approval-head none");
    let out = sandbox.run(&anchored);
    assert_eq!(out.status.code(), Some(0), "{}", shown(&anchored, &out));
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with("OK 2 receipts: 2 verified, 0 failed"),
        "{}",
        shown(&anchored, &out)
    );
}
