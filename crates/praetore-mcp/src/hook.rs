//! `praetore-mcp hook`: governs Claude Code's own tools (`Read`, `Write`,
//! `Edit`, `Bash` and the rest) with the policy, journal and approvals that
//! `wrap` uses for MCP servers.
//!
//! `hook run` is the `PreToolUse` command: one process per tool call, the
//! event on stdin. The call is evaluated as tool `<tool_name>` of the server
//! [`SERVER`], through the same [`proxy::decide`] as a `tools/call`, and the
//! answer is the exit code: 0 leaves the call to Claude Code's own
//! permissions, 2 blocks it. An [`Answer::Proceed`] cannot be built without
//! the id of a receipt that is on disk, so every other path blocks
//! (`docs/formal/HookCall.tla`). What the process cannot answer itself (it
//! does not start, is killed, times out) is closed by `onFailure: "block"`
//! in the entry `hook install` writes.
//!
//! `hook install` writes `.claude/settings.local.json`
//! ([`local_settings_path`]) with an explicit `disableAllHooks: false`: that
//! file has precedence over the `.claude/settings.json` a repository ships,
//! which could otherwise turn every hook off.

use crate::{
    gate::{Evaluator, Gate, Mode},
    install::{self, WrapTarget},
    json::JsonValue,
    proxy::{self, CallDecision, ToolCall},
    relay::GateOrError,
    store::Home,
};
use serde_json::json;
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

/// The server name of Claude Code's own tools in rules and receipts.
pub const SERVER: &str = "claude-code";
/// Every tool except those of MCP servers, which `wrap` governs. Claude Code
/// reads it as an unanchored JavaScript regular expression.
pub const MATCHER: &str = "^(?!mcp__)";
/// Longer than the journal lock waits, so a busy journal is reported by
/// `hook run` and not by the timeout.
const TIMEOUT_SECONDS: u32 = 60;
/// Recorded in the installed args when the file had no `disableAllHooks`,
/// so `hook uninstall` removes the one `hook install` added.
pub(crate) const ORIGINAL_DISABLE_ABSENT: &str = "--orig-disable-all-hooks-absent";
const DISABLE_KEY: &str = "disableAllHooks";
const HOOKS_KEY: &str = "hooks";
const EVENT: &str = "PreToolUse";
/// The members of the settings file `hook install` writes, in the order it
/// adds them.
pub const SETTINGS_KEYS: [&str; 2] = [DISABLE_KEY, HOOKS_KEY];
/// Exit code Claude Code reads as "block this call"; stderr is the reason.
const BLOCK: i32 = 2;

/// What `hook run` tells Claude Code about one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// `receipt` is journaled and its decision lets the call run.
    Proceed {
        receipt: Uuid,
    },
    Block(String),
}

/// The tool call of a `PreToolUse` event.
fn parse_event(input: &[u8]) -> Result<ToolCall, String> {
    let text = std::str::from_utf8(input).map_err(|_| "the event is not UTF-8")?;
    let event = JsonValue::parse(text).map_err(|e| format!("the event is not strict JSON: {e}"))?;
    let text_of = |key: &str| event.get(key).and_then(JsonValue::as_str);
    if text_of("hook_event_name") != Some(EVENT) {
        return Err(format!("the event is not {EVENT}"));
    }
    let tool = text_of("tool_name").ok_or("the event has no tool_name")?;
    let arguments = event
        .get("tool_input")
        .ok_or("the event has no tool_input")?;
    Ok(ToolCall {
        id: None,
        params: json!({"name": tool, "arguments": arguments.to_value()}),
    })
}

/// Decides one event. The text of a block is what Claude reads: for a policy
/// decision it is what an MCP client gets (no rule named), and for a call
/// that got no receipt it says why.
pub fn answer(input: &[u8], mode: Mode, evaluator: &mut dyn Evaluator) -> Answer {
    let call = match parse_event(input) {
        Ok(call) => call,
        Err(error) => {
            return Answer::Block(format!(
                "PRÆTORE could not read this tool call, so it was refused (fail closed): {error}"
            ));
        }
    };
    let mut warnings = Vec::new();
    match proxy::decide(mode, SERVER, &call, evaluator, &mut warnings) {
        CallDecision::Forward(Some(receipt)) => Answer::Proceed { receipt },
        // A declared Safety action, which `wrap` forwards ungoverned. No tool
        // of Claude Code is one.
        CallDecision::Forward(None) => {
            Answer::Block("PRÆTORE has no receipt for this tool call, so it was refused.".into())
        }
        CallDecision::Block(text) => Answer::Block(text),
        CallDecision::Unrecorded(text) => Answer::Block(format!("{text}\n{}", warnings.join("\n"))),
    }
}

/// Exit code for `answer`, with the reason of a block on `stderr`. A panic
/// is a block too: its own exit code (101) would let the call run in a
/// Claude Code older than `onFailure`.
fn exit_code(answer: impl FnOnce() -> Answer, stderr: &mut dyn Write) -> i32 {
    let text = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(answer)) {
        Ok(Answer::Proceed { .. }) => return 0,
        Ok(Answer::Block(text)) => text,
        Err(_) => "PRÆTORE failed on this tool call, so it was refused (fail closed).".into(),
    };
    // Blocks with or without a reader for the reason.
    let _ = writeln!(stderr, "{text}");
    BLOCK
}

/// `hook run`: answers the event on stdin.
pub fn run(home: &Home, mode: Mode) -> i32 {
    let decide = || {
        let limit = crate::relay::MAX_CLIENT_LINE_BYTES;
        let mut input = Vec::new();
        match std::io::stdin()
            .lock()
            .take(limit as u64 + 1)
            .read_to_end(&mut input)
        {
            Err(error) => Answer::Block(format!(
                "PRÆTORE could not read this tool call, so it was refused (fail closed): {error}"
            )),
            Ok(_) if input.len() > limit => Answer::Block(format!(
                "PRÆTORE refused this tool call: it is over {limit} bytes."
            )),
            Ok(_) => answer(&input, mode, &mut GateOrError(Gate::load(home, mode))),
        }
    };
    exit_code(decide, &mut std::io::stderr())
}

/// A `hook run` handler found in a settings file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub exe: String,
    pub dir: String,
    pub mode: Option<Mode>,
    original_disable_absent: bool,
    /// The group and handler are what `hook install` writes: nothing added
    /// (`if`, `async`), removed (`onFailure`) or changed (`matcher`).
    pub as_written: bool,
}

/// The matcher group `hook install` writes for `target`.
fn group(target: &WrapTarget, original_disable_absent: bool) -> JsonValue {
    let object = |entries: Vec<(&str, JsonValue)>| {
        JsonValue::Object(
            entries
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
        )
    };
    let mut args = vec![
        "hook",
        "run",
        "--dir",
        &target.dir,
        "--mode",
        target.mode.as_str(),
    ];
    if original_disable_absent {
        args.push(ORIGINAL_DISABLE_ABSENT);
    }
    let timeout = JsonValue::parse(&TIMEOUT_SECONDS.to_string()).unwrap_or(JsonValue::Null);
    let handler = object(vec![
        ("type", JsonValue::string("command")),
        ("command", JsonValue::string(&target.exe)),
        (
            "args",
            JsonValue::Array(args.into_iter().map(JsonValue::string).collect()),
        ),
        ("timeout", timeout),
        ("onFailure", JsonValue::string("block")),
    ]);
    object(vec![
        ("matcher", JsonValue::string(MATCHER)),
        ("hooks", JsonValue::Array(vec![handler])),
    ])
}

/// `handler` of `group`, when it is a `praetore-mcp hook run`.
fn installed(group_value: &JsonValue, handler: &JsonValue) -> Option<Installed> {
    let exe = handler.get("command").and_then(JsonValue::as_str)?;
    let args = install::string_args(handler)?;
    if !install::is_praetore_command(exe) || !args.starts_with(&["hook".into(), "run".into()]) {
        return None;
    }
    let dir = install::flag_once(&args, "--dir").unwrap_or_default();
    let mode = install::flag_once(&args, "--mode").and_then(Mode::parse);
    let original_disable_absent = args.iter().any(|a| a == ORIGINAL_DISABLE_ABSENT);
    let as_written = mode.is_some_and(|mode| {
        let target = WrapTarget {
            exe: exe.to_owned(),
            dir: dir.to_owned(),
            mode,
        };
        *group_value == group(&target, original_disable_absent)
    });
    Some(Installed {
        exe: exe.to_owned(),
        dir: dir.to_owned(),
        mode,
        original_disable_absent,
        as_written,
    })
}

fn groups(doc: &JsonValue) -> &[JsonValue] {
    doc.get(HOOKS_KEY)
        .and_then(|hooks| hooks.get(EVENT))
        .and_then(JsonValue::as_array)
        .map_or(&[], Vec::as_slice)
}

fn handlers(group: &JsonValue) -> &[JsonValue] {
    group
        .get("hooks")
        .and_then(JsonValue::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Every `hook run` of a settings document.
pub fn find(doc: &JsonValue) -> Vec<Installed> {
    groups(doc)
        .iter()
        .flat_map(|group| handlers(group).iter().filter_map(|h| installed(group, h)))
        .collect()
}

/// The value of `disableAllHooks` in a settings document.
pub fn disable_all(doc: &JsonValue) -> Option<bool> {
    match doc.get(DISABLE_KEY) {
        Some(JsonValue::Bool(value)) => Some(*value),
        _ => None,
    }
}

/// Removes every `hook run` and the containers that leaves empty. Returns
/// what was removed.
fn remove(doc: &mut JsonValue) -> Vec<Installed> {
    let removed = find(doc);
    if removed.is_empty() {
        return removed;
    }
    let mut kept = Vec::new();
    for mut group in groups(doc).to_vec() {
        let left: Vec<JsonValue> = handlers(&group)
            .iter()
            .filter(|handler| installed(&group, handler).is_none())
            .cloned()
            .collect();
        if left.len() == handlers(&group).len() {
            kept.push(group);
        } else if !left.is_empty() {
            group.set("hooks", JsonValue::Array(left), None);
            kept.push(group);
        }
    }
    if let Some(hooks) = doc.get_mut(HOOKS_KEY) {
        if kept.is_empty() {
            hooks.remove(EVENT);
        } else {
            hooks.set(EVENT, JsonValue::Array(kept), None);
        }
        if matches!(hooks, JsonValue::Object(entries) if entries.is_empty()) {
            doc.remove(HOOKS_KEY);
        }
    }
    removed
}

/// Puts one `hook run` in a settings document, in place of any other, and
/// pins `disableAllHooks` to false. Without `mode` the installed mode stays
/// (observe when there is none), so running it again never turns enforce
/// off. Refuses a document it would have to reinterpret.
pub fn install_into(
    doc: &mut JsonValue,
    exe: String,
    dir: String,
    mode: Option<Mode>,
) -> Result<Mode, String> {
    if !matches!(doc, JsonValue::Object(_)) {
        return Err("the document is not a JSON object".into());
    }
    match doc.get(HOOKS_KEY) {
        None => {}
        Some(hooks @ JsonValue::Object(_)) => {
            if hooks
                .get(EVENT)
                .is_some_and(|event| event.as_array().is_none())
            {
                return Err(format!("\"{HOOKS_KEY}.{EVENT}\" is not an array"));
            }
        }
        Some(_) => return Err(format!("{HOOKS_KEY:?} is not an object")),
    }
    let absent = !doc.contains_key(DISABLE_KEY);
    if !absent && disable_all(doc) != Some(false) {
        return Err(format!(
            "it sets {DISABLE_KEY:?} and not to false: every hook is off on purpose. Remove that line first"
        ));
    }
    let before = remove(doc);
    let mode = mode
        .or_else(|| before.iter().find_map(|hook| hook.mode))
        .unwrap_or(Mode::Observe);
    let absent = absent || before.iter().any(|hook| hook.original_disable_absent);
    doc.set(DISABLE_KEY, JsonValue::Bool(false), None);
    if !doc.contains_key(HOOKS_KEY) {
        doc.set(HOOKS_KEY, JsonValue::Object(Vec::new()), None);
    }
    let mut all = groups(doc).to_vec();
    all.push(group(&WrapTarget { exe, dir, mode }, absent));
    if let Some(hooks) = doc.get_mut(HOOKS_KEY) {
        hooks.set(EVENT, JsonValue::Array(all), None);
    }
    Ok(mode)
}

/// Undoes [`install_into`].
pub fn uninstall_from(doc: &mut JsonValue) {
    let removed = remove(doc);
    if removed.iter().any(|hook| hook.original_disable_absent) && disable_all(doc) == Some(false) {
        doc.remove(DISABLE_KEY);
    }
}

/// One line per `hook run` and `disableAllHooks` of `doc`, for a diff.
pub fn describe(doc: &JsonValue) -> Vec<String> {
    let mut lines: Vec<String> = disable_all(doc)
        .map(|value| format!("{DISABLE_KEY}: {value}"))
        .into_iter()
        .collect();
    lines.extend(
        groups(doc)
            .iter()
            .flat_map(|group| handlers(group).iter().map(move |h| (group, h)))
            .filter(|(group, handler)| installed(group, handler).is_some())
            .map(|(_, handler)| format!("{EVENT}: {}", install::command_line(handler))),
    );
    lines
}

/// The `.claude/settings.local.json` Claude Code (2.1.211 or later) reads
/// for a session started in `project`: the one at the root of the main
/// checkout when `project` is in a git repository or one of its worktrees,
/// so one install covers the repository. It is the one in `project` outside
/// a repository, on Windows, when that root is the home directory, or when
/// the root, its `.git` or its `.claude` belongs to another user.
pub fn local_settings_path(project: &Path, user_home: Option<&Path>) -> PathBuf {
    let root = (!cfg!(windows))
        .then(|| checkout_root(project))
        .flatten()
        .filter(|root| {
            let same = |home: &Path| home.canonicalize().is_ok_and(|home| home == *root);
            !user_home.is_some_and(same)
                && [root.clone(), root.join(".git"), root.join(".claude")]
                    .iter()
                    .all(|path| owned_by_this_user(path))
        });
    root.as_deref()
        .unwrap_or(project)
        .join(".claude")
        .join("settings.local.json")
}

/// The root of the main checkout of the repository `project` is in.
fn checkout_root(project: &Path) -> Option<PathBuf> {
    let project = project.canonicalize().ok()?;
    let top = project
        .ancestors()
        .find(|dir| dir.join(".git").symlink_metadata().is_ok())?;
    let git = top.join(".git");
    if git.is_dir() {
        return Some(top.to_path_buf());
    }
    // A linked worktree: `.git` names its git directory, whose `commondir`
    // leads to the main checkout's `.git`. A submodule has no `commondir`.
    let text = std::fs::read_to_string(&git).ok()?;
    let git_dir = top.join(text.trim().strip_prefix("gitdir:")?.trim());
    let Ok(common) = std::fs::read_to_string(git_dir.join("commondir")) else {
        return Some(top.to_path_buf());
    };
    let common = git_dir.join(common.trim()).canonicalize().ok()?;
    if common.file_name()? == ".git" {
        common.parent().map(Path::to_path_buf)
    } else {
        Some(top.to_path_buf())
    }
}

/// A missing path belongs to nobody else.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn owned_by_this_user(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid takes no argument, touches no memory and cannot fail.
    let user = unsafe { libc::geteuid() };
    std::fs::metadata(path).map_or(true, |metadata| metadata.uid() == user)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn owned_by_this_user(_path: &Path) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        gate::{ForwardedCall, GateError, Verdict},
        journal::JournalError,
        unparsed::UnparsedLine,
    };
    use praetore_core::DecisionOutcome;
    use serde_json::Value;

    struct Fixed(Result<Verdict, GateError>);

    impl Evaluator for Fixed {
        fn evaluate(&mut self, server: &str, params: &Value) -> Result<Verdict, GateError> {
            assert_eq!(server, SERVER);
            assert_eq!(params["name"], "Read");
            assert_eq!(params["arguments"]["file_path"], "/p/.env");
            self.0.clone()
        }
        fn record_unparsed(&mut self, _: &str, _: &UnparsedLine) -> Result<Verdict, GateError> {
            unreachable!()
        }
        fn evaluate_result(
            &mut self,
            _: &str,
            _: &ForwardedCall,
            _: &Value,
        ) -> Result<Option<Verdict>, GateError> {
            unreachable!()
        }
    }

    const EVENT_JSON: &[u8] =
        br#"{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"/p/.env"}}"#;

    /// `RunsOnlyWithReceipt` and `RunsOnlyWhenPermitted` of
    /// `docs/formal/HookCall.tla`, over every verdict the gate can return.
    /// The spec is not model-checked in CI; this test is what runs.
    #[test]
    fn a_call_runs_only_with_a_journaled_receipt_that_permits_it() {
        let spec = include_str!("../../../docs/formal/HookCall.tla");
        for name in ["RunsOnlyWithReceipt ==", "RunsOnlyWhenPermitted =="] {
            assert!(spec.contains(name), "the spec no longer defines {name}");
        }
        let mut proceeded = 0;
        for mode in [Mode::Observe, Mode::Enforce] {
            for outcome in [
                DecisionOutcome::Allow,
                DecisionOutcome::Deny,
                DecisionOutcome::RequireApproval,
            ] {
                for journaled in [
                    Ok(PathBuf::new()),
                    Err(JournalError::Unavailable("disk full".into())),
                    Err(JournalError::Unverifiable("number".into())),
                ] {
                    for consumed in [None, Some("id".to_owned())] {
                        for unclassified in [false, true] {
                            let permitted = !unclassified
                                && (mode == Mode::Observe
                                    || outcome == DecisionOutcome::Allow
                                    || (outcome == DecisionOutcome::RequireApproval
                                        && consumed.is_some()));
                            let evidence_id = Uuid::new_v4();
                            let verdict = Verdict {
                                outcome,
                                unclassified,
                                evidence_id,
                                rule_ids: vec!["secret-rule".into()],
                                reason: String::new(),
                                journaled: journaled.clone(),
                                consumed_approval: consumed.clone(),
                                hold_message: None,
                            };
                            let got = answer(EVENT_JSON, mode, &mut Fixed(Ok(verdict.clone())));
                            match got {
                                Answer::Proceed { receipt } => {
                                    assert!(journaled.is_ok() && permitted, "{verdict:?}");
                                    assert_eq!(receipt, evidence_id);
                                    proceeded += 1;
                                }
                                Answer::Block(text) => {
                                    assert!(!(journaled.is_ok() && permitted), "{verdict:?}");
                                    assert!(!text.contains("secret-rule"), "{text}");
                                }
                            }
                        }
                    }
                }
            }
        }
        // Observe: 3 outcomes x 2; enforce: ALLOW x 2 and one consumed approval.
        assert_eq!(proceeded, 9);
    }

    #[test]
    fn a_call_without_a_verdict_is_blocked_in_both_modes() {
        for mode in [Mode::Observe, Mode::Enforce] {
            for error in [
                GateError::Failed("no keys".into()),
                GateError::UnclassifiedAction {
                    action_type: "x".into(),
                },
                // `wrap` forwards this one without a receipt.
                GateError::SafetyActionNotGoverned {
                    action_type: "safety:x".into(),
                },
            ] {
                let got = answer(EVENT_JSON, mode, &mut Fixed(Err(error.clone())));
                assert!(matches!(got, Answer::Block(_)), "{mode:?} {error:?}");
            }
        }
    }

    #[test]
    fn a_panic_and_a_closed_stderr_still_exit_2() {
        struct Closed;
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert_eq!(exit_code(|| panic!("bug"), &mut Vec::new()), 2);
        assert_eq!(exit_code(|| Answer::Block("no".into()), &mut Closed), 2);
        let proceed = || Answer::Proceed {
            receipt: Uuid::new_v4(),
        };
        assert_eq!(exit_code(proceed, &mut Closed), 0);
    }
}
