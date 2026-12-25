//! `praetore-mcp hook`: governs Claude Code's own tools (`Read`, `Write`,
//! `Edit`, `Bash` and the rest) with the policy, journal and approvals that
//! `wrap` uses for MCP servers.
//!
//! `hook run` is the command of the three [`EVENTS`]: one process per event,
//! which it reads on stdin. On `PreToolUse` it decides the call. The call is
//! evaluated as tool `<tool_name>` of the server [`SERVER`], through the same
//! [`proxy::decide`] as a `tools/call`, and the answer is the exit code: 0
//! leaves the call to Claude Code's own permissions, 2 blocks it. An
//! [`Answer::Proceed`] cannot be built without the id of a receipt that is on
//! disk, so every other path blocks (`docs/formal/HookCall.tla`). What the
//! process cannot answer itself (it does not start, is killed, times out) is
//! closed by `onFailure: "block"` in the entry `hook install` writes.
//!
//! Another hook can change the arguments after that decision
//! (`updatedInput`), and Claude Code runs the changed ones. The two events
//! after the tool carry what ran: when no receipt covers it, [`ran`]
//! evaluates it and journals a second one, which `verify` fails when the
//! policy does not permit it. An event that cannot be read gets a receipt
//! that `verify` fails too ([`ran_unread`]). That records what happened; it
//! cannot prevent it.
//!
//! `hook install` writes `.claude/settings.local.json`
//! ([`local_settings_path`]) with an explicit `disableAllHooks: false`: that
//! file has precedence over the `.claude/settings.json` a repository ships,
//! which could otherwise turn every hook off.

use crate::{
    gate::{Evaluator, Gate, Mode, ToolUse, ToolUseCall},
    install::{self, WrapTarget},
    json::JsonValue,
    proxy::{self, CallDecision, ToolCall},
    receipts,
    relay::{GateOrError, MAX_CLIENT_LINE_BYTES},
    store::Home,
    unparsed::{MAX_TOLERANT_TOOL_CHARS, ParseErrorClass, UnparsedLine},
};
use praetore_core::Evidence;
use serde::{
    Deserializer,
    de::{DeserializeSeed, IgnoredAny, MapAccess, Visitor},
};
use serde_json::{json, value::RawValue};
use sha2::{Digest, Sha256};
use std::{
    fmt,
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
/// Before a tool runs, after it succeeded and after it failed. The same
/// entry is installed for each.
const EVENTS: [&str; 3] = ["PreToolUse", "PostToolUse", "PostToolUseFailure"];
/// The events whose hooks can change the arguments of a call
/// (`updatedInput`).
const REWRITE_EVENTS: [&str; 2] = ["PreToolUse", "PermissionRequest"];
/// Longer than any id Claude Code sends; it is kept in the receipt.
const MAX_TOOL_USE_ID_BYTES: usize = 256;
/// The members of the settings file `hook install` writes, in the order it
/// adds them.
pub const SETTINGS_KEYS: [&str; 2] = [DISABLE_KEY, HOOKS_KEY];
/// Exit code Claude Code reads as "block this call"; stderr is the reason.
const BLOCK: i32 = 2;
/// For a failure that may come before or after the tool.
const UNKNOWN: &str = "If the tool had not run yet, it was refused (fail closed)";

/// What `hook run` tells Claude Code about one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// `receipt` is journaled and its decision lets the call run.
    Proceed {
        receipt: Uuid,
    },
    Block(String),
}

/// One event of [`EVENTS`].
struct Event {
    call: ToolCall,
    tool_use: ToolUseCall,
    /// The tool already ran, with these arguments.
    ran: bool,
}

/// An event that is not an [`Event`], with what could be read of it.
struct Unreadable {
    /// [`Event::ran`], when the event says which one it is.
    ran: Option<bool>,
    id: Option<String>,
    tool: Option<String>,
    error: String,
}

/// The members of an event that decide something, as written. Any other
/// member (`tool_response`) is only stepped over: a lone surrogate, its depth
/// and its size do not keep these from being read.
#[derive(Default)]
struct Members<'a> {
    event: Option<&'a RawValue>,
    id: Option<&'a RawValue>,
    tool: Option<&'a RawValue>,
    input: Option<&'a RawValue>,
}

/// Fills [`Members`], which keeps what was read before an error.
impl<'de> DeserializeSeed<'de> for &mut Members<'de> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for &mut Members<'de> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            let member = match key.as_str() {
                "hook_event_name" => &mut self.event,
                "tool_use_id" => &mut self.id,
                "tool_name" => &mut self.tool,
                "tool_input" => &mut self.input,
                _ => {
                    map.next_value::<IgnoredAny>()?;
                    continue;
                }
            };
            if member.replace(map.next_value()?).is_some() {
                // Neither of the two values was read.
                *member = None;
                return Err(serde::de::Error::custom(format!(
                    "duplicate object key {key:?}"
                )));
            }
        }
        Ok(())
    }
}

fn parse_event(input: &[u8]) -> Result<Event, Unreadable> {
    let mut members = Members::default();
    let mut deserializer = serde_json::Deserializer::from_slice(input);
    let whole = (&mut members)
        .deserialize(&mut deserializer)
        .and_then(|()| deserializer.end())
        .map_err(|e| e.to_string());
    let text = |member: Option<&RawValue>| match JsonValue::parse(member?.get()) {
        Ok(JsonValue::String(text)) => Some(text),
        _ => None,
    };
    let ran = match text(members.event).as_deref() {
        Some("PreToolUse") => Some(false),
        Some("PostToolUse" | "PostToolUseFailure") => Some(true),
        _ => None,
    };
    let id = text(members.id).filter(|id| !id.is_empty() && id.len() <= MAX_TOOL_USE_ID_BYTES);
    let tool = text(members.tool);
    let arguments = members
        .input
        .ok_or_else(|| "the event has no tool_input".to_owned())
        .and_then(|input| match input.get() {
            raw if raw.len() > MAX_CLIENT_LINE_BYTES => {
                Err(format!("tool_input is over {MAX_CLIENT_LINE_BYTES} bytes"))
            }
            raw => JsonValue::parse(raw),
        });
    let event = || {
        whole?;
        let ran = ran.ok_or_else(|| format!("the event is not one of {}", EVENTS.join(", ")))?;
        let id = id.as_deref().ok_or("the event has no usable tool_use_id")?;
        let tool = tool.as_deref().ok_or("the event has no tool_name")?;
        let arguments = arguments?.to_value();
        Ok(Event {
            tool_use: ToolUseCall::new(id, &arguments),
            call: ToolCall {
                id: None,
                params: json!({"name": tool, "arguments": arguments}),
            },
            ran,
        })
    };
    event().map_err(|error: String| Unreadable {
        ran,
        id,
        tool,
        error,
    })
}

/// Decides one call before it runs. The text of a block is what Claude reads: for a policy
/// decision it is what an MCP client gets (no rule named), and for a call
/// that got no receipt it says why.
fn answer(call: &ToolCall, mode: Mode, evaluator: &mut dyn Evaluator) -> Answer {
    let mut warnings = Vec::new();
    match proxy::decide(mode, SERVER, call, evaluator, &mut warnings) {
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

/// Compares what ran with what was evaluated. A call no receipt covers is
/// evaluated now and gets its own. `Err` is what Claude reads: the tool
/// cannot be undone.
fn ran(home: &Home, mode: Mode, event: Event) -> Result<(), String> {
    let Some(uncovered) = receipts::uncovered(home, &event.tool_use)? else {
        return Ok(());
    };
    let evidence = Gate::load(home, mode)?
        .for_tool_use(ToolUse::Ran {
            call: event.tool_use,
            uncovered,
        })
        .record_ran(SERVER, &event.call.params)
        .map_err(|error| error.to_string())?;
    checked(&evidence)
}

/// Records that a call ran and cannot be compared, so that `verify` fails.
fn ran_unread(home: &Home, mode: Mode, input: &[u8], event: Unreadable) -> Result<(), String> {
    let unparsed = UnparsedLine {
        line_sha256: hex::encode(Sha256::digest(input)),
        line_len: input.len(),
        parse_error: ParseErrorClass::of(input, &event.error),
        tolerant_tools: event
            .tool
            .iter()
            .map(|tool| crate::shown::bounded(tool, MAX_TOLERANT_TOOL_CHARS))
            .collect(),
        may_name_safety: false,
    };
    let evidence = Gate::load(home, mode)?
        .for_tool_use(ToolUse::Unread { id: event.id })
        .record_unread(SERVER, &unparsed)
        .map_err(|error| format!("{}; and no receipt says so: {error}", event.error))?;
    checked(&evidence).map_err(|error| format!("{error}: {}", event.error))
}

fn checked(evidence: &Evidence) -> Result<(), String> {
    receipts::check_ran(evidence)
        .map_err(|error| format!("{error}. Evidence id: {}", evidence.evidence_id))
}

/// What `hook run` does with one event; `Err` is the text of exit 2.
fn handle(home: &Home, mode: Mode, input: &[u8]) -> Result<(), String> {
    let after = |error| format!("PRÆTORE, after the call: {error}");
    let event = match parse_event(input) {
        Ok(event) => event,
        Err(event) => {
            return match event.ran {
                Some(true) => ran_unread(home, mode, input, event).map_err(after),
                Some(false) => Err(format!(
                    "PRÆTORE could not read this tool call, so it was refused (fail closed): {}",
                    event.error
                )),
                None => Err(format!(
                    "PRÆTORE could not read this event. {UNKNOWN}: {}",
                    event.error
                )),
            };
        }
    };
    if event.ran {
        return ran(home, mode, event).map_err(after);
    }
    let gate = Gate::load(home, mode).map(|gate| gate.for_tool_use(ToolUse::Asked(event.tool_use)));
    match answer(&event.call, mode, &mut GateOrError(gate)) {
        Answer::Proceed { .. } => Ok(()),
        Answer::Block(text) => Err(text),
    }
}

/// Exit code for `outcome`, with the reason of a block on `stderr`. A panic
/// is a block too: its own exit code (101) would let the call run in a
/// Claude Code older than `onFailure`.
fn exit_code(outcome: impl FnOnce() -> Result<(), String>, stderr: &mut dyn Write) -> i32 {
    let text = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(outcome)) {
        Ok(Ok(())) => return 0,
        Ok(Err(text)) => text,
        Err(_) => format!("PRÆTORE failed on this event. {UNKNOWN}."),
    };
    // Blocks with or without a reader for the reason.
    let _ = writeln!(stderr, "{text}");
    BLOCK
}

/// `hook run`: answers the event on stdin. Claude Code already holds it, so
/// only `tool_input` has a limit of size.
pub fn run(home: &Home, mode: Mode) -> i32 {
    let outcome = || {
        let mut input = Vec::new();
        // What was read before an error is an incomplete event.
        let _ = std::io::stdin().lock().read_to_end(&mut input);
        handle(home, mode, &input)
    };
    exit_code(outcome, &mut std::io::stderr())
}

/// A `hook run` handler found in a settings file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub exe: String,
    pub dir: String,
    pub mode: Option<Mode>,
    original_disable_absent: bool,
    /// The group and handler are what `hook install` writes: nothing added
    /// (`if`, `async`), removed (`onFailure`) or changed (`matcher`), and
    /// the same for every one of [`EVENTS`].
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

/// `handler` of `group_value`, when it is a `praetore-mcp hook run`.
fn installed(doc: &JsonValue, group_value: &JsonValue, handler: &JsonValue) -> Option<Installed> {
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
        let written = group(&target, original_disable_absent);
        *group_value == written
            && EVENTS
                .iter()
                .all(|event| groups(doc, event).contains(&written))
    });
    Some(Installed {
        exe: exe.to_owned(),
        dir: dir.to_owned(),
        mode,
        original_disable_absent,
        as_written,
    })
}

fn groups<'a>(doc: &'a JsonValue, event: &str) -> &'a [JsonValue] {
    doc.get(HOOKS_KEY)
        .and_then(|hooks| hooks.get(event))
        .and_then(JsonValue::as_array)
        .map_or(&[], Vec::as_slice)
}

fn handlers(group: &JsonValue) -> &[JsonValue] {
    group
        .get("hooks")
        .and_then(JsonValue::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Every `hook run` of a settings document, in any of [`EVENTS`].
pub fn find(doc: &JsonValue) -> Vec<Installed> {
    EVENTS
        .iter()
        .flat_map(|event| groups(doc, event))
        .flat_map(|group| {
            handlers(group)
                .iter()
                .filter_map(|handler| installed(doc, group, handler))
        })
        .collect()
}

/// The other hooks of a settings document that can change a call after
/// `hook run` evaluated it. Whether they do is not in the file. One that
/// takes only MCP tools is left out.
pub fn rewriters(doc: &JsonValue) -> Vec<String> {
    let mut found = Vec::new();
    for event in REWRITE_EVENTS {
        for group in groups(doc, event) {
            let matcher = group.get("matcher").and_then(JsonValue::as_str);
            if matcher.is_some_and(only_mcp_tools) {
                continue;
            }
            for handler in handlers(group) {
                if installed(doc, group, handler).is_none() {
                    let what = ["command", "url", "type"]
                        .iter()
                        .find_map(|key| handler.get(key).and_then(JsonValue::as_str));
                    found.push(format!("{event} {}", what.unwrap_or("?")));
                }
            }
        }
    }
    found
}

/// Whether a matcher cannot match a tool of Claude Code. It is a list
/// separated by `|` or `,`, or an unanchored regular expression. When every
/// piece starts with `mcp__`, so does every alternative of either.
fn only_mcp_tools(matcher: &str) -> bool {
    matcher
        .split(['|', ','])
        .all(|piece| piece.trim().starts_with("mcp__"))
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
    for event in EVENTS {
        let before = groups(doc, event).to_vec();
        let mut kept = Vec::new();
        for mut group in before.clone() {
            let left: Vec<JsonValue> = handlers(&group)
                .iter()
                .filter(|handler| installed(doc, &group, handler).is_none())
                .cloned()
                .collect();
            if left.len() == handlers(&group).len() {
                kept.push(group);
            } else if !left.is_empty() {
                group.set("hooks", JsonValue::Array(left), None);
                kept.push(group);
            }
        }
        if kept == before {
            continue;
        }
        if let Some(hooks) = doc.get_mut(HOOKS_KEY) {
            if kept.is_empty() {
                hooks.remove(event);
            } else {
                hooks.set(event, JsonValue::Array(kept), None);
            }
        }
    }
    if matches!(doc.get(HOOKS_KEY), Some(JsonValue::Object(entries)) if entries.is_empty()) {
        doc.remove(HOOKS_KEY);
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
            for event in EVENTS {
                if hooks.get(event).is_some_and(|e| e.as_array().is_none()) {
                    return Err(format!("\"{HOOKS_KEY}.{event}\" is not an array"));
                }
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
    let written = group(&WrapTarget { exe, dir, mode }, absent);
    for event in EVENTS {
        let mut all = groups(doc, event).to_vec();
        all.push(written.clone());
        if let Some(hooks) = doc.get_mut(HOOKS_KEY) {
            hooks.set(event, JsonValue::Array(all), None);
        }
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

/// One line per distinct `hook run`, with its events, and one for
/// `disableAllHooks`, for a diff.
pub fn describe(doc: &JsonValue) -> Vec<String> {
    let mut lines: Vec<String> = disable_all(doc)
        .map(|value| format!("{DISABLE_KEY}: {value}"))
        .into_iter()
        .collect();
    let mut runs: Vec<(String, Vec<&str>)> = Vec::new();
    for event in EVENTS {
        for group in groups(doc, event) {
            for handler in handlers(group) {
                if installed(doc, group, handler).is_none() {
                    continue;
                }
                let line = install::command_line(handler);
                match runs.iter_mut().find(|(known, _)| *known == line) {
                    Some((_, events)) => events.push(event),
                    None => runs.push((line, vec![event])),
                }
            }
        }
    }
    lines.extend(
        runs.into_iter()
            .map(|(line, events)| format!("{}: {line}", events.join(", "))),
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

    fn asked() -> ToolCall {
        parse_event(
            br#"{"hook_event_name":"PreToolUse","tool_name":"Read","tool_use_id":"t","tool_input":{"file_path":"/p/.env"}}"#,
        )
        .map_err(|event| event.error)
        .unwrap()
        .call
    }

    /// `RunsOnlyWithReceipt` and `RunsOnlyWhenPermitted` of
    /// `docs/formal/HookCall.tla`, over every verdict the gate can return.
    /// The spec is not model-checked in CI; this test is what runs.
    #[test]
    fn a_call_runs_only_with_a_journaled_receipt_that_permits_it() {
        let spec = include_str!("../../../docs/formal/HookCall.tla");
        for name in [
            "RunsOnlyWithReceipt ==",
            "RunsOnlyWhenPermitted ==",
            "WhatRanIsOnRecord ==",
            "VerifyFailsOnAnUnpermittedRun ==",
            "VerifyFailsOnARefusedRun ==",
            "VerifyFailsOnAnUnreadRun ==",
        ] {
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
                            let got = answer(&asked(), mode, &mut Fixed(Ok(verdict.clone())));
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
                let got = answer(&asked(), mode, &mut Fixed(Err(error.clone())));
                assert!(matches!(got, Answer::Block(_)), "{mode:?} {error:?}");
            }
        }
    }

    #[test]
    fn only_a_matcher_that_takes_no_tool_of_claude_code_is_left_out() {
        for (matcher, listed) in [
            (r#""mcp__fs__write""#, false),
            (r#""mcp__fs__.*""#, false),
            (r#""mcp__a|mcp__b, mcp__c""#, false),
            (r#""mcp__x|Read""#, true),
            (r#""mcp__x, Read""#, true),
            (r#""mcp__(x|.*)|Read""#, true),
            (r#""mcp__x|""#, true),
            (r#"".*mcp__x""#, true),
            (r#""*""#, true),
            (r#""""#, true),
            ("null", true),
        ] {
            let doc = JsonValue::parse(&format!(
                r#"{{"hooks":{{"PreToolUse":[{{"matcher":{matcher},"hooks":[{{"command":"x"}}]}}]}}}}"#
            ))
            .unwrap();
            assert_eq!(!rewriters(&doc).is_empty(), listed, "{matcher}");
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
        assert_eq!(exit_code(|| Err("no".into()), &mut Closed), 2);
        assert_eq!(exit_code(|| Ok(()), &mut Closed), 0);
    }
}
