//! Evaluates one MCP `tools/call` with the PRÆTORE HighAssurance engine and
//! appends the attested evidence to the receipts journal.

use crate::journal::{JournalError, VerifiedLine};
use crate::shown::Show;
use crate::store::{self, ACTION_TYPE, AUDIENCE, CAPABILITY, Home, LoadedHome, RESULT_ACTION_TYPE};
use crate::unparsed::{UNPARSED_LINE_ACTION_TYPE, UnparsedLine};
use praetore_core::{
    Action, AgentIdentity, AgentKeyPair, Authority, AuthorizationRequest, ClassifiedAction,
    DecisionOutcome, Evidence, FreshnessError, FreshnessLease, FreshnessProvider,
    HighAssuranceConfig, MatchOperator, Policy, PraetoreError, ReplayGuard, ReplayGuardError,
    authority::AuthorityId, engine::AuthorizationEngine, identity::AgentKeyFingerprint,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashSet},
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use time::{Duration, OffsetDateTime};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

/// Context key binding the proxy mode into the signed intent and evidence.
pub const MODE_CONTEXT_KEY: &str = "praetore.mode";
/// Context key naming the component that produced the request.
pub const PROXY_CONTEXT_KEY: &str = "praetore.proxy";
/// Context key recording, for each argument a `PathPrefix` rule covers, the
/// value the client sent, the value it resolves to and the check result.
pub const PATH_CHECK_CONTEXT_KEY: &str = "praetore.path_check";
/// Context key naming, in the receipt of a call forwarded with a local
/// approval, the approval id it consumed. It is signed with the intent, so
/// the receipts journal records which approval each forwarded call used.
pub const APPROVAL_CONTEXT_KEY: &str = "praetore.approval_id";
/// Context key binding a receipt of `hook run` to one tool call of Claude
/// Code: a [`ToolUse`].
pub const TOOL_USE_CONTEXT_KEY: &str = "praetore.tool_use";
/// Value the engine sees instead of a path that does not resolve to itself.
/// It is not absolute, so core's `PathPrefix` treats it as unsafe: it
/// matches every DENY / REQUIRE_APPROVAL `PathPrefix` rule and no ALLOW one.
pub const UNRESOLVED_PATH: &str = "praetore-mcp:path-check-failed";
/// Maximum canonical size of `arguments` (and the flattened copies) kept
/// inline in the action. Larger arguments are replaced by their SHA-256 so
/// a receipt always stays below the 64 KiB evidence limit.
pub const MAX_INLINE_ARGUMENTS_BYTES: usize = 8 * 1024;
const MAX_INLINE_TOOL_BYTES: usize = 512;
const INTENT_LIFETIME: Duration = Duration::seconds(60);
const MAX_REPLAY_CLAIMS: usize = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Observe,
    Enforce,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Observe => "observe",
            Mode::Enforce => "enforce",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "observe" => Some(Mode::Observe),
            "enforce" => Some(Mode::Enforce),
            _ => None,
        }
    }
}

/// What the proxy does with a call whose signed decision is DENY. The proxy
/// test `a_deny_is_blocked_exactly_when_deny_effect_says_so` holds
/// `proxy::handle_client_line` to this table, and the dashboard describes a
/// DENY receipt only through it, so the page cannot call "blocked" a call
/// the proxy forwarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyEffect {
    /// Not forwarded: the wrapped server never saw the call.
    Blocked,
    /// Forwarded: observe mode recorded the decision and did not apply it.
    NotApplied,
}

impl DenyEffect {
    /// `unclassified` is [`Verdict::unclassified`]: a call whose action type
    /// the policy does not declare is refused in both modes (G7).
    pub fn of(mode: Mode, unclassified: bool) -> Self {
        match (unclassified, mode) {
            (true, Mode::Observe | Mode::Enforce) | (false, Mode::Enforce) => Self::Blocked,
            (false, Mode::Observe) => Self::NotApplied,
        }
    }

    /// The word `/api/state` serves for this effect.
    pub fn label(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::NotApplied => "not_applied",
        }
    }
}

/// One tool call of Claude Code, as an event of `hook run` names it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolUseCall {
    pub id: String,
    /// Of all the arguments, also when the receipt holds only their digest.
    pub arguments_sha256: String,
}

/// What a `hook run` receipt says about the tool call it is about. Another
/// hook can change the arguments after they were evaluated, so what was
/// asked and what ran are told apart here (`docs/formal/HookCall.tla`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ToolUse {
    /// Evaluated before it ran: the decision was applied.
    Asked(ToolUseCall),
    /// It had already run, and no receipt covers it.
    Ran {
        call: ToolUseCall,
        uncovered: Uncovered,
    },
    /// It had already run, and the event that says with which arguments
    /// could not be read. `id` when that much was.
    Unread { id: Option<String> },
}

/// Why no receipt covers a call that ran. `asked` is the receipt of the same
/// call before it ran.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Uncovered {
    NeverAsked,
    /// It ran with other arguments.
    Changed {
        asked: String,
    },
    /// That decision did not let it run.
    Refused {
        asked: String,
    },
}

impl ToolUseCall {
    pub fn new(id: &str, arguments: &Value) -> Self {
        let bytes = serde_json::to_vec(arguments).unwrap_or_default();
        Self {
            id: id.to_owned(),
            arguments_sha256: sha256_hex(&bytes),
        }
    }
}

impl ToolUse {
    /// The tool use a receipt signs; `None` for a receipt of `wrap`.
    pub fn of(evidence: &Evidence) -> Result<Option<Self>, String> {
        evidence
            .context
            .get(TOOL_USE_CONTEXT_KEY)
            .map(|value| {
                serde_json::from_value(value.clone())
                    .map_err(|e| format!("invalid {TOOL_USE_CONTEXT_KEY}: {e}"))
            })
            .transpose()
    }
}

/// Result of a successful evaluation.
#[derive(Debug, Clone)]
pub struct Verdict {
    pub outcome: DecisionOutcome,
    /// G7: the engine refused the call because the policy does not declare
    /// its action type (signed DENY, engine guard `unclassified_action`).
    /// Refused in both modes.
    pub unclassified: bool,
    pub evidence_id: Uuid,
    pub rule_ids: Vec<String>,
    pub reason: String,
    /// Whether the evidence reached the journal (fsynced).
    pub journaled: Result<PathBuf, JournalError>,
    /// Set when enforce consumed one local approval and the call may be
    /// forwarded once. The engine outcome stays `RequireApproval`.
    pub consumed_approval: Option<String>,
    /// Client-facing text when the call stays held for approval.
    pub hold_message: Option<String>,
}

/// Why a `tools/call` got no verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    /// G7: the call names a safety action (a tool whose name starts with
    /// `safety:` and that the policy declares `Safety`). PRÆTORE makes no
    /// decision about it: nothing was evaluated, signed, claimed or
    /// journaled.
    SafetyActionNotGoverned { action_type: String },
    /// G7: the call's action type is not declared in the policy's
    /// `action_classes`; refused before evaluation.
    UnclassifiedAction { action_type: String },
    /// Anything else that prevented a verdict (keys, signing, engine).
    Failed(String),
}

impl std::fmt::Display for GateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SafetyActionNotGoverned { action_type } => write!(
                f,
                "SAFETY_ACTION_NOT_GOVERNED: safety action {action_type:?} is not governed by PRÆTORE; it was not evaluated, signed or recorded"
            ),
            Self::UnclassifiedAction { action_type } => write!(
                f,
                "UNCLASSIFIED_ACTION: action type {action_type:?} is not declared in the policy's action_classes"
            ),
            Self::Failed(message) => f.write_str(message),
        }
    }
}

impl From<String> for GateError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

/// Whether a tool name starts with `safety`, ASCII case-insensitive, read
/// before any validation (G7). Such a call is either exactly a declared
/// Safety action or refused; it is never treated as a mission call.
pub fn is_safety_named(params: &Value) -> bool {
    params
        .get("name")
        .and_then(Value::as_str)
        .is_some_and(|name| {
            name.as_bytes()
                .get(..6)
                .is_some_and(|head| head.eq_ignore_ascii_case(b"safety"))
        })
}

/// The action type of a `tools/call` (G7). A tool whose name starts with
/// `safety:` is that safety action type; every other call is
/// [`ACTION_TYPE`], a mission action.
pub fn action_type_of(params: &Value) -> String {
    match params.get("name").and_then(Value::as_str) {
        Some(name) if name.starts_with(praetore_core::policy::SAFETY_ACTION_PREFIX) => {
            name.to_owned()
        }
        _ => ACTION_TYPE.to_owned(),
    }
}

/// Anything that can evaluate a `tools/call`. The proxy logic is generic over
/// this so it can be unit-tested without keys.
pub trait Evaluator {
    fn evaluate(&mut self, server: &str, params: &Value) -> Result<Verdict, GateError>;
    /// Signs and journals the receipt of a client line that does not parse
    /// ([`crate::unparsed`]). The caller decides what happens to the line
    /// from the mode alone; the verdict only reports the receipt.
    fn record_unparsed(&mut self, server: &str, line: &UnparsedLine) -> Result<Verdict, GateError>;
    /// Evaluates and journals the server's response to a forwarded call.
    /// `Ok(None)` when the policy does not declare [`RESULT_ACTION_TYPE`]:
    /// responses are then relayed unread.
    fn evaluate_result(
        &mut self,
        server: &str,
        call: &ForwardedCall,
        response: &Value,
    ) -> Result<Option<Verdict>, GateError>;
}

/// A `tools/call` request the proxy forwarded, kept until the server
/// answers it so the answer can be evaluated.
#[derive(Debug, Clone, PartialEq)]
pub struct ForwardedCall {
    pub id: Value,
    pub tool: Value,
    /// The call's receipt. A call forwarded without one (a declared Safety
    /// action, G7) is not governed, and neither is its response.
    pub request_evidence: Uuid,
}

/// Builds the action parameters for a server response: `server`, `tool`,
/// the call's evidence id, the response's digest and size, and every
/// `detect.<name>` key computed over the whole response object (result or
/// error, every key and string). The response itself is not kept inline.
pub fn build_result_parameters(server: &str, call: &ForwardedCall, response: &Value) -> Value {
    let bytes = serde_json::to_vec(response).unwrap_or_default();
    let mut out = Map::new();
    out.insert("server".into(), Value::String(server.to_owned()));
    let tool_bytes = serde_json::to_vec(&call.tool).unwrap_or_default();
    if tool_bytes.len() <= MAX_INLINE_TOOL_BYTES {
        out.insert("tool".into(), call.tool.clone());
    } else {
        out.insert("tool_sha256".into(), Value::String(sha256_hex(&tool_bytes)));
    }
    out.insert(
        "request_evidence_id".into(),
        Value::String(call.request_evidence.to_string()),
    );
    out.insert(
        "response_kind".into(),
        Value::String(
            if response.get("error").is_some() {
                "error"
            } else {
                "result"
            }
            .into(),
        ),
    );
    out.insert("response_sha256".into(), Value::String(sha256_hex(&bytes)));
    out.insert("response_bytes".into(), json!(bytes.len()));
    crate::detect::scan(response).write_into(&mut out);
    Value::Object(out)
}

/// Builds the action parameters for a `tools/call`.
///
/// `server`, `tool` and `arguments` are always present (missing values are
/// JSON `null`). Top-level argument keys are also copied as
/// `arguments.<key>`, because policy conditions only address top-level
/// parameter keys. Oversized values are replaced by digests; v2 policy
/// semantics then treat conditions on the missing keys as unknown, which
/// matches DENY / REQUIRE_APPROVAL rules and never an ALLOW rule (fail-safe).
///
/// `digest_only` forces the digest form; it is used when the inline form is
/// rejected by core validation (depth, unsafe integers, node count).
pub fn build_parameters(server: &str, params: &Value, digest_only: bool) -> Value {
    let tool = params.get("name").cloned().unwrap_or(Value::Null);
    let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
    // Detectors read the full arguments in both forms: the digest form
    // still carries every `detect.<name>` key, so oversized arguments are
    // scanned like any other.
    let findings = crate::detect::scan(&arguments);
    let mut out = Map::new();
    out.insert("server".into(), Value::String(server.to_owned()));

    let tool_bytes = serde_json::to_vec(&tool).unwrap_or_default();
    if !digest_only && tool_bytes.len() <= MAX_INLINE_TOOL_BYTES {
        out.insert("tool".into(), tool);
    } else {
        out.insert("tool_sha256".into(), Value::String(sha256_hex(&tool_bytes)));
        out.insert("tool_omitted".into(), Value::Bool(true));
    }

    let argument_bytes = serde_json::to_vec(&arguments).unwrap_or_default();
    if !digest_only && argument_bytes.len() <= MAX_INLINE_ARGUMENTS_BYTES {
        if let Value::Object(entries) = &arguments {
            for (key, value) in entries {
                out.insert(format!("arguments.{key}"), value.clone());
            }
        }
        out.insert("arguments".into(), arguments);
    } else {
        out.insert(
            "arguments_sha256".into(),
            Value::String(sha256_hex(&argument_bytes)),
        );
        out.insert("arguments_bytes".into(), json!(argument_bytes.len()));
        out.insert("arguments_omitted".into(), Value::Bool(true));
    }
    findings.write_into(&mut out);
    Value::Object(out)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// In-process replay guard. Request IDs are fresh UUIDv4s minted by this
/// proxy; the guard rejects reuse within the process and fails closed when
/// full instead of evicting. It is not durable across restarts (see README).
#[derive(Default)]
struct MemoryReplayGuard(Mutex<HashSet<(Uuid, Uuid, Uuid)>>);

impl ReplayGuard for MemoryReplayGuard {
    fn claim_once(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        request_id: Uuid,
    ) -> Result<(), ReplayGuardError> {
        let mut claims = self.0.lock().map_err(|_| ReplayGuardError::Unavailable)?;
        if claims.len() >= MAX_REPLAY_CLAIMS {
            return Err(ReplayGuardError::Unavailable);
        }
        if claims.insert((tenant_id, agent_id, request_id)) {
            Ok(())
        } else {
            Err(ReplayGuardError::AlreadyClaimed)
        }
    }
}

/// Local freshness: there is no revocation source for LOCAL/DEV keys, so it
/// grants a one-minute lease. It still rejects malformed authority digests.
struct LocalFreshness;

impl FreshnessProvider for LocalFreshness {
    fn check(
        &self,
        _agent: &AgentKeyFingerprint,
        _authority_id: &AuthorityId,
        _policy_digest: &str,
        _now: OffsetDateTime,
    ) -> Result<FreshnessLease, FreshnessError> {
        Err(FreshnessError::InvalidResponse)
    }

    fn check_authority(
        &self,
        _agent: &AgentKeyFingerprint,
        _authority_id: &AuthorityId,
        authority_digest: &str,
        _policy_digest: &str,
        now: OffsetDateTime,
    ) -> Result<FreshnessLease, FreshnessError> {
        if authority_digest.len() != 64 {
            return Err(FreshnessError::InvalidResponse);
        }
        Ok(FreshnessLease {
            valid_until: now + Duration::minutes(1),
        })
    }
}

pub struct Gate {
    engine: AuthorizationEngine,
    agent_key: AgentKeyPair,
    agent: AgentIdentity,
    authority: Authority,
    policy_digest: String,
    mode: Mode,
    home: Home,
    journal: Journal,
    /// Parameter keys used by `PathPrefix` conditions (T-014).
    path_keys: BTreeSet<String>,
    /// Expected values of those conditions, for the case/normalization check.
    path_prefixes: BTreeSet<String>,
    /// `PRAETORE_MCP_APPROVAL_TTL_SECONDS`, from a caller whose environment
    /// is the person's ([`Gate::with_approval_ttl_env`]).
    approval_ttl_env: Option<OsString>,
    /// Signed into every receipt, for `hook run`.
    tool_use: Option<ToolUse>,
}

/// Parameter keys that some rule matches with `PathPrefix`.
pub fn path_prefix_keys(policy: &Policy) -> BTreeSet<String> {
    policy
        .rules
        .iter()
        .flat_map(|rule| &rule.parameter_conditions)
        .filter(|condition| condition.operator == MatchOperator::PathPrefix)
        .map(|condition| condition.key.clone())
        .collect()
}

/// Expected values of every `PathPrefix` condition, whatever its key.
pub fn path_prefix_values(policy: &Policy) -> BTreeSet<String> {
    policy
        .rules
        .iter()
        .flat_map(|rule| &rule.parameter_conditions)
        .filter(|condition| condition.operator == MatchOperator::PathPrefix)
        .filter_map(|condition| condition.expected.as_str().map(str::to_owned))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathCheck {
    /// The path resolves to itself (no symlink, `.` or `..` on the way).
    Same,
    /// The path resolves to another path (a symlink, `..`, a trailing `/.`).
    Differs,
    /// The path or its parent does not exist, is a dangling symlink, or is
    /// not UTF-8: it cannot be resolved now.
    Unresolved,
    /// The path resolves to itself, but it may name an entry at or under a
    /// policy `PathPrefix` that it does not match byte for byte: on a
    /// filesystem that ignores case or Unicode normalization (see
    /// [`folds_into_prefix`]), or through another spelling of the same
    /// directory, such as a macOS firmlink (see [`aliases_prefix`]).
    Ambiguous,
}

impl PathCheck {
    fn as_str(self) -> &'static str {
        match self {
            Self::Same => "same",
            Self::Differs => "differs",
            Self::Unresolved => "unresolved",
            Self::Ambiguous => "ambiguous",
        }
    }
}

/// Resolves an absolute path through the filesystem. A missing final
/// component is allowed (a file about to be created) if its parent resolves
/// and nothing, not even a dangling symlink, exists at that name.
pub fn resolve_path(lexical: &str) -> (PathCheck, Option<String>) {
    let path = Path::new(lexical);
    let resolved = match fs::canonicalize(path) {
        Ok(resolved) => resolved,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                return (PathCheck::Unresolved, None);
            };
            if fs::symlink_metadata(path).is_ok() {
                return (PathCheck::Unresolved, None);
            }
            match fs::canonicalize(parent) {
                Ok(parent) => parent.join(name),
                Err(_) => return (PathCheck::Unresolved, None),
            }
        }
        Err(_) => return (PathCheck::Unresolved, None),
    };
    let Ok(resolved) = resolved.into_os_string().into_string() else {
        return (PathCheck::Unresolved, None);
    };
    let normalized = match lexical.strip_suffix('/') {
        Some(stripped) if !stripped.is_empty() => stripped,
        _ => lexical,
    };
    let check = if normalized == resolved {
        PathCheck::Same
    } else {
        PathCheck::Differs
    };
    (check, Some(resolved))
}

/// How a directory compares the names in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insensitivity {
    /// `a` and `A` name the same entry.
    pub case: bool,
    /// Canonically equivalent Unicode strings (NFC `é`, NFD `e\u{301}`)
    /// name the same entry.
    pub normalization: bool,
}

impl Insensitivity {
    pub const NONE: Self = Self {
        case: false,
        normalization: false,
    };
    pub const FULL: Self = Self {
        case: true,
        normalization: true,
    };
}

/// Bound on fold rounds; every scalar reaches a fixed point well within it
/// (checked over all of Unicode by
/// `fold_key_is_idempotent_and_covers_every_mapping`).
const MAX_FOLD_ROUNDS: usize = 8;

/// Comparison key of a name under `mode`.
///
/// Case: Unicode full case folding (CaseFolding.txt, status C+F, via
/// `caseless`) and then upper- followed by lower-casing, repeated until the
/// key stops changing, so `ẞ`, `ß`, `ss` and `SS` share a key. With
/// normalization, every round works on NFD and the key is NFC: this contains
/// the canonical caseless match of Unicode D145 (`NFD(toCasefold(NFD(x)))`)
/// and is deliberately broader than any filesystem's folding (it also
/// merges `ı`/`I` and `İ`/`i`); a wider fold can only turn more paths into
/// [`PathCheck::Ambiguous`]. When case is folded, trailing `.` and ` ` are
/// dropped too (vfat/exfat on Linux ignore them; macOS FAT does not, which
/// only costs a few extra refusals there and on case-insensitive APFS).
/// When case or normalization is folded, every
/// `Default_Ignorable_Code_Point` and the SFM private-use range U+F000-F0FF
/// are dropped as well (HFS+ and macOS ExFAT ignore some of them).
fn fold_key(name: &str, mode: Insensitivity) -> String {
    // ASCII fast path, exact: NFC/NFD are the identity on ASCII and full
    // case folding of ASCII is `to_ascii_lowercase` (checked against the
    // slow path by `fold_key_is_idempotent_and_covers_every_mapping`).
    if name.is_ascii() {
        return if mode.case {
            name.to_ascii_lowercase()
                .trim_end_matches(['.', ' '])
                .to_owned()
        } else {
            name.to_owned()
        };
    }
    fold_key_slow(name, mode)
}

/// `Default_Ignorable_Code_Point` from Unicode 16.0.0
/// `DerivedCoreProperties.txt` (2024-05-31, sha256 `39d35161f2954497f69e08bd
/// b9e701493f476a3d30222de20028feda36c1dabd`), adjacent ranges merged.
const DEFAULT_IGNORABLE: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
];

/// Private-use range that macOS ExFAT and SMB use for the SFM mapping of
/// characters NTFS forbids; macOS ExFAT ignores some of it at the end of a
/// name.
const SFM_PRIVATE_USE: (u32, u32) = (0xF000, 0xF0FF);

/// Whether a name comparison that folds may ignore `c`: HFS+ ignores
/// U+200C-200F, U+202A-202E, U+206A-206F and U+FEFF anywhere in a name,
/// macOS ExFAT a leading U+FEFF and trailing SFM private-use characters.
/// Every `Default_Ignorable_Code_Point` and the SFM range are dropped.
fn is_fold_ignorable(c: char) -> bool {
    let c = u32::from(c);
    (SFM_PRIVATE_USE.0..=SFM_PRIVATE_USE.1).contains(&c)
        || DEFAULT_IGNORABLE
            .binary_search_by(|&(low, high)| {
                if high < c {
                    std::cmp::Ordering::Less
                } else if low > c {
                    std::cmp::Ordering::Greater
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
}

/// A non-empty segment made only of ignorable characters names, on a
/// folding filesystem, something the gate cannot pin down (an empty name or
/// the directory itself): such paths are `unresolved`.
fn has_ignorable_only_segment(path: &str, insensitivity: impl Fn(&str) -> Insensitivity) -> bool {
    let path_segments = segments(path);
    path_segments.iter().enumerate().any(|(index, name)| {
        !name.is_empty() && name.chars().all(is_fold_ignorable) && {
            let mode = insensitivity(&join_segments(&path_segments[..index]));
            mode.case || mode.normalization
        }
    })
}

fn fold_key_slow(name: &str, mode: Insensitivity) -> String {
    let name: String = if mode.case || mode.normalization {
        name.chars().filter(|&c| !is_fold_ignorable(c)).collect()
    } else {
        name.to_owned()
    };
    let name = name.as_str();
    let normalize = |text: String| -> String {
        if mode.normalization {
            text.nfd().collect()
        } else {
            text
        }
    };
    let mut key = normalize(name.to_owned());
    if mode.case {
        for _ in 0..MAX_FOLD_ROUNDS {
            let folded = normalize(caseless::default_case_fold_str(&key));
            let next = normalize(
                folded
                    .chars()
                    .flat_map(char::to_uppercase)
                    .flat_map(char::to_lowercase)
                    .collect(),
            );
            if next == key {
                break;
            }
            key = next;
        }
    }
    let key: String = if mode.normalization {
        key.nfc().collect()
    } else {
        key
    };
    // vfat/exfat on Linux (and Windows) drop trailing dots and spaces when
    // looking a name up; fold them on every case-folding filesystem.
    if mode.case {
        key.trim_end_matches(['.', ' ']).to_owned()
    } else {
        key
    }
}

fn segments(path: &str) -> Vec<&str> {
    let body = path.strip_prefix('/').unwrap_or(path);
    let body = body.strip_suffix('/').unwrap_or(body);
    if body.is_empty() {
        Vec::new()
    } else {
        body.split('/').collect()
    }
}

/// Returns a `prefix` that `path` is at or under once names are compared
/// the way the filesystem compares them, but not byte for byte; core's
/// lexical `PathPrefix` would then miss a path the filesystem treats as
/// inside the prefix. Each differing segment is compared with the
/// sensitivity of the directory that holds it, as reported by
/// `insensitivity` (queried only for names equal under full folding).
pub fn folds_into_prefix<'a>(
    path: &str,
    prefixes: &'a BTreeSet<String>,
    insensitivity: impl Fn(&str) -> Insensitivity,
) -> Option<&'a str> {
    let path_segments = segments(path);
    prefixes.iter().map(String::as_str).find(|prefix| {
        let prefix_segments = segments(prefix);
        if !prefix.starts_with('/') || prefix_segments.len() > path_segments.len() {
            return false;
        }
        let mut differs = false;
        for (index, (name, expected)) in path_segments.iter().zip(&prefix_segments).enumerate() {
            if name == expected {
                continue;
            }
            if fold_key(name, Insensitivity::FULL) != fold_key(expected, Insensitivity::FULL) {
                return false;
            }
            let dir = format!("/{}", path_segments[..index].join("/"));
            let mode = insensitivity(&dir);
            if fold_key(name, mode) != fold_key(expected, mode) {
                return false;
            }
            differs = true;
        }
        differs
    })
}

fn join_segments(segments: &[&str]) -> String {
    format!("/{}", segments.join("/"))
}

/// `(st_dev, st_ino)` of what `path` names, following symlinks.
#[cfg(unix)]
fn file_id(path: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path)
        .ok()
        .map(|metadata| (metadata.dev(), metadata.ino()))
}

/// No portable identity outside Unix: the alias check is skipped there.
#[cfg(not(unix))]
fn file_id(_path: &str) -> Option<(u64, u64)> {
    None
}

/// Per-call memo of [`file_id`]: policy prefixes usually share ancestors.
#[derive(Default)]
struct FileIds(std::cell::RefCell<std::collections::HashMap<String, Option<(u64, u64)>>>);

impl FileIds {
    fn get(&self, path: &str) -> Option<(u64, u64)> {
        if let Some(id) = self.0.borrow().get(path) {
            return *id;
        }
        let id = file_id(path);
        self.0.borrow_mut().insert(path.to_owned(), id);
        id
    }

    /// Depth and identity of the deepest existing ancestor-or-self of
    /// `segments`, walking down from `/` and stopping at the first that
    /// cannot be `stat`ed (nothing below it can be either).
    fn deepest(&self, segments: &[&str]) -> Option<(usize, (u64, u64))> {
        let mut found = None;
        for depth in 0..=segments.len() {
            match self.get(&join_segments(&segments[..depth])) {
                Some(id) => found = Some((depth, id)),
                None => break,
            }
        }
        found
    }
}

/// Whether `path_segments` is at or under `prefix_segments` once each
/// differing name is compared the way its directory compares names.
fn under_prefix_folded(
    path_segments: &[&str],
    prefix_segments: &[&str],
    insensitivity: impl Fn(&str) -> Insensitivity,
) -> bool {
    path_segments.len() >= prefix_segments.len()
        && path_segments
            .iter()
            .zip(prefix_segments)
            .enumerate()
            .all(|(index, (name, expected))| {
                name == expected
                    || fold_key(name, Insensitivity::FULL)
                        == fold_key(expected, Insensitivity::FULL)
                        && {
                            let mode = insensitivity(&join_segments(&path_segments[..index]));
                            fold_key(name, mode) == fold_key(expected, mode)
                        }
            })
}

/// Returns a `prefix` that `path` reaches on disk under another spelling of
/// the prefix (or of one of its ancestors): a macOS firmlink
/// (`/System/Volumes/Data/Users/u` is `/Users/u`), a bind mount of the
/// prefix itself, a hard link to a file that is the prefix, or a prefix
/// written through a symlink. The deepest existing ancestor-or-self of the
/// prefix is compared by `(st_dev, st_ino)` with each existing
/// ancestor-or-self of `path`; on a match, the rest of `path` must start
/// with the prefix's missing tail (names compared as the directory compares
/// them). A `path` lexically at or under the prefix is left to core, which
/// already matches it. Aliases of a *descendant* of the prefix are the job
/// of [`firmlink_spelling_into_prefix`] (macOS) and are not detected for
/// Linux bind mounts of a subdirectory.
///
/// Cost per covered argument: one `stat` per ancestor of `path` and per
/// distinct ancestor of the prefixes (memoized for the call).
pub fn aliases_prefix<'a>(
    path: &str,
    prefixes: &'a BTreeSet<String>,
    insensitivity: impl Fn(&str) -> Insensitivity + Copy,
) -> Option<&'a str> {
    let ids = FileIds::default();
    let path_segments = segments(path);
    let mut ancestors: Option<Vec<Option<(u64, u64)>>> = None;
    prefixes.iter().map(String::as_str).find(|prefix| {
        let prefix_segments = segments(prefix);
        if !prefix.starts_with('/') || path_segments.starts_with(&prefix_segments) {
            return false;
        }
        let Some((depth, id)) = ids.deepest(&prefix_segments) else {
            return false;
        };
        let tail = &prefix_segments[depth..];
        let ancestors = ancestors.get_or_insert_with(|| {
            (0..=path_segments.len())
                .map(|depth| ids.get(&join_segments(&path_segments[..depth])))
                .collect()
        });
        ancestors.iter().enumerate().any(|(index, ancestor)| {
            let rest = &path_segments[index..];
            *ancestor == Some(id)
                && under_prefix_folded(rest, tail, |dir: &str| {
                    // `dir` is relative to the matching ancestor.
                    let base = join_segments(&path_segments[..index]);
                    insensitivity(&match (base.as_str(), dir) {
                        (_, "/") => base.clone(),
                        ("/", _) => dir.to_owned(),
                        _ => format!("{base}{dir}"),
                    })
                })
        })
    })
}

/// macOS data volume: firmlinked directories (`/usr/share/firmlinks`:
/// `/Users`, `/private`, `/usr/local`, `/System/Library/Caches`, ...) are
/// also reachable under it.
pub const MACOS_DATA_VOLUME: &str = "/System/Volumes/Data";

/// The other macOS spelling of `path`: with [`MACOS_DATA_VOLUME`] added or
/// removed, when the deepest existing ancestor-or-self of `path` is the same
/// `(st_dev, st_ino)` under both spellings (everything below it then is
/// too). `None` elsewhere, and for paths outside firmlinked directories.
pub fn firmlink_spelling(path: &str) -> Option<String> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let path_segments = segments(path);
    let ids = FileIds::default();
    let (depth, id) = ids.deepest(&path_segments)?;
    let existing = join_segments(&path_segments[..depth]);
    let (other, other_existing) = match path.strip_prefix(MACOS_DATA_VOLUME) {
        Some(rest) if rest.starts_with('/') => (
            rest.to_owned(),
            existing.strip_prefix(MACOS_DATA_VOLUME)?.to_owned(),
        ),
        Some(_) => return None,
        None => (
            format!("{MACOS_DATA_VOLUME}{path}"),
            format!("{MACOS_DATA_VOLUME}{existing}"),
        ),
    };
    (!other_existing.is_empty() && file_id(&other_existing) == Some(id)).then_some(other)
}

/// Returns a `prefix` that the other macOS spelling of `path` (see
/// [`firmlink_spelling`]) is at or under, with names folded, while `path`
/// itself is not at or under it byte for byte. This catches what
/// [`aliases_prefix`] cannot: a prefix that contains the firmlink target,
/// such as DENY `/System/Volumes/Data` against `/Users/u/.ssh/x`, or DENY
/// `/usr` against `/System/Volumes/Data/usr/local/x`.
pub fn firmlink_spelling_into_prefix<'a>(
    path: &str,
    prefixes: &'a BTreeSet<String>,
    insensitivity: impl Fn(&str) -> Insensitivity + Copy,
) -> Option<&'a str> {
    let other = firmlink_spelling(path)?;
    let path_segments = segments(path);
    let other_segments = segments(&other);
    prefixes.iter().map(String::as_str).find(|prefix| {
        let prefix_segments = segments(prefix);
        prefix.starts_with('/')
            && !path_segments.starts_with(&prefix_segments)
            && under_prefix_folded(&other_segments, &prefix_segments, insensitivity)
    })
}

/// The `/System/Volumes/Data` spelling of a macOS firmlinked path (or any
/// path whose remainder is the same directory entry), for `policy check`.
pub fn firmlink_alias(prefix: &str) -> Option<String> {
    let rest = prefix.strip_prefix(MACOS_DATA_VOLUME)?;
    if !rest.starts_with('/') {
        return None;
    }
    let id = file_id(prefix)?;
    (file_id(rest) == Some(id)).then(|| rest.to_owned())
}

/// `policy check`: a prefix that is `/System`, `/System/Volumes`, or at or
/// under `/System/Volumes/Data` contains (or is) a firmlink target, so
/// arguments in the usual spelling (`/Users/...`, `/private/...`) are
/// `ambiguous` against it.
pub fn firmlink_prefix_warning(prefix: &str) -> Option<String> {
    let trimmed = match prefix.strip_suffix('/') {
        Some(stripped) if !stripped.is_empty() => stripped,
        _ => prefix,
    };
    let under_data =
        trimmed == MACOS_DATA_VOLUME || trimmed.starts_with(&format!("{MACOS_DATA_VOLUME}/"));
    if !(trimmed == "/System" || trimmed == "/System/Volumes" || under_data) {
        return None;
    }
    Some(match firmlink_alias(trimmed) {
        Some(alias) => format!(
            "is the macOS data-volume spelling of the firmlinked {alias:?}; clients use {alias:?}, which this rule treats as ambiguous (refused by DENY/REQUIRE_APPROVAL, never matched by ALLOW), so use {alias:?}"
        ),
        None => "contains macOS firmlink targets (/Users, /private, /usr/local, /System/Library/Caches, ... live on /System/Volumes/Data): arguments in their usual spelling are ambiguous against it (refused by DENY/REQUIRE_APPROVAL, never matched by ALLOW); write the rule on the usual spelling instead".to_owned(),
    })
}

/// Sensitivity of the filesystem holding `dir`. When it cannot be
/// established, the answer is [`Insensitivity::FULL`] (fail closed: at worst
/// a path that folds into a policy prefix is refused).
pub fn dir_insensitivity(dir: &str) -> Insensitivity {
    platform::dir_insensitivity(dir)
}

#[cfg(target_os = "macos")]
mod platform {
    use super::Insensitivity;
    use std::ffi::CString;

    /// APFS (both variants) and HFS+ ignore Unicode normalization; case
    /// sensitivity is per volume and `pathconf` reports it.
    pub fn dir_insensitivity(dir: &str) -> Insensitivity {
        let Ok(dir) = CString::new(dir) else {
            return Insensitivity::FULL;
        };
        // SAFETY: `dir` is a valid NUL-terminated string; `pathconf` only
        // reads it.
        let sensitive = unsafe { libc::pathconf(dir.as_ptr(), libc::_PC_CASE_SENSITIVE) };
        Insensitivity {
            case: sensitive != 1,
            normalization: true,
        }
    }
}

const EXT4_SUPER_MAGIC: u32 = 0xEF53;
const F2FS_SUPER_MAGIC: u32 = 0xF2F5_2010;
const TMPFS_MAGIC: u32 = 0x0102_1994;
#[cfg_attr(not(test), allow(dead_code))]
const XFS_SUPER_MAGIC: u32 = 0x5846_5342;
const BTRFS_SUPER_MAGIC: u32 = 0x9123_683E;

/// Linux decision from the `statfs` magic and the directory's casefold flag
/// (`None` when it could not be read). Only filesystems known to compare
/// names byte for byte are sensitive: btrfs, and ext4/f2fs/tmpfs
/// directories whose flags were read and lack `FS_CASEFOLD_FL`
/// (casefolded directories also normalize). Anything else (vfat, exfat,
/// ntfs, cifs, zfs, overlayfs..., or an unreadable flag) folds. XFS folds
/// too: a filesystem made with `mkfs.xfs -n version=ci` ignores ASCII case,
/// and telling it apart needs `XFS_IOC_FSGEOMETRY`, which is not probed.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn linux_insensitivity(kind: u32, casefold: Option<bool>) -> Insensitivity {
    match (kind, casefold) {
        (BTRFS_SUPER_MAGIC, _) => Insensitivity::NONE,
        (EXT4_SUPER_MAGIC | F2FS_SUPER_MAGIC | TMPFS_MAGIC, Some(false)) => Insensitivity::NONE,
        _ => Insensitivity::FULL,
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::{Insensitivity, linux_insensitivity};
    use std::{
        ffi::CString,
        fs::OpenOptions,
        os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    };

    /// `FS_CASEFOLD_FL` in `linux/fs.h`.
    const FS_CASEFOLD_FL: libc::c_int = 0x4000_0000;

    pub fn dir_insensitivity(dir: &str) -> Insensitivity {
        let Ok(path) = CString::new(dir) else {
            return Insensitivity::FULL;
        };
        // SAFETY: `statfs` is plain old data; all-zero is a valid value.
        let mut stats: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `path` is NUL-terminated and outlives the call; `stats`
        // is a valid, exclusive out pointer of the type libc declares.
        if unsafe { libc::statfs(path.as_ptr(), &mut stats) } != 0 {
            return Insensitivity::FULL;
        }
        // `f_type` is i64, u32 or i32 depending on the target; every magic
        // fits in the low 32 bits.
        #[allow(clippy::unnecessary_cast)]
        let kind = stats.f_type as u32;
        linux_insensitivity(kind, casefold(dir))
    }

    /// The directory's `FS_CASEFOLD_FL`, or `None` when it cannot be read
    /// (open or ioctl failure, including old kernels): the caller folds.
    fn casefold(dir: &str) -> Option<bool> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(dir)
            .ok()?;
        // The kernel writes an `int` (`put_user(flags, (int __user *)arg)`)
        // although the request number is declared with `long`: a `c_long`
        // buffer would put the flag in the wrong half on big-endian targets.
        let mut flags: libc::c_int = 0;
        // SAFETY: the fd is open for the whole call and `flags` is a valid,
        // exclusive pointer to the `int` the kernel writes.
        let result = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                libc::FS_IOC_GETFLAGS,
                &mut flags as *mut libc::c_int,
            )
        };
        (result == 0).then_some(flags & FS_CASEFOLD_FL != 0)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod platform {
    use super::Insensitivity;

    /// No sensitivity probe here (Windows NTFS is case-insensitive by
    /// default): fold everything.
    pub fn dir_insensitivity(_dir: &str) -> Insensitivity {
        Insensitivity::FULL
    }
}

/// Whether the first segment of an absolute path starts with `.`. On macOS
/// these are path-resolution aliases that `realpath` leaves as they are:
/// `/.nofollow/<path>` (the same entry without following symlinks),
/// `/.resolve/<n>/<path>`, `/.vol/<dev>/<ino>`. A stock Mac has nothing
/// else there but `/.file` (an empty, mode-000 file) and the
/// `/.VolumeIcon.icns` symlink. Treating every such first segment as
/// unresolved is fail closed for unknown magic directories too, and is case
/// independent (`/.NOFOLLOW`).
pub fn starts_at_dot_root(path: &str) -> bool {
    segments(path)
        .first()
        .is_some_and(|first| first.starts_with('.'))
}

/// Whether `path` lies under a root whose names the gate cannot resolve the
/// way the server will, so it is `unresolved` (fail closed):
///
/// - every OS: `/dev` and `/proc`. Their entries are per process
///   (`/dev/fd/N`, `/dev/stdin`, `/proc/self/fd/N`, `/proc/<pid>/root`,
///   `/proc/<pid>/cwd`): the gate would resolve them with its own file
///   descriptors and identity, the server opens them with its own. Accepted
///   over-rejection: a tool that writes to `/dev/null` through an argument
///   that a `PathPrefix` rule covers is refused by restrictive rules and
///   never allowed by ALLOW ones.
/// - macOS: a first segment that starts with `.` (see
///   [`starts_at_dot_root`]), and every system volume mount under
///   `/System/Volumes/<X>` other than `Data` (`Update/mnt1` is the live
///   system volume with another `st_dev`; `Preboot`, `VM`, `Recovery`, ...
///   hold no user files).
///
/// Names are compared as the directory compares them, so `/DEV/fd/4` is
/// caught on a case-insensitive root.
pub fn special_root(path: &str, insensitivity: impl Fn(&str) -> Insensitivity) -> bool {
    let path_segments = segments(path);
    let is = |index: usize, literal: &str| {
        path_segments.get(index).is_some_and(|name| {
            let mode = insensitivity(&join_segments(&path_segments[..index]));
            fold_key(name, mode) == fold_key(literal, mode)
        })
    };
    if is(0, "dev") || is(0, "proc") {
        return true;
    }
    cfg!(target_os = "macos")
        && (starts_at_dot_root(path)
            || (is(0, "System") && is(1, "Volumes") && path_segments.len() > 2 && !is(2, "Data")))
}

/// T-014: `PathPrefix` in core is lexical by design. Before evaluation, each
/// absolute string argument under `keys` is resolved; unless it resolves to
/// itself, the engine sees [`UNRESOLVED_PATH`] instead (fail closed). A path
/// that resolves to itself but names an entry at or under one of `prefixes`
/// without matching it byte for byte (case or normalization variants, a
/// firmlink, bind mount or other alias of the same directory) is
/// [`PathCheck::Ambiguous`] and hidden too. The bytes
/// forwarded to the server are never changed, so the engine either sees
/// exactly those bytes or the sentinel. Returns the record for
/// [`PATH_CHECK_CONTEXT_KEY`], or `None` when no covered argument is present.
pub fn check_paths(
    parameters: &mut Value,
    keys: &BTreeSet<String>,
    prefixes: &BTreeSet<String>,
) -> Option<Value> {
    check_paths_with(parameters, keys, prefixes, dir_insensitivity)
}

fn check_paths_with(
    parameters: &mut Value,
    keys: &BTreeSet<String>,
    prefixes: &BTreeSet<String>,
    insensitivity: impl Fn(&str) -> Insensitivity + Copy,
) -> Option<Value> {
    let mut record = Map::new();
    for key in keys {
        let Some(Value::String(lexical)) = parameters.get(key) else {
            continue;
        };
        // Relative and other non-absolute values are already unsafe for
        // core's `PathPrefix`; there is nothing to resolve.
        if !lexical.starts_with('/') {
            continue;
        }
        let lexical = lexical.clone();
        let special = |path: &str| {
            special_root(path, insensitivity) || has_ignorable_only_segment(path, insensitivity)
        };
        let (mut check, resolved) = if special(&lexical) {
            (PathCheck::Unresolved, None)
        } else {
            match resolve_path(&lexical) {
                // A symlink that resolves into a special root.
                (_, Some(resolved)) if special(&resolved) => {
                    (PathCheck::Unresolved, Some(resolved))
                }
                result => result,
            }
        };
        if check == PathCheck::Same
            && (folds_into_prefix(&lexical, prefixes, insensitivity).is_some()
                || aliases_prefix(&lexical, prefixes, insensitivity).is_some()
                || firmlink_spelling_into_prefix(&lexical, prefixes, insensitivity).is_some())
        {
            check = PathCheck::Ambiguous;
        }
        if check != PathCheck::Same {
            parameters[key.as_str()] = Value::String(UNRESOLVED_PATH.into());
        }
        record.insert(
            key.clone(),
            json!({"lexical": lexical, "resolved": resolved, "status": check.as_str()}),
        );
    }
    (!record.is_empty()).then_some(Value::Object(record))
}

impl Gate {
    pub fn load(home: &Home, mode: Mode) -> Result<Self, String> {
        let LoadedHome {
            agent_key,
            agent,
            authority,
            attester_key,
            issuer_pins,
            policy,
            ..
        } = store::load(home)?;
        if mode == Mode::Enforce {
            let refusals = crate::policy::enforce_refusals(&policy);
            if !refusals.is_empty() {
                return Err(format!("refusing to load policy: {}", refusals.join("; ")));
            }
        }
        let policy_digest = policy.digest().map_err(|e| format!("policy digest: {e}"))?;
        let path_keys = path_prefix_keys(&policy);
        let path_prefixes = path_prefix_values(&policy);
        let config = HighAssuranceConfig::new(policy_digest.clone(), issuer_pins, attester_key)
            .map_err(|e| format!("HighAssurance config: {e}"))?
            .with_audience(AUDIENCE)
            .with_replay_guard(Arc::new(MemoryReplayGuard::default()))
            .with_freshness_provider(Arc::new(LocalFreshness));
        let engine = AuthorizationEngine::production(policy, config)
            .map_err(|e| format!("cannot start HighAssurance engine ({}): {e}", e.code()))?;
        Ok(Self {
            engine,
            agent_key,
            agent,
            authority,
            policy_digest,
            mode,
            home: home.clone(),
            journal: Journal::new(home),
            path_keys,
            path_prefixes,
            approval_ttl_env: None,
            tool_use: None,
        })
    }

    /// The gate itself reads no environment variable: a project's settings
    /// set those of `hook run`.
    pub fn with_approval_ttl_env(mut self, value: Option<OsString>) -> Self {
        self.approval_ttl_env = value;
        self
    }

    pub fn for_tool_use(mut self, tool_use: ToolUse) -> Self {
        self.tool_use = Some(tool_use);
        self
    }

    /// The receipt of a call that already ran: evaluated and journaled, and
    /// never held for approval or matched with one.
    pub fn record_ran(&self, server: &str, params: &Value) -> Result<Evidence, GateError> {
        self.recorded(self.evaluate_evidence(server, params)?)
    }

    /// The receipt of a call that ran and whose event could not be read: a
    /// signed DENY that no rule decides.
    pub fn record_unread(&self, server: &str, event: &UnparsedLine) -> Result<Evidence, GateError> {
        self.recorded(self.unparsed_evidence(server, event)?)
    }

    fn recorded(&self, evidence: Evidence) -> Result<Evidence, GateError> {
        self.journal
            .record(&evidence)
            .map_err(|e| GateError::Failed(e.to_string()))?;
        Ok(evidence)
    }

    /// Whether some rule matches an argument with `PathPrefix`.
    pub fn has_path_rules(&self) -> bool {
        !self.path_keys.is_empty()
    }

    /// G7: classifies the call against the policy's `action_classes` before
    /// anything else: before path resolution, signing, the engine or the
    /// journal. A safety action or an undeclared action type is refused here.
    pub fn classify_call(&self, server: &str, params: &Value) -> Result<(), GateError> {
        // A name that starts with `safety` (any ASCII case) must be exactly a
        // declared Safety action; anything else with that start (`SAFETY:x`,
        // `safety:x ` with a trailing space or tab, `safety_x`, an
        // undeclared `safety:x`) is refused here, before `Action::new`, so it
        // is refused in observe mode too and never forwarded.
        if is_safety_named(params) {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if self.engine.policy().action_classes.get(name)
                != Some(&praetore_core::ActionClass::Safety)
            {
                return Err(GateError::UnclassifiedAction {
                    action_type: name.to_owned(),
                });
            }
        }
        let action_type = action_type_of(params);
        let action = Action::new(action_type.clone(), Some(server.to_owned()), json!({}))
            .map_err(|e| GateError::Failed(format!("{}: {e}", e.code())))?;
        match self.engine.policy().classify(action) {
            Ok(ClassifiedAction::Mission(_)) => Ok(()),
            Ok(ClassifiedAction::Safety(_)) => {
                Err(GateError::SafetyActionNotGoverned { action_type })
            }
            Err(PraetoreError::UnclassifiedAction { .. }) => {
                Err(GateError::UnclassifiedAction { action_type })
            }
            Err(e) => Err(GateError::Failed(format!("{}: {e}", e.code()))),
        }
    }

    /// Evaluates and returns the attested evidence without journaling it.
    pub fn evaluate_evidence(&self, server: &str, params: &Value) -> Result<Evidence, GateError> {
        self.evaluate_evidence_with(server, params, None)
    }

    /// [`Gate::evaluate_evidence`], with `approval_id` signed into the
    /// context under [`APPROVAL_CONTEXT_KEY`] when it is `Some`.
    pub fn evaluate_evidence_with(
        &self,
        server: &str,
        params: &Value,
        approval_id: Option<&str>,
    ) -> Result<Evidence, GateError> {
        // G7: classify first. A declared Safety call stops here with no
        // evaluation and no receipt; an unclassified one is refused by the
        // engine with a signed DENY, without evaluating any rule.
        let unclassified = match self.classify_call(server, params) {
            Ok(()) => false,
            Err(GateError::UnclassifiedAction { .. }) => true,
            Err(error) => return Err(error),
        };
        let action_type = if unclassified {
            unclassified_action_type(server, params)
        } else {
            action_type_of(params)
        };
        let target = Some(server.to_owned());
        let mut path_check = None;
        let mut inline = build_parameters(server, params, false);
        // Path arguments are resolved only for calls a rule can match.
        if !unclassified && !self.path_keys.is_empty() {
            path_check = check_paths(&mut inline, &self.path_keys, &self.path_prefixes);
        }
        let action = Action::new(action_type.clone(), target.clone(), inline)
            .or_else(|_| {
                // The digest form has no `arguments.<key>` copies, so no path
                // is checked; conditions on them are unknown (fail closed).
                path_check = None;
                Action::new(action_type, target, build_parameters(server, params, true))
            })
            .map_err(|e| format!("{}: {e}", e.code()))?
            .with_capability(CAPABILITY);
        let failed =
            |e: praetore_core::PraetoreError| GateError::Failed(format!("{}: {e}", e.code()));
        if unclassified {
            let action = self.engine.policy().unclassified(action).map_err(failed)?;
            let request = self.signed(
                AuthorizationRequest::new_unclassified(
                    self.agent.clone(),
                    self.authority.clone(),
                    action,
                )
                .map_err(failed)?,
                None,
                None,
            )?;
            return self.engine.refuse_unclassified(request).map_err(failed);
        }
        let action = self
            .engine
            .policy()
            .classify(action)
            .and_then(ClassifiedAction::into_mission)
            .map_err(failed)?;
        let request = self.signed(
            AuthorizationRequest::new(self.agent.clone(), self.authority.clone(), action)
                .map_err(failed)?,
            path_check,
            approval_id,
        )?;
        self.engine.evaluate(request).map_err(failed)
    }

    /// Whether the policy declares [`RESULT_ACTION_TYPE`], so responses to
    /// forwarded calls are evaluated.
    pub fn inspects_results(&self) -> bool {
        self.engine.policy().action_classes.get(RESULT_ACTION_TYPE)
            == Some(&praetore_core::ActionClass::Mission)
    }

    /// The attested evidence for a server response, not journaled.
    pub fn result_evidence(
        &self,
        server: &str,
        call: &ForwardedCall,
        response: &Value,
    ) -> Result<Evidence, GateError> {
        let failed =
            |e: praetore_core::PraetoreError| GateError::Failed(format!("{}: {e}", e.code()));
        let action = Action::new(
            RESULT_ACTION_TYPE,
            Some(server.to_owned()),
            build_result_parameters(server, call, response),
        )
        .map_err(failed)?
        .with_capability(CAPABILITY);
        let action = self
            .engine
            .policy()
            .classify(action)
            .and_then(ClassifiedAction::into_mission)
            .map_err(failed)?;
        let request = self.signed(
            AuthorizationRequest::new(self.agent.clone(), self.authority.clone(), action)
                .map_err(failed)?,
            None,
            None,
        )?;
        self.engine.evaluate(request).map_err(failed)
    }

    /// The signed DENY receipt of an unparseable client line, not journaled.
    /// Its action type is never classified: the engine refuses it with the
    /// unclassified-action guard, whatever the rules say. A policy that
    /// declares the type gets an error here, never a decision.
    pub fn unparsed_evidence(
        &self,
        server: &str,
        line: &UnparsedLine,
    ) -> Result<Evidence, GateError> {
        let failed =
            |e: praetore_core::PraetoreError| GateError::Failed(format!("{}: {e}", e.code()));
        let action = Action::new(
            UNPARSED_LINE_ACTION_TYPE,
            Some(server.to_owned()),
            line.parameters(server, self.mode),
        )
        .map_err(failed)?
        .with_capability(CAPABILITY);
        let action = self.engine.policy().unclassified(action).map_err(failed)?;
        let request = self.signed(
            AuthorizationRequest::new_unclassified(
                self.agent.clone(),
                self.authority.clone(),
                action,
            )
            .map_err(failed)?,
            None,
            None,
        )?;
        self.engine.refuse_unclassified(request).map_err(failed)
    }

    /// Adds the proxy context and signs the v2 intent with the agent key.
    fn signed<A: praetore_core::RequestAction>(
        &self,
        request: AuthorizationRequest<A>,
        path_check: Option<Value>,
        approval_id: Option<&str>,
    ) -> Result<AuthorizationRequest<A>, GateError> {
        let mut request = request
            .with_context(MODE_CONTEXT_KEY, Value::String(self.mode.as_str().into()))
            .with_context(
                PROXY_CONTEXT_KEY,
                Value::String(concat!("praetore-mcp/", env!("CARGO_PKG_VERSION")).into()),
            );
        if let Some(record) = path_check {
            request = request.with_context(PATH_CHECK_CONTEXT_KEY, record);
        }
        if let Some(id) = approval_id {
            request = request.with_context(APPROVAL_CONTEXT_KEY, Value::String(id.to_owned()));
        }
        if let Some(tool_use) = &self.tool_use {
            let value = serde_json::to_value(tool_use).map_err(|e| e.to_string())?;
            request = request.with_context(TOOL_USE_CONTEXT_KEY, value);
        }
        let now = OffsetDateTime::now_utc();
        request
            .sign_intent_v2(
                &self.agent_key,
                AUDIENCE,
                now,
                now + INTENT_LIFETIME,
                self.policy_digest.clone(),
            )
            .map_err(|e| format!("{}: {e}", e.code()))?;
        Ok(request)
    }
}

/// Action type recorded for an unclassified call (G7). A `safety*` tool name
/// that is a valid action type is recorded as itself; one that is not (a
/// trailing space or tab, for example) as [`UNCLASSIFIED_TOOL_ACTION_TYPE`],
/// with the raw name in the `tool` parameter. Any other call is
/// [`ACTION_TYPE`] (a policy that does not declare it).
fn unclassified_action_type(server: &str, params: &Value) -> String {
    if !is_safety_named(params) {
        return ACTION_TYPE.to_owned();
    }
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    match Action::new(name, Some(server.to_owned()), json!({})) {
        Ok(_) => name.to_owned(),
        Err(_) => UNCLASSIFIED_TOOL_ACTION_TYPE.to_owned(),
    }
}

/// Recorded action type for a `safety*` tool name that is not a valid action
/// type. Its inner spaces make it impossible to declare in `action_classes`
/// (printable ASCII only), so it is always unclassified.
pub const UNCLASSIFIED_TOOL_ACTION_TYPE: &str = "praetore-mcp unclassified tool name";

impl Evaluator for Gate {
    fn record_unparsed(&mut self, server: &str, line: &UnparsedLine) -> Result<Verdict, GateError> {
        let evidence = self.unparsed_evidence(server, line)?;
        let journaled = self.journal.record(&evidence);
        Ok(verdict_from(&evidence, journaled))
    }

    fn evaluate_result(
        &mut self,
        server: &str,
        call: &ForwardedCall,
        response: &Value,
    ) -> Result<Option<Verdict>, GateError> {
        if !self.inspects_results() {
            return Ok(None);
        }
        let evidence = self.result_evidence(server, call, response)?;
        let journaled = self.journal.record(&evidence);
        Ok(Some(verdict_from(&evidence, journaled)))
    }

    fn evaluate(&mut self, server: &str, params: &Value) -> Result<Verdict, GateError> {
        let evidence = self.evaluate_evidence(server, params)?;
        if self.mode != Mode::Enforce
            || evidence.decision.outcome != DecisionOutcome::RequireApproval
        {
            let journaled = self.journal.record(&evidence);
            return Ok(verdict_from(&evidence, journaled));
        }
        let sign_forward = |approval_id: &str| {
            self.evaluate_evidence_with(server, params, Some(approval_id))
                .map_err(|error| error.to_string())
        };
        let journal = |evidence: &Evidence| self.journal.record(evidence);
        use crate::approvals::HoldOrForward;
        Ok(
            match crate::approvals::on_require_approval(
                crate::approvals::TtlSources {
                    home: &self.home,
                    env: self.approval_ttl_env.as_deref(),
                },
                server,
                params,
                &evidence,
                &sign_forward,
                &journal,
            ) {
                HoldOrForward::Forward {
                    approval_id,
                    evidence,
                    journaled,
                } => {
                    let mut verdict = verdict_from(&evidence, Ok(journaled));
                    verdict.consumed_approval = Some(approval_id);
                    verdict
                }
                HoldOrForward::Hold { journaled, message } => {
                    let mut verdict = verdict_from(&evidence, Ok(journaled));
                    verdict.hold_message = Some(message);
                    verdict
                }
                HoldOrForward::Failed {
                    evidence,
                    journaled,
                    error,
                } => {
                    let ok = journaled.is_ok();
                    let mut verdict = verdict_from(&evidence, journaled);
                    // A receipt that is not journaled blocks the call on its
                    // own; the proxy says so.
                    if ok {
                        verdict.hold_message = Some(format!(
                            "This tool call was not executed. Local approval could not be recorded ({error}). Evidence id: {}",
                            evidence.evidence_id
                        ));
                    }
                    verdict
                }
            },
        )
    }
}

/// True for the signed DENY of a call whose action type the policy does not
/// declare (engine guard `unclassified_action`).
pub fn is_unclassified(evidence: &Evidence) -> bool {
    evidence.decision.outcome == DecisionOutcome::Deny
        && evidence.decision.decided_by()
            == Some(&praetore_core::DecidedBy::engine_guard(
                praetore_core::UNCLASSIFIED_ACTION_GUARD,
            ))
}

pub fn verdict_from(evidence: &Evidence, journaled: Result<PathBuf, JournalError>) -> Verdict {
    let outcome = evidence.decision.outcome;
    Verdict {
        unclassified: is_unclassified(evidence),
        outcome,
        evidence_id: evidence.evidence_id,
        rule_ids: evidence
            .decision
            .contributions
            .iter()
            .filter(|c| c.outcome == outcome)
            .map(|c| c.rule_id.clone())
            .collect(),
        reason: evidence.decision.reason.clone(),
        journaled,
        consumed_approval: None,
        hold_message: None,
    }
}

/// Hash-linked JSONL journal: `receipts/<UTC date>.jsonl`, one chained
/// entry per line (see [`crate::journal`]), fsynced after each write.
/// A short or failed write is truncated back to the previous length
/// (`journal_io`), so the receipt is not persisted.
pub struct Journal {
    dir: PathBuf,
    /// `verify` on this journal's home, for the errors that send there.
    verify: String,
}

impl Journal {
    pub fn new(home: &Home) -> Self {
        Self {
            dir: home.receipts_dir(),
            verify: crate::commands::command("verify", &home.root),
        }
    }

    pub fn path_for(&self, now: OffsetDateTime) -> PathBuf {
        let date = now.date();
        self.dir.join(format!(
            "{:04}-{:02}-{:02}.jsonl",
            date.year(),
            u8::from(date.month()),
            date.day()
        ))
    }

    /// Journals `evidence` as the next entry. The line is built and read
    /// back ([`VerifiedLine`]) before anything is written.
    pub fn record(&self, evidence: &Evidence) -> Result<PathBuf, JournalError> {
        #[cfg(test)]
        tests::JOURNAL_APPENDS.with(|appends| appends.set(appends.get() + 1));
        let unavailable = JournalError::Unavailable;
        store::ensure_dir(&self.dir, false).map_err(unavailable)?;
        // Held until the entry is on disk: the position read below must
        // still be the end of the journal when the line is written.
        let _lock = crate::journal::JournalLock::acquire(&self.dir).map_err(unavailable)?;
        let (path, position) = crate::journal::next_entry(
            &self.dir,
            self.path_for(OffsetDateTime::now_utc()),
            Some(&self.verify),
        )
        .map_err(unavailable)?;
        let line = VerifiedLine::new(&position, evidence).map_err(JournalError::Unverifiable)?;
        Self::append(&path, &line).map_err(unavailable)?;
        Ok(path)
    }

    /// What `verify` says about the next append, without the lock and
    /// without writing. `Err` is the state [`Journal::record`] refuses
    /// ([`crate::journal::next_entry`]): a failed check, because every call
    /// is then refused, in both modes, until someone fixes the journal. `Ok(Some(warning))` is a daily file
    /// or directory that does not take an append right now
    /// ([`crate::journal::append_access`]), which can change before the
    /// next call.
    pub fn check_appendable(&self) -> Result<Option<String>, String> {
        let (path, _) =
            crate::journal::next_entry(&self.dir, self.path_for(OffsetDateTime::now_utc()), None)?;
        Ok(crate::journal::append_access(&self.dir, &path).err())
    }

    /// Appends one line. The journal lock keeps concurrent wrappers (one
    /// per server) from interleaving. The shared helper rolls a short or
    /// failed write back to the previous length.
    fn append(path: &Path, line: &VerifiedLine) -> Result<(), String> {
        crate::journal_io::append_journal_file(path, line.as_bytes())
            .map_err(|e| format!("cannot append to {}: {e}", path.shown()))
    }
}

#[cfg(test)]
pub(crate) fn seed_one_receipt(home: &Home) -> PathBuf {
    let gate = Gate::load(home, Mode::Observe).unwrap();
    let evidence = gate
        .evaluate_evidence("s", &json!({"name": "echo", "arguments": {"n": 1}}))
        .unwrap();
    gate.journal.record(&evidence).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// Receipt appends on this thread (G7 runtime tests).
        pub(super) static JOURNAL_APPENDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// G7: an initialized home whose policy has its own id (the probe
    /// counters are per policy id) and declares `safety:halt` Safety, with
    /// the receipts journal made unavailable: `receipts` is a regular file,
    /// so no receipt can be written.
    fn g7_home(policy_id: &str) -> (tempfile::TempDir, Home, Vec<u8>) {
        use praetore_core::ActionClass;
        let (temp, root) = canonical_tempdir();
        let home = Home::new(root.join("home"));
        store::init(&home).unwrap();
        let mut policy = store::default_policy()
            .with_action_class("safety:halt", ActionClass::Safety)
            .with_action_class("safety:stop_all", ActionClass::Safety);
        policy.id = policy_id.to_owned();
        // `init` writes no rules (default deny); the control call needs one.
        policy.rules.push(
            praetore_core::PolicyRule::new(
                "allow-read-file",
                store::ACTION_TYPE,
                praetore_core::PolicyEffect::Allow,
            )
            .with_capability(store::CAPABILITY)
            .with_parameter_condition(praetore_core::PolicyCondition::exact(
                "tool",
                json!("read_file"),
            )),
        );
        fs::write(home.policy(), serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
        let receipts = home.receipts_dir();
        let _ = fs::remove_dir_all(&receipts);
        let marker = b"not a directory: the receipts journal is down\n".to_vec();
        fs::write(&receipts, &marker).unwrap();
        (temp, home, marker)
    }

    fn assert_journal_untouched(home: &Home, marker: &[u8]) {
        assert_eq!(JOURNAL_APPENDS.with(|appends| appends.get()), 0);
        assert!(home.receipts_dir().is_file());
        assert_eq!(fs::read(home.receipts_dir()).unwrap(), marker);
    }

    const G7_BOUND: std::time::Duration = std::time::Duration::from_millis(100);

    #[test]
    fn g7_safety_call_is_refused_before_the_engine_with_the_journal_down() {
        for (name, mode) in [
            ("safety:halt", Mode::Enforce),
            ("safety:stop_all", Mode::Observe),
        ] {
            let policy_id = format!("g7-mcp-safety-{name}-{}", mode.as_str());
            let (_temp, home, marker) = g7_home(&policy_id);
            let mut gate = Gate::load(&home, mode).unwrap();
            JOURNAL_APPENDS.with(|appends| appends.set(0));

            let started = std::time::Instant::now();
            let result =
                Evaluator::evaluate(&mut gate, "tools", &json!({"name": name, "arguments": {}}));
            let elapsed = started.elapsed();

            assert_eq!(
                result.err(),
                Some(GateError::SafetyActionNotGoverned {
                    action_type: name.to_owned()
                })
            );
            assert_eq!(praetore_core::probe::engine_calls(&policy_id), 0);
            assert_eq!(praetore_core::probe::policy_evaluations(&policy_id), 0);
            assert_journal_untouched(&home, &marker);
            assert!(elapsed < G7_BOUND, "answered in {elapsed:?}");
        }
    }

    #[test]
    fn g7_proxy_forwards_a_declared_safety_call_without_a_receipt() {
        for mode in [Mode::Enforce, Mode::Observe] {
            let policy_id = format!("g7-mcp-proxy-safety-{}", mode.as_str());
            let (_temp, home, marker) = g7_home(&policy_id);
            let mut gate = Gate::load(&home, mode).unwrap();
            JOURNAL_APPENDS.with(|appends| appends.set(0));
            let line = br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"safety:halt","arguments":{}}}
"#;
            let started = std::time::Instant::now();
            let out = crate::proxy::handle_client_line(line, mode, "tools", &mut gate);
            let elapsed = started.elapsed();
            assert_eq!(
                out.to_server.as_deref(),
                Some(&line[..]),
                "forwarded unchanged"
            );
            assert!(out.to_client.is_none());
            assert!(
                out.warnings
                    .iter()
                    .any(|w| w.contains("SAFETY_ACTION_NOT_GOVERNED")),
                "{:?}",
                out.warnings
            );
            assert_eq!(praetore_core::probe::engine_calls(&policy_id), 0);
            assert_journal_untouched(&home, &marker);
            assert!(elapsed < G7_BOUND, "answered in {elapsed:?}");
        }
    }

    #[test]
    fn g7_proxy_refuses_an_undeclared_safety_call_in_both_modes() {
        for mode in [Mode::Enforce, Mode::Observe] {
            let policy_id = format!("g7-mcp-proxy-unclassified-{}", mode.as_str());
            let (_temp, home, marker) = g7_home(&policy_id);
            let mut gate = Gate::load(&home, mode).unwrap();
            JOURNAL_APPENDS.with(|appends| appends.set(0));
            let line = br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"safety:hold","arguments":{}}}
"#;
            let out = crate::proxy::handle_client_line(line, mode, "tools", &mut gate);
            assert!(out.to_server.is_none(), "{}: not forwarded", mode.as_str());
            let reply: Value = serde_json::from_slice(out.to_client.as_deref().unwrap()).unwrap();
            assert_eq!(reply["result"]["isError"], true, "{reply}");
            assert!(!reply.to_string().contains("UNCLASSIFIED"), "{reply}");
            // The engine signs a DENY without evaluating any rule; the
            // journal is down here, so the append fails (and is refused).
            assert_eq!(praetore_core::probe::engine_calls(&policy_id), 1);
            assert_eq!(praetore_core::probe::policy_evaluations(&policy_id), 0);
            assert_eq!(JOURNAL_APPENDS.with(|appends| appends.get()), 1);
            assert_eq!(fs::read(home.receipts_dir()).unwrap(), marker);
        }
    }

    /// G7: an undeclared `safety:*` call gets a signed DENY from the engine,
    /// reason `unclassified`, engine guard `unclassified_action`, without any
    /// policy rule being evaluated.
    #[test]
    fn g7_undeclared_safety_call_gets_a_signed_unclassified_deny() {
        let policy_id = "g7-mcp-unclassified";
        let (_temp, home, _marker) = g7_home(policy_id);
        let mut gate = Gate::load(&home, Mode::Enforce).unwrap();
        let evidence = gate
            .evaluate_evidence("tools", &json!({"name": "safety:hold"}))
            .unwrap();
        assert_eq!(evidence.decision.outcome, DecisionOutcome::Deny);
        assert_eq!(
            evidence.decision.reason,
            praetore_core::UNCLASSIFIED_DENY_REASON
        );
        assert_eq!(
            evidence.decision.decided_by(),
            Some(&praetore_core::DecidedBy::engine_guard(
                praetore_core::UNCLASSIFIED_ACTION_GUARD
            ))
        );
        assert_eq!(evidence.action.action_type, "safety:hold");
        evidence.verify_agent_intent().unwrap();
        assert!(evidence.attester_signature.is_some());
        let verdict =
            Evaluator::evaluate(&mut gate, "tools", &json!({"name": "safety:hold"})).unwrap();
        assert!(verdict.unclassified);
        assert_eq!(praetore_core::probe::engine_calls(policy_id), 2);
        assert_eq!(praetore_core::probe::policy_evaluations(policy_id), 0);
        // A name that is not a valid action type is recorded under the
        // fixed unclassified type, with the raw name in `tool`.
        let evidence = gate
            .evaluate_evidence("tools", &json!({"name": "safety:halt "}))
            .unwrap();
        assert_eq!(evidence.action.action_type, UNCLASSIFIED_TOOL_ACTION_TYPE);
        assert_eq!(evidence.action.parameters["tool"], "safety:halt ");
        assert_eq!(
            evidence.decision.reason,
            praetore_core::UNCLASSIFIED_DENY_REASON
        );
    }

    /// Control: a mission call in the same setup reaches the engine, and the
    /// journal really is down (no receipt written, so enforce refuses it).
    #[test]
    fn g7_mission_call_reaches_the_engine_and_the_journal_is_down() {
        let policy_id = "g7-mcp-mission-control";
        let (_temp, home, marker) = g7_home(policy_id);
        let mut gate = Gate::load(&home, Mode::Enforce).unwrap();
        JOURNAL_APPENDS.with(|appends| appends.set(0));
        let verdict = Evaluator::evaluate(
            &mut gate,
            "fs",
            &json!({"name": "read_file", "arguments": {}}),
        )
        .unwrap();
        assert_eq!(verdict.outcome, DecisionOutcome::Allow);
        assert!(verdict.journaled.is_err(), "the journal is down");
        assert_eq!(praetore_core::probe::engine_calls(policy_id), 1);
        assert_eq!(JOURNAL_APPENDS.with(|appends| appends.get()), 1);
        assert_eq!(fs::read(home.receipts_dir()).unwrap(), marker);
    }

    /// A canonical temporary root (macOS `/var` is a symlink to `/private/var`).
    fn canonical_tempdir() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        (temp, root)
    }

    fn text(path: &Path) -> String {
        path.to_str().unwrap().to_owned()
    }

    #[cfg(unix)]
    #[test]
    fn resolve_path_detects_symlinks_and_missing_parents() {
        use std::os::unix::fs::symlink;
        let (_temp, root) = canonical_tempdir();
        let sandbox = root.join("sandbox");
        let outside = root.join("outside");
        fs::create_dir_all(&sandbox).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(sandbox.join("file"), b"x").unwrap();
        fs::write(outside.join("secret"), b"s").unwrap();
        symlink(outside.join("secret"), sandbox.join("link")).unwrap();
        symlink(&outside, sandbox.join("dirlink")).unwrap();
        symlink(outside.join("missing"), sandbox.join("dangling")).unwrap();

        let same = |path: PathBuf| {
            let (check, resolved) = resolve_path(&text(&path));
            assert_eq!(check, PathCheck::Same, "{}", path.shown());
            assert_eq!(resolved.as_deref(), Some(text(&path).as_str()));
        };
        same(sandbox.join("file"));
        same(sandbox.join("new-file"));
        same(sandbox.clone());
        assert_eq!(
            resolve_path(&format!("{}/", text(&sandbox))).0,
            PathCheck::Same
        );

        let (check, resolved) = resolve_path(&text(&sandbox.join("link")));
        assert_eq!(check, PathCheck::Differs);
        assert_eq!(resolved, Some(text(&outside.join("secret"))));
        // A new file under a symlinked directory resolves outside too.
        let (check, resolved) = resolve_path(&text(&sandbox.join("dirlink").join("new")));
        assert_eq!(check, PathCheck::Differs);
        assert_eq!(resolved, Some(text(&outside.join("new"))));
        assert_eq!(
            resolve_path(&format!("{}/../outside/secret", text(&sandbox))).0,
            PathCheck::Differs
        );

        for path in [
            sandbox.join("dangling"),
            sandbox.join("no-dir").join("file"),
            sandbox.join("file").join("under-a-file"),
        ] {
            assert_eq!(
                resolve_path(&text(&path)),
                (PathCheck::Unresolved, None),
                "{}",
                path.shown()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn check_paths_hides_unresolved_paths_from_the_engine_only() {
        use std::os::unix::fs::symlink;
        let (_temp, root) = canonical_tempdir();
        fs::create_dir_all(root.join("outside")).unwrap();
        symlink(root.join("outside"), root.join("link")).unwrap();
        let keys = BTreeSet::from(["arguments.path".to_owned(), "arguments.to".to_owned()]);
        let ok = text(&root.join("a.txt"));
        let escape = text(&root.join("link").join("x"));
        let call = json!({"name": "move", "arguments": {
            "path": ok, "to": escape, "other": escape, "rel": "x/y"}});
        let mut built = build_parameters("fs", &call, false);
        let record = check_paths(&mut built, &keys, &BTreeSet::new()).unwrap();

        assert_eq!(built["arguments.path"], ok);
        assert_eq!(built["arguments.to"], UNRESOLVED_PATH);
        // Keys no PathPrefix rule covers, and the full `arguments`, keep the
        // client's value.
        assert_eq!(built["arguments.other"], escape);
        assert_eq!(built["arguments"]["to"], escape);
        assert_eq!(record["arguments.path"]["status"], "same");
        assert_eq!(record["arguments.to"]["status"], "differs");
        assert_eq!(record["arguments.to"]["lexical"], escape);
        assert_eq!(
            record["arguments.to"]["resolved"],
            text(&root.join("outside").join("x"))
        );

        // Relative values and absent keys are left alone and not recorded.
        let mut built = build_parameters("fs", &json!({"arguments": {"path": "x/y"}}), false);
        assert_eq!(check_paths(&mut built, &keys, &BTreeSet::new()), None);
        assert_eq!(built["arguments.path"], "x/y");
    }

    const NFC_CAFE: &str = "caf\u{e9}";
    const NFD_CAFE: &str = "cafe\u{301}";

    fn prefixes(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn folds_into_prefix_compares_names_like_the_filesystem() {
        let rules = prefixes(&["/r/secret", &format!("/r/{NFC_CAFE}"), "relative"]);
        let full = |_: &str| Insensitivity::FULL;
        let none = |_: &str| Insensitivity::NONE;
        // Case-sensitive APFS: case matters, normalization does not.
        let apfs_cs = |_: &str| Insensitivity {
            case: false,
            normalization: true,
        };
        let nfd = format!("/r/{NFD_CAFE}");
        let nfd_under = format!("/r/{NFD_CAFE}/x");
        let upper_nfd = "/r/CAFE\u{301}";

        for path in [
            "/r/SECRET",
            "/r/Secret/x",
            "/R/secret",
            &nfd,
            &nfd_under,
            upper_nfd,
        ] {
            assert!(folds_into_prefix(path, &rules, full).is_some(), "{path}");
            assert_eq!(folds_into_prefix(path, &rules, none), None, "{path}");
        }
        assert_eq!(folds_into_prefix("/r/SECRET", &rules, apfs_cs), None);
        let cafe_rule = format!("/r/{NFC_CAFE}");
        assert_eq!(
            folds_into_prefix(&nfd, &rules, apfs_cs),
            Some(cafe_rule.as_str())
        );
        assert_eq!(folds_into_prefix(upper_nfd, &rules, apfs_cs), None);

        // Byte-for-byte matches are left to core; unrelated, sibling and
        // shorter paths never fold into the prefix.
        for path in [
            "/r/secret",
            "/r/secret/x",
            "/r/secrets",
            "/r/SECRETS",
            "/r",
            "/",
            "/other/SECRET",
            "/r/public/SECRET",
        ] {
            assert_eq!(folds_into_prefix(path, &rules, full), None, "{path}");
        }

        // Each segment uses the sensitivity of the directory that holds it.
        let only_r = |dir: &str| {
            if dir == "/r" {
                Insensitivity::FULL
            } else {
                Insensitivity::NONE
            }
        };
        assert!(folds_into_prefix("/r/SECRET", &rules, only_r).is_some());
        assert_eq!(folds_into_prefix("/R/secret", &rules, only_r), None);
    }

    /// Independent review of `a9dbbdf`, Alta 1: one upper/lower round left
    /// `ẞ` -> `ß` -> `ss` with three different keys.
    #[test]
    fn fold_key_is_idempotent_and_covers_every_mapping() {
        let mut checked = 0usize;
        for c in (0..=0x10_FFFFu32).filter_map(char::from_u32) {
            let name = c.to_string();
            let key = fold_key(&name, Insensitivity::FULL);
            assert_eq!(fold_key(&key, Insensitivity::FULL), key, "{c:?}");
            for variant in [
                c.to_uppercase().collect::<String>(),
                c.to_lowercase().collect(),
                caseless::default_case_fold_str(&name),
                name.nfd().collect(),
            ] {
                assert_eq!(
                    fold_key(&variant, Insensitivity::FULL),
                    key,
                    "{c:?} vs {variant:?}"
                );
            }
            checked += 1;
        }
        assert_eq!(checked, 0x11_0000 - 0x800);
        // The ASCII fast path agrees with the slow path on every ASCII pair.
        for a in 0u8..0x80 {
            for b in [0u8, b'x', b'.', b' ', b'A'] {
                let name: String = [a as char, b as char]
                    .iter()
                    .filter(|c| **c != '\0')
                    .collect();
                let apfs_cs = Insensitivity {
                    case: false,
                    normalization: true,
                };
                for mode in [Insensitivity::FULL, Insensitivity::NONE, apfs_cs] {
                    assert_eq!(
                        fold_key(&name, mode),
                        fold_key_slow(&name, mode),
                        "{name:?}"
                    );
                }
            }
        }
        let sharp = [
            "\u{1e9e}",
            "\u{df}",
            "ss",
            "SS",
            "Ss",
            "\u{17f}s",
            "\u{17f}\u{17f}",
        ];
        for name in sharp {
            assert_eq!(fold_key(name, Insensitivity::FULL), "ss", "{name:?}");
        }
        let rules = prefixes(&["/r/.ssh", "/r/stra\u{df}e"]);
        for path in [
            "/r/.\u{1e9e}h",
            "/r/.\u{1e9e}h/authorized_keys",
            "/r/.\u{df}h",
            "/r/.SSH",
            "/r/STRA\u{1e9e}E/",
            "/r/strasse",
        ] {
            assert!(
                folds_into_prefix(path, &rules, |_| Insensitivity::FULL).is_some(),
                "{path:?}"
            );
        }
    }

    /// Review Baja 4: a casefold flag that cannot be read folds, on every
    /// filesystem type (tmpfs included).
    #[test]
    fn linux_decision_folds_unless_known_byte_for_byte() {
        for kind in [EXT4_SUPER_MAGIC, F2FS_SUPER_MAGIC, TMPFS_MAGIC] {
            assert_eq!(linux_insensitivity(kind, Some(false)), Insensitivity::NONE);
            assert_eq!(linux_insensitivity(kind, Some(true)), Insensitivity::FULL);
            assert_eq!(
                linux_insensitivity(kind, None),
                Insensitivity::FULL,
                "{kind:#x}"
            );
        }
        assert_eq!(
            linux_insensitivity(BTRFS_SUPER_MAGIC, None),
            Insensitivity::NONE
        );
        // Review round 2, Baja 2: XFS may be `ascii-ci`; it folds.
        for casefold in [None, Some(false)] {
            assert_eq!(
                linux_insensitivity(XFS_SUPER_MAGIC, casefold),
                Insensitivity::FULL
            );
        }
        // procfs, overlayfs, vfat, an unknown magic.
        for kind in [0x9fa0, 0x794c_7630, 0x4d44, 0xdead_beef] {
            assert_eq!(linux_insensitivity(kind, Some(false)), Insensitivity::FULL);
        }
    }

    /// Review Alta 2, portable part: another spelling of the same entry is
    /// caught by `(st_dev, st_ino)` (a hard link to a denied file, a prefix
    /// written through a symlink), and ordinary paths are untouched.
    #[cfg(unix)]
    #[test]
    fn check_paths_hides_other_spellings_of_a_prefix() {
        use std::os::unix::fs::symlink;
        let (_temp, root) = canonical_tempdir();
        fs::create_dir_all(root.join("real").join("secret")).unwrap();
        fs::write(root.join("secret.txt"), b"s").unwrap();
        fs::hard_link(root.join("secret.txt"), root.join("public.txt")).unwrap();
        symlink(root.join("real"), root.join("link")).unwrap();
        let rules = prefixes(&[
            &text(&root.join("secret.txt")),
            &text(&root.join("link").join("secret")),
            &text(&root.join("link").join("missing")),
        ]);
        let keys = BTreeSet::from(["arguments.path".to_owned()]);
        let check = |path: &Path| {
            let path = text(path);
            let mut built = build_parameters("fs", &json!({"arguments": {"path": path}}), false);
            let record =
                check_paths_with(&mut built, &keys, &rules, |_| Insensitivity::NONE).unwrap();
            (
                built["arguments.path"].as_str().unwrap().to_owned(),
                record["arguments.path"]["status"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            )
        };
        for path in [
            root.join("public.txt"),
            root.join("real").join("secret"),
            root.join("real").join("secret").join("new"),
            root.join("real").join("missing"),
        ] {
            assert_eq!(
                check(&path),
                (UNRESOLVED_PATH.to_owned(), "ambiguous".to_owned()),
                "{}",
                path.shown()
            );
        }
        for path in [
            root.join("other.txt"),
            root.join("real").join("public"),
            root.join("real").join("missingx"),
            root.join("secret.txt"),
        ] {
            assert_eq!(
                check(&path),
                (text(&path), "same".to_owned()),
                "{}",
                path.shown()
            );
        }
    }

    /// Review Alta 2 on this Mac: `realpath` keeps the
    /// `/System/Volumes/Data` spelling, which is the same directory as the
    /// firmlinked one (`/Users`, `/private`, ...).
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_firmlink_spellings_are_ambiguous() {
        let (_temp, root) = canonical_tempdir();
        fs::create_dir_all(root.join("vault")).unwrap();
        let data = |path: &Path| format!("/System/Volumes/Data{}", text(path));
        let keys = BTreeSet::from(["arguments.path".to_owned()]);
        let check = |path: &str, rules: &BTreeSet<String>| {
            let mut built = build_parameters("fs", &json!({"arguments": {"path": path}}), false);
            let record = check_paths(&mut built, &keys, rules).unwrap();
            (
                built["arguments.path"].as_str().unwrap().to_owned(),
                record["arguments.path"]["status"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            )
        };
        let rules = prefixes(&[&text(&root.join("vault")), &text(&root.join("later"))]);
        for path in [
            data(&root.join("vault").join("k")),
            data(&root.join("vault")),
            data(&root.join("later")),
        ] {
            assert_eq!(
                resolve_path(&path).0,
                PathCheck::Same,
                "realpath keeps {path}"
            );
            let result = check(&path, &rules);
            eprintln!("firmlink: {path} -> {result:?}");
            assert_eq!(result, (UNRESOLVED_PATH.to_owned(), "ambiguous".to_owned()));
        }
        let ordinary = data(&root.join("notes.txt"));
        assert_eq!(
            check(&ordinary, &rules),
            (ordinary.clone(), "same".to_owned())
        );

        // The real home directory: only `stat` is used, nothing is written.
        let home = std::env::var("HOME").unwrap();
        let ssh = prefixes(&[&format!("{home}/.ssh")]);
        for path in [
            format!("/System/Volumes/Data{home}/.ssh"),
            format!("/System/Volumes/Data{home}/.ssh/authorized_keys"),
        ] {
            let result = check(&path, &ssh);
            eprintln!("firmlink: {path} -> {result:?}");
            assert_eq!(result.0, UNRESOLVED_PATH, "{path}");
        }
        // The rule written in the Data spelling hides the usual one, and
        // `policy check` points at it.
        let data_rule = format!("/System/Volumes/Data{}", text(&root.join("vault")));
        assert_eq!(
            check(
                &text(&root.join("vault").join("k")),
                &prefixes(&[&data_rule])
            )
            .0,
            UNRESOLVED_PATH
        );
        assert_eq!(firmlink_alias(&data_rule), Some(text(&root.join("vault"))));
        assert_eq!(firmlink_alias(&text(&root.join("vault"))), None);
    }

    /// Review round 2, Baja 3: on case-folding filesystems trailing dots and
    /// spaces do not distinguish names (Linux vfat/exfat).
    #[test]
    fn fold_key_drops_trailing_dots_and_spaces_when_folding_case() {
        for name in [
            "secret.", "secret..", "secret ", "secret. ", "SECRET.", "secret",
        ] {
            assert_eq!(fold_key(name, Insensitivity::FULL), "secret", "{name:?}");
        }
        let apfs_cs = Insensitivity {
            case: false,
            normalization: true,
        };
        assert_eq!(fold_key("secret.", apfs_cs), "secret.");
        assert_eq!(fold_key("secret.", Insensitivity::NONE), "secret.");
        let rules = prefixes(&["/usb/secret"]);
        for path in ["/usb/secret.", "/usb/SECRET. /x", "/usb/secret  "] {
            assert!(
                folds_into_prefix(path, &rules, |_| Insensitivity::FULL).is_some(),
                "{path:?}"
            );
            assert_eq!(
                folds_into_prefix(path, &rules, |_| apfs_cs),
                None,
                "{path:?}"
            );
        }
        // Inner dots still matter.
        assert_eq!(
            folds_into_prefix("/usb/sec.ret", &rules, |_| Insensitivity::FULL),
            None
        );
    }

    /// Review round 2, Media 1 (`policy check` part): prefixes that contain
    /// firmlink targets.
    #[test]
    fn firmlink_prefix_warning_names_prefixes_that_contain_firmlink_targets() {
        for prefix in [
            "/System",
            "/System/",
            "/System/Volumes",
            "/System/Volumes/Data",
            "/System/Volumes/Data/",
            "/System/Volumes/Data/usr",
            "/System/Volumes/Data/System/Library",
            "/System/Volumes/Data/Users/u/.ssh",
        ] {
            assert!(firmlink_prefix_warning(prefix).is_some(), "{prefix}");
        }
        for prefix in [
            "/Users/u",
            "/Systemx",
            "/System/Library",
            "/System/VolumesX",
            "/",
        ] {
            assert_eq!(firmlink_prefix_warning(prefix), None, "{prefix}");
        }
    }

    /// Review round 2, Media 1, on this Mac: a prefix that *contains* a
    /// firmlink target (or the other spelling of the argument falls under
    /// the prefix) is caught through the argument's other spelling.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_prefixes_containing_firmlink_targets_are_ambiguous() {
        let (_temp, root) = canonical_tempdir();
        fs::write(root.join("f.txt"), b"x").unwrap();
        let home = std::env::var("HOME").unwrap();
        let keys = BTreeSet::from(["arguments.path".to_owned()]);
        let check = |path: &str, prefix: &str| {
            let rules = prefixes(&[prefix]);
            let mut built = build_parameters("fs", &json!({"arguments": {"path": path}}), false);
            let record = check_paths(&mut built, &keys, &rules).unwrap();
            (
                built["arguments.path"].as_str().unwrap().to_owned(),
                record["arguments.path"]["status"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            )
        };
        let f = text(&root.join("f.txt"));
        let hidden = [
            // The reviewer's four cases.
            (
                format!("{home}/.ssh/authorized_keys"),
                "/System/Volumes/Data".to_owned(),
            ),
            (f.clone(), "/System/Volumes".to_owned()),
            (
                "/usr/local/praetore-r2-new".to_owned(),
                "/System/Volumes/Data/usr".to_owned(),
            ),
            (
                "/System/Library/Caches/praetore-r2-new".to_owned(),
                "/System/Volumes/Data/System/Library".to_owned(),
            ),
            // Symmetric: the data-volume spelling under a system-volume prefix.
            (
                "/System/Volumes/Data/usr/local/praetore-r2-new".to_owned(),
                "/usr".to_owned(),
            ),
            (
                "/System/Volumes/Data/System/Library/Caches/praetore-r2-new".to_owned(),
                "/System/Library".to_owned(),
            ),
            // With folding: the other spelling only folds into the prefix.
            (f.clone(), "/SYSTEM/Volumes/data".to_owned()),
        ];
        for (path, prefix) in &hidden {
            assert_eq!(resolve_path(path).0, PathCheck::Same, "{path}");
            let result = check(path, prefix);
            eprintln!("firmlink r2: DENY {prefix:?} path {path:?} -> {result:?}");
            assert_eq!(
                result,
                (UNRESOLVED_PATH.to_owned(), "ambiguous".to_owned()),
                "DENY {prefix} path {path}"
            );
        }
        // Controls: outside firmlinked directories there is no other
        // spelling; inside, a prefix the other spelling is not under.
        assert_eq!(firmlink_spelling("/bin/ls"), None);
        assert_eq!(
            firmlink_spelling(&f),
            Some(format!("/System/Volumes/Data{f}"))
        );
        assert_eq!(
            firmlink_spelling(&format!("/System/Volumes/Data{f}")),
            Some(f.clone())
        );
        for (path, prefix) in [
            ("/bin/ls".to_owned(), "/System/Volumes/Data"),
            (f.clone(), "/System/Volumes/Data/Users"),
            (text(&root.join("notes.txt")), "/System/Volumes/Data/usr"),
        ] {
            assert_eq!(
                check(&path, prefix),
                (path.clone(), "same".to_owned()),
                "{path}"
            );
        }
    }

    /// Review round 3: first segments that start with `.` (macOS magic
    /// path-resolution directories).
    #[test]
    fn dot_root_first_segments_are_recognised() {
        for path in [
            "/.nofollow/Users/u/.ssh",
            "/.NOFOLLOW/x",
            "/.resolve/1/Users",
            "/.vol/16777231/2",
            "/.file",
            "/.x/",
            "/./Users",
            "/../Users",
        ] {
            assert!(starts_at_dot_root(path), "{path}");
        }
        for path in [
            "/",
            "/Users/u/.ssh",
            "/private/var/.nofollow",
            "/x.nofollow/y",
        ] {
            assert!(!starts_at_dot_root(path), "{path}");
        }
    }

    /// Review round 3, Media 1, on this Mac: `/.nofollow/<path>` resolves to
    /// itself and is the same entry as `<path>`; it is now `unresolved`.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_dot_root_aliases_are_unresolved() {
        let (_temp, root) = canonical_tempdir();
        fs::create_dir_all(root.join("vault")).unwrap();
        fs::write(root.join("notes.txt"), b"x").unwrap();
        let home = std::env::var("HOME").unwrap();
        let r = text(&root);
        let keys = BTreeSet::from(["arguments.path".to_owned()]);
        let check = |path: &str, prefix: &str| {
            let rules = prefixes(&[prefix]);
            let mut built = build_parameters("fs", &json!({"arguments": {"path": path}}), false);
            let record = check_paths(&mut built, &keys, &rules).unwrap();
            (
                built["arguments.path"].as_str().unwrap().to_owned(),
                record["arguments.path"]["status"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            )
        };
        // The magic prefix really is an alias here, and realpath keeps it.
        let nofollow = format!("/.nofollow{r}/notes.txt");
        assert_eq!(file_id(&nofollow), file_id(&format!("{r}/notes.txt")));
        assert_eq!(fs::canonicalize(&nofollow).unwrap(), Path::new(&nofollow));
        for (path, prefix) in [
            (
                format!("/.nofollow{home}/.ssh/authorized_keys"),
                "/System/Volumes/Data".to_owned(),
            ),
            (
                format!("/.nofollow{home}/.ssh/authorized_keys"),
                "/System".to_owned(),
            ),
            (nofollow.clone(), "/System/Volumes/Data".to_owned()),
            (
                format!("/.nofollow{r}/later"),
                "/System/Volumes/Data".to_owned(),
            ),
            (
                "/.nofollow/System/Volumes/Data/usr/local/r3-new".to_owned(),
                "/usr".to_owned(),
            ),
            (
                "/.nofollow/usr/local/r3-new".to_owned(),
                "/System/Volumes/Data/usr".to_owned(),
            ),
            (
                "/.nofollow/System/Library/Caches/r3-new".to_owned(),
                "/System/Volumes/Data/System/Library".to_owned(),
            ),
            (
                format!("/.NOFOLLOW{r}/notes.txt"),
                "/System/Volumes/Data".to_owned(),
            ),
            (
                format!("/.resolve/1{r}/notes.txt"),
                "/System/Volumes/Data".to_owned(),
            ),
            (format!("/.nofollow{r}/vault/k"), format!("{r}/vault")),
        ] {
            let result = check(&path, &prefix);
            eprintln!("dot-root: DENY {prefix:?} path {path:?} -> {result:?}");
            assert_eq!(
                result,
                (UNRESOLVED_PATH.to_owned(), "unresolved".to_owned()),
                "DENY {prefix} path {path}"
            );
        }
        // Control: the usual spelling of an ordinary path is unchanged.
        let ordinary = format!("{r}/notes.txt");
        assert_eq!(
            check(&ordinary, &format!("{r}/vault")),
            (ordinary.clone(), "same".to_owned())
        );
    }

    /// Review round 4, Media 1 and Baja 2: special roots.
    #[test]
    fn special_roots_are_recognised() {
        let full = |_: &str| Insensitivity::FULL;
        let none = |_: &str| Insensitivity::NONE;
        for path in [
            "/dev",
            "/dev/fd/4",
            "/dev/stdin",
            "/dev/null",
            "/proc/self/fd/3",
            "/proc/1/root/etc",
            "/proc/self/cwd/x",
        ] {
            assert!(special_root(path, full), "{path}");
            assert!(special_root(path, none), "{path}");
        }
        assert!(special_root("/DEV/fd/4", full));
        assert!(special_root("/Proc/self/fd/3", full));
        assert!(!special_root("/DEV/fd/4", none));
        for path in ["/", "/device", "/home/dev/x", "/srv/proc", "/Users/u/dev"] {
            assert!(!special_root(path, full), "{path}");
        }
        let macos = cfg!(target_os = "macos");
        for path in [
            "/System/Volumes/Update/mnt1/usr/bin/true",
            "/System/Volumes/Preboot/x",
            "/System/Volumes/VM",
            "/system/volumes/update/mnt1",
            "/.nofollow/Users",
        ] {
            assert_eq!(special_root(path, full), macos, "{path}");
        }
        for path in [
            "/System/Volumes",
            "/System/Volumes/Data",
            "/System/Volumes/Data/Users/u",
            "/System/Volumes/DATA/Users/u",
            "/System/Library/Caches",
        ] {
            assert!(!special_root(path, full), "{path}");
        }
    }

    /// Review round 4, Media 1: `/dev/fd/N` names the *gate's* descriptor N.
    #[cfg(unix)]
    #[test]
    fn dev_fd_of_a_pipe_is_unresolved() {
        use std::os::fd::AsRawFd;
        let (_temp, root) = canonical_tempdir();
        let (reader, _writer) = std::io::pipe().unwrap();
        let rules = prefixes(&[&text(&root.join("vault"))]);
        let keys = BTreeSet::from(["arguments.path".to_owned()]);
        for path in [
            format!("/dev/fd/{}", reader.as_raw_fd()),
            "/dev/fd/0".to_owned(),
            "/dev/stdin".to_owned(),
            format!("/proc/self/fd/{}", reader.as_raw_fd()),
        ] {
            let mut built = build_parameters("fs", &json!({"arguments": {"path": path}}), false);
            let record = check_paths(&mut built, &keys, &rules).unwrap();
            assert_eq!(built["arguments.path"], UNRESOLVED_PATH, "{path}");
            assert_eq!(record["arguments.path"]["status"], "unresolved", "{path}");
        }
    }

    /// Review round 4, Baja 2, on this Mac: `/System/Volumes/Update/mnt1` is
    /// the live system volume (same `st_ino`, another `st_dev`).
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_system_volume_mounts_are_unresolved() {
        let keys = BTreeSet::from(["arguments.path".to_owned()]);
        let rules = prefixes(&["/usr/bin"]);
        for path in [
            "/System/Volumes/Update/mnt1/usr/bin/true",
            "/System/Volumes/Preboot",
        ] {
            let mut built = build_parameters("fs", &json!({"arguments": {"path": path}}), false);
            let record = check_paths(&mut built, &keys, &rules).unwrap();
            eprintln!("system volume: {path} -> {record}");
            assert_eq!(built["arguments.path"], UNRESOLVED_PATH, "{path}");
            assert_eq!(record["arguments.path"]["status"], "unresolved", "{path}");
        }
        // Control: the data volume and the usual spellings still resolve.
        let mut built = build_parameters(
            "fs",
            &json!({"arguments": {"path": "/usr/bin/true"}}),
            false,
        );
        let record = check_paths(&mut built, &keys, &rules).unwrap();
        assert_eq!(record["arguments.path"]["status"], "same");
    }

    /// Review round 5, Media 1: the reviewer's 51 aliases (48 on HFS+, 3 on
    /// macOS ExFAT) of a DENY `vault` that does not exist yet.
    fn round5_aliases() -> Vec<String> {
        let mut aliases = Vec::new();
        let hfs = (0x200C..=0x200F)
            .chain(0x202A..=0x202E)
            .chain(0x206A..=0x206F)
            .chain([0xFEFF])
            .map(|c| char::from_u32(c).unwrap());
        for c in hfs {
            aliases.push(format!("va{c}ult"));
            aliases.push(format!("{c}vault"));
            aliases.push(format!("vault{c}"));
        }
        aliases.extend(["vault\u{F000}", "vault\u{F02A}", "\u{FEFF}vault"].map(str::to_owned));
        aliases
    }

    #[test]
    fn fold_key_drops_ignorable_code_points_when_folding() {
        let aliases = round5_aliases();
        assert_eq!(aliases.len(), 51);
        let rules = prefixes(&["/vol/vault"]);
        let apfs_cs = Insensitivity {
            case: false,
            normalization: true,
        };
        for alias in &aliases {
            let path = format!("/vol/{alias}");
            for mode in [Insensitivity::FULL, apfs_cs] {
                assert_eq!(fold_key(alias, mode), "vault", "{alias:?}");
                assert!(
                    folds_into_prefix(&path, &rules, |_| mode).is_some(),
                    "{alias:?}"
                );
            }
            assert_eq!(
                folds_into_prefix(&path, &rules, |_| Insensitivity::NONE),
                None
            );
        }
        // The table is sorted, disjoint, and matches spot checks.
        assert!(DEFAULT_IGNORABLE.windows(2).all(|w| w[0].1 < w[1].0));
        for c in [
            '\u{AD}',
            '\u{200B}',
            '\u{2065}',
            '\u{FE0F}',
            '\u{E0001}',
            '\u{E0FFF}',
            '\u{F000}',
            '\u{F0FF}',
        ] {
            assert!(is_fold_ignorable(c), "{c:?}");
        }
        for c in [
            'a',
            ' ',
            '\u{200A}',
            '\u{2070}',
            '\u{FEFE}',
            '\u{F100}',
            '\u{E1000}',
        ] {
            assert!(!is_fold_ignorable(c), "{c:?}");
        }
    }

    /// A segment made only of ignorables is `unresolved` where names fold.
    #[cfg(unix)]
    #[test]
    fn ignorable_only_segments_are_unresolved_where_names_fold() {
        let (_temp, root) = canonical_tempdir();
        let rules = prefixes(&[&text(&root.join("vault"))]);
        let keys = BTreeSet::from(["arguments.path".to_owned()]);
        let check = |path: &str, mode: Insensitivity| {
            let mut built = build_parameters("fs", &json!({"arguments": {"path": path}}), false);
            let record = check_paths_with(&mut built, &keys, &rules, |_| mode).unwrap();
            (
                built["arguments.path"].as_str().unwrap().to_owned(),
                record["arguments.path"]["status"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            )
        };
        for name in ["\u{200C}", "\u{FEFF}\u{200D}", "\u{F02A}"] {
            let path = format!("{}/{name}", text(&root));
            assert_eq!(
                check(&path, Insensitivity::FULL),
                (UNRESOLVED_PATH.to_owned(), "unresolved".to_owned()),
                "{name:?}"
            );
            assert_eq!(check(&path, Insensitivity::NONE).1, "same", "{name:?}");
        }
        let alias = format!("{}/va\u{200C}ult", text(&root));
        assert_eq!(check(&alias, Insensitivity::FULL).1, "ambiguous");
        assert_eq!(check(&alias, Insensitivity::NONE).1, "same");
    }

    /// Review round 5 on a real HFS+ volume (`hdiutil create -fs HFS+`):
    /// set `PRAETORE_TEST_HFS_ROOT` to a writable directory on it.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "needs an HFS+ volume: set PRAETORE_TEST_HFS_ROOT"]
    fn hfs_ignorable_aliases_of_a_missing_prefix_are_hidden() {
        let root = PathBuf::from(std::env::var("PRAETORE_TEST_HFS_ROOT").unwrap());
        let root = fs::canonicalize(root).unwrap();
        let vault = root.join("vault");
        let rules = prefixes(&[&text(&vault)]);
        let keys = BTreeSet::from(["arguments.path".to_owned()]);
        eprintln!(
            "HFS+: dir_insensitivity = {:?}",
            dir_insensitivity(&text(&root))
        );
        let (mut aliased, mut hidden) = (0, 0);
        for alias in round5_aliases().into_iter().take(48) {
            let path = text(&root.join(&alias));
            // Ground truth: the filesystem treats the alias as `vault`.
            fs::write(&vault, b"x").unwrap();
            let same = fs::metadata(&path).is_ok_and(|m| {
                use std::os::unix::fs::MetadataExt;
                m.ino() == fs::metadata(&vault).unwrap().ino()
            });
            fs::remove_file(&vault).unwrap();
            assert!(same, "HFS+ does not alias {alias:?}");
            aliased += 1;
            let mut built = build_parameters("fs", &json!({"arguments": {"path": path}}), false);
            let record = check_paths(&mut built, &keys, &rules).unwrap();
            assert_eq!(
                built["arguments.path"], UNRESOLVED_PATH,
                "{alias:?}: {record}"
            );
            hidden += 1;
        }
        eprintln!("HFS+: aliased={aliased} hidden={hidden}");
    }

    /// The adversarial finding on `ccea7be`: the denied directory does not
    /// exist yet, so a case or NFD variant resolves "to itself" and core's
    /// lexical `PathPrefix` would not match it.
    #[cfg(unix)]
    #[test]
    fn check_paths_hides_case_and_nfd_variants_of_a_missing_prefix() {
        let (_temp, root) = canonical_tempdir();
        let rules = prefixes(&[&text(&root.join("secret")), &text(&root.join(NFC_CAFE))]);
        let keys = BTreeSet::from(["arguments.path".to_owned()]);
        let check = |path: &str, mode: Insensitivity| {
            let mut built = build_parameters("fs", &json!({"arguments": {"path": path}}), false);
            let record = check_paths_with(&mut built, &keys, &rules, |_| mode).unwrap();
            (
                built["arguments.path"].as_str().unwrap().to_owned(),
                record["arguments.path"]["status"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            )
        };
        let upper = text(&root.join("SECRET"));
        let nfd = text(&root.join(NFD_CAFE));
        for path in [&upper, &nfd] {
            assert_eq!(
                check(path, Insensitivity::FULL),
                (UNRESOLVED_PATH.to_owned(), "ambiguous".to_owned()),
                "{path:?}"
            );
            // A case- and normalization-sensitive filesystem: another name.
            assert_eq!(
                check(path, Insensitivity::NONE),
                (path.clone(), "same".to_owned()),
                "{path:?}"
            );
        }
        // The exact prefix and ordinary paths reach the engine unchanged.
        for path in [
            text(&root.join("secret")),
            text(&root.join(NFC_CAFE)),
            text(&root.join("public.txt")),
            text(&root.join("secrets")),
        ] {
            assert_eq!(
                check(&path, Insensitivity::FULL),
                (path.clone(), "same".to_owned())
            );
        }
    }

    /// Under an existing directory a variant never reaches the engine: it is
    /// `differs` where the filesystem folds (realpath returns the stored
    /// name) and `unresolved` where it does not (no such parent).
    #[cfg(unix)]
    #[test]
    fn case_and_nfd_variants_under_an_existing_dir_are_hidden() {
        let (_temp, root) = canonical_tempdir();
        fs::create_dir_all(root.join("secret")).unwrap();
        fs::create_dir_all(root.join(NFC_CAFE)).unwrap();
        fs::write(root.join("secret").join("x.txt"), b"x").unwrap();
        let rules = prefixes(&[&text(&root.join("secret")), &text(&root.join(NFC_CAFE))]);
        let keys = BTreeSet::from(["arguments.path".to_owned()]);
        for path in [
            root.join("SECRET").join("x.txt"),
            root.join("SECRET").join("new.txt"),
            root.join(NFD_CAFE).join("new.txt"),
        ] {
            let path = text(&path);
            let mut built = build_parameters("fs", &json!({"arguments": {"path": path}}), false);
            let record = check_paths(&mut built, &keys, &rules).unwrap();
            assert_eq!(built["arguments.path"], UNRESOLVED_PATH, "{path:?}");
            assert_ne!(record["arguments.path"]["status"], "same", "{path:?}");
        }
        // The exact, stored (NFC) spelling is unchanged.
        let exact = text(&root.join("secret").join("x.txt"));
        let mut built = build_parameters("fs", &json!({"arguments": {"path": exact}}), false);
        let record = check_paths(&mut built, &keys, &rules).unwrap();
        assert_eq!(built["arguments.path"], exact);
        assert_eq!(record["arguments.path"]["status"], "same");
    }

    /// Real APFS behaviour on the macOS volume holding the temp directory.
    #[cfg(target_os = "macos")]
    #[test]
    fn apfs_case_and_normalization_behaviour() {
        let (_temp, root) = canonical_tempdir();
        let mode = dir_insensitivity(&text(&root));
        eprintln!("APFS: dir_insensitivity({}) = {mode:?}", root.shown());
        assert!(mode.normalization);

        // realpath(3) returns the stored spelling of existing entries.
        fs::create_dir_all(root.join("secret")).unwrap();
        fs::create_dir_all(root.join(NFC_CAFE)).unwrap();
        fs::write(root.join("secret").join("x.txt"), b"x").unwrap();
        let (check, resolved) = resolve_path(&text(&root.join(NFD_CAFE)));
        eprintln!("APFS: NFD {NFD_CAFE:?} -> {check:?} {resolved:?}");
        assert_eq!(check, PathCheck::Differs);
        assert_eq!(resolved, Some(text(&root.join(NFC_CAFE))));
        let (check, resolved) = resolve_path(&text(&root.join("SECRET").join("x.txt")));
        eprintln!("APFS: SECRET/x.txt -> {check:?} {resolved:?}");
        if mode.case {
            assert_eq!(check, PathCheck::Differs);
            assert_eq!(resolved, Some(text(&root.join("secret").join("x.txt"))));
        } else {
            assert_eq!(check, PathCheck::Unresolved);
        }
        let (check, _) = resolve_path(&text(&root.join("secret").join("x.txt")));
        assert_eq!(check, PathCheck::Same);

        // A missing denied name: the variant is the entry that the denied
        // name will later open, and it is hidden from the engine.
        let missing = root.join("later");
        let rules = prefixes(&[&text(&missing), &text(&root.join("cr\u{e8}me"))]);
        let keys = BTreeSet::from(["arguments.path".to_owned()]);
        let check = |path: &str| {
            let mut built = build_parameters("fs", &json!({"arguments": {"path": path}}), false);
            let record = check_paths(&mut built, &keys, &rules).unwrap();
            (
                built["arguments.path"].as_str().unwrap().to_owned(),
                record["arguments.path"]["status"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            )
        };
        let upper = text(&root.join("LATER"));
        let nfd = text(&root.join("cre\u{300}me"));
        let (seen, status) = check(&upper);
        eprintln!("APFS: missing LATER -> {status} (engine sees {seen:?})");
        if mode.case {
            assert_eq!(seen, UNRESOLVED_PATH);
            fs::write(&upper, b"x").unwrap();
            assert!(missing.exists(), "APFS folds case: LATER is later");
            fs::remove_file(&upper).unwrap();
        } else {
            assert_eq!(seen, upper);
        }
        let (seen, status) = check(&nfd);
        eprintln!("APFS: missing NFD cre\\u{{300}}me -> {status} (engine sees {seen:?})");
        assert_eq!(seen, UNRESOLVED_PATH);
        fs::write(&nfd, b"x").unwrap();
        assert!(
            root.join("cr\u{e8}me").exists(),
            "APFS ignores normalization"
        );

        // Control: an ordinary new file is unchanged.
        let ordinary = text(&root.join("notes.txt"));
        assert_eq!(check(&ordinary), (ordinary.clone(), "same".to_owned()));
    }

    /// Linux: on a filesystem known to compare bytes, a case variant of a
    /// missing prefix is an ordinary, different name and is not refused.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_case_sensitive_filesystems_do_not_fold() {
        let (_temp, root) = canonical_tempdir();
        let mode = dir_insensitivity(&text(&root));
        eprintln!("linux: dir_insensitivity({}) = {mode:?}", root.shown());
        let rules = prefixes(&[&text(&root.join("secret"))]);
        let keys = BTreeSet::from(["arguments.path".to_owned()]);
        let upper = text(&root.join("SECRET"));
        let mut built = build_parameters("fs", &json!({"arguments": {"path": upper}}), false);
        check_paths(&mut built, &keys, &rules).unwrap();
        let expected = if mode.case {
            UNRESOLVED_PATH
        } else {
            upper.as_str()
        };
        assert_eq!(built["arguments.path"], expected);
        // `/proc` is procfs, an unknown type: fail closed.
        assert_eq!(dir_insensitivity("/proc"), Insensitivity::FULL);
    }

    #[test]
    fn path_prefix_keys_come_from_every_rule() {
        use praetore_core::{PolicyCondition, PolicyEffect, PolicyRule};
        let policy = Policy::new_v2(
            "p",
            1,
            vec![
                PolicyRule::new("a", ACTION_TYPE, PolicyEffect::Allow)
                    .with_parameter_condition(PolicyCondition::path_prefix("arguments.path", "/a")),
                PolicyRule::new("d", ACTION_TYPE, PolicyEffect::Deny)
                    .with_parameter_condition(PolicyCondition::path_prefix("arguments.to", "/b"))
                    .with_parameter_condition(PolicyCondition::prefix("arguments.name", "x")),
            ],
        );
        assert_eq!(
            path_prefix_keys(&policy),
            BTreeSet::from(["arguments.path".to_owned(), "arguments.to".to_owned()])
        );
    }

    #[test]
    fn parameters_flatten_top_level_arguments() {
        let params = json!({"name": "write_file", "arguments": {"path": "/tmp/x", "n": 1}});
        let built = build_parameters("fs", &params, false);
        assert_eq!(built["server"], "fs");
        assert_eq!(built["tool"], "write_file");
        assert_eq!(built["arguments"]["path"], "/tmp/x");
        assert_eq!(built["arguments.path"], "/tmp/x");
        assert_eq!(built["arguments.n"], 1);
    }

    #[test]
    fn parameters_tolerate_missing_and_odd_shapes() {
        let built = build_parameters("s", &json!(null), false);
        assert_eq!(built["tool"], Value::Null);
        assert_eq!(built["arguments"], Value::Null);
        let built = build_parameters("s", &json!({"name": 7, "arguments": [1, 2]}), false);
        assert_eq!(built["tool"], 7);
        assert_eq!(built["arguments"], json!([1, 2]));
    }

    #[test]
    fn oversized_arguments_are_digested() {
        let big = "x".repeat(MAX_INLINE_ARGUMENTS_BYTES + 1);
        let built = build_parameters(
            "s",
            &json!({"name": "t", "arguments": {"data": big}}),
            false,
        );
        assert!(built.get("arguments").is_none());
        assert!(built.get("arguments.data").is_none());
        assert_eq!(built["arguments_omitted"], true);
        assert_eq!(built["arguments_sha256"].as_str().unwrap().len(), 64);
    }

    #[cfg(unix)]
    #[test]
    fn journal_refuses_symlinked_receipts_dir() {
        let temp = tempfile::tempdir().unwrap();
        let elsewhere = temp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        let receipts = temp.path().join("receipts");
        std::os::unix::fs::symlink(&elsewhere, &receipts).unwrap();
        assert!(
            store::ensure_dir(&receipts, false)
                .unwrap_err()
                .contains("symlink")
        );
    }

    /// Concurrent appends: wrappers append concurrently (one per server); the
    /// journal lock keeps their entries one chain, with no position used
    /// twice.
    #[test]
    fn concurrent_writers_append_one_unbroken_chain() {
        let (_temp, root) = canonical_tempdir();
        let home = Home::new(root.join("home"));
        store::init(&home).unwrap();
        let writers: Vec<_> = (0..4)
            .map(|writer| {
                let home = Home::new(home.root.clone());
                std::thread::spawn(move || {
                    let gate = Gate::load(&home, Mode::Observe).unwrap();
                    for n in 0..10 {
                        let params = json!({"name": "echo", "arguments": {"w": writer, "n": n}});
                        let evidence = gate.evaluate_evidence("s", &params).unwrap();
                        gate.journal.record(&evidence).unwrap();
                    }
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap();
        }
        let report = crate::receipts::verify_journal(&home, None).unwrap();
        assert!(report.failures.is_empty(), "{:?}", report.failures);
        assert_eq!((report.ok, report.chained, report.unchained), (40, 40, 0));
        assert_eq!(report.head.unwrap().seq, 40);
    }

    /// Directory sync: the directory fsync used after creating, renaming or removing a
    /// file works on a directory and reports an error for a missing one.
    #[cfg(unix)]
    #[test]
    fn directory_fsync_succeeds_and_reports_errors() {
        let temp = tempfile::tempdir().unwrap();
        crate::fsutil::sync_dir(temp.path()).unwrap();
        assert!(crate::fsutil::sync_dir(&temp.path().join("missing")).is_err());
        // A new daily file is created and the directory synced with it.
        let path = temp.path().join("2026-01-01.jsonl");
        crate::journal_io::append_journal_file(&path, b"x\n").unwrap();
        crate::journal_io::append_journal_file(&path, b"y\n").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"x\ny\n");
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            // The daily file is opened with O_NOFOLLOW.
            let link = temp.path().join("2026-01-02.jsonl");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(crate::journal_io::append_journal_file(&link, b"z\n").is_err());
            assert_eq!(fs::read(&path).unwrap(), b"x\ny\n");
        }
    }

    /// The writer reads a line back before writing it: a receipt that does
    /// not pass its own integrity check when re-read is refused, nothing
    /// reaches the file, and the next receipt is appended as usual.
    #[test]
    fn a_receipt_that_does_not_read_back_is_not_written() {
        let temp = tempfile::tempdir().unwrap();
        let home = Home::new(temp.path().join("home"));
        store::init(&home).unwrap();
        let gate = Gate::load(&home, Mode::Observe).unwrap();
        let params = json!({"name": "echo", "arguments": {"n": 1}});
        let first = gate.evaluate_evidence("s", &params).unwrap();
        let path = gate.journal.record(&first).unwrap();
        let before = fs::read(&path).unwrap();

        // A receipt changed after it was signed cannot even be serialized.
        let mut broken = gate.evaluate_evidence("s", &params).unwrap();
        broken.decision.reason.push('!');
        let error = gate.journal.record(&broken).unwrap_err();
        assert!(matches!(error, JournalError::Unverifiable(_)), "{error:?}");
        assert_eq!(fs::read(&path).unwrap(), before, "nothing was written");

        // A float that prints as text which parses to another float: the
        // receipt serializes, and only reading the line back finds it.
        // Whether this f64 is one depends on how serde_json is built
        // (without `float_roundtrip` it is), so ask the parser.
        let float = 99.99999999999999_f64;
        let drifts = serde_json::from_str::<f64>(&float.to_string()).unwrap() != float;
        let evidence = gate
            .evaluate_evidence("s", &json!({"name": "echo", "arguments": {"n": float}}))
            .unwrap();
        let recorded = gate.journal.record(&evidence);
        if drifts {
            assert!(
                matches!(&recorded, Err(JournalError::Unverifiable(reason)) if reason.contains("EVIDENCE_FAIL")),
                "{recorded:?}"
            );
            assert_eq!(fs::read(&path).unwrap(), before, "nothing was written");
        } else {
            recorded.unwrap();
            fs::write(&path, &before).unwrap();
        }

        let next = gate.evaluate_evidence("s", &params).unwrap();
        gate.journal.record(&next).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 2);
    }

    /// The position a verified line computes for the entry after it is the
    /// one the next append reads from the file.
    #[test]
    fn a_verified_line_knows_where_the_next_entry_goes() {
        let temp = tempfile::tempdir().unwrap();
        let home = Home::new(temp.path().join("home"));
        store::init(&home).unwrap();
        let gate = Gate::load(&home, Mode::Observe).unwrap();
        let evidence = gate
            .evaluate_evidence("s", &json!({"name": "echo", "arguments": {"n": 1}}))
            .unwrap();
        let line = VerifiedLine::new(&crate::journal::Position::FIRST, &evidence).unwrap();
        assert_eq!(*line.position(), crate::journal::Position::FIRST);
        let path = gate.journal.record(&evidence).unwrap();
        assert_eq!(fs::read(&path).unwrap(), line.as_bytes());
        let (_, position) =
            crate::journal::next_append(&home.receipts_dir(), path.clone(), None).unwrap();
        assert_eq!(position, *line.next());
    }

    #[test]
    fn journal_file_name_is_utc_date() {
        let journal = Journal::new(&Home::new(PathBuf::from("/")));
        let at = OffsetDateTime::from_unix_timestamp(1_780_000_000).unwrap();
        assert_eq!(
            journal.path_for(at),
            PathBuf::from("/receipts/2026-05-28.jsonl")
        );
    }

    /// A writer that stores 180 bytes of a 401-byte line and then stops.
    /// The receipts file stays at its previous length and `verify` still passes.
    #[test]
    fn receipt_journal_short_write_keeps_previous_length() {
        fail_receipt_append(
            crate::journal_io::FaultMode::Short,
            std::io::ErrorKind::StorageFull,
        );
    }

    /// Same prefix, then `StorageFull` (ENOSPC) after the file has grown.
    #[test]
    fn receipt_journal_enospc_keeps_previous_length() {
        fail_receipt_append(
            crate::journal_io::FaultMode::StorageFull,
            std::io::ErrorKind::StorageFull,
        );
    }

    fn fail_receipt_append(mode: crate::journal_io::FaultMode, kind: std::io::ErrorKind) {
        let (_temp, home) = crate::journal_io::temp_home();
        let path = seed_one_receipt(&home);
        let original = fs::read(&path).unwrap();
        assert!(original.ends_with(b"\n"));
        let mut writer =
            crate::journal_io::FaultyFile::open(&path, crate::journal_io::PROBE_ROOM, mode)
                .unwrap();
        let error =
            crate::journal_io::commit_journal_line(&mut writer, &crate::journal_io::line_of_401())
                .unwrap_err();
        crate::journal_io::assert_journal_intact(&home, &path, &original, &writer, &error, kind);
    }
}
