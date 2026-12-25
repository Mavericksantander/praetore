//! Local, file-backed human approval for `REQUIRE_APPROVAL` tool calls.
//!
//! Nothing here talks to PostgreSQL, a server, or the network. Pending calls
//! live under `DIR/approvals/pending/`. Signed decisions and the one
//! execution that consumes an approval live in `DIR/approvals/journal.jsonl`,
//! a hash-linked file that `verify` reads next to the receipts journal.
//! Both journals append through `journal_io`: a short or failed write is
//! truncated back to the previous length.
//!
//! The receipts journal itself is unchanged: a held call and the later
//! retry are ordinary evidence lines. Putting decisions in that chain would
//! have changed how v0.3.3 lines are linked.

use crate::journal::JournalError;
use crate::shown::Show;
use crate::store::{self, Home};
use ed25519_dalek::{Signer, SigningKey};
use praetore_core::{DecisionOutcome, Evidence, VerifiedPublicKey};
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs,
    io::Write,
    path::{Path, PathBuf},
};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};

const DECISION_DOMAIN: &[u8] = b"PRAETORE_MCP_LOCAL_APPROVAL_V1\0";
const EXECUTION_DOMAIN: &[u8] = b"PRAETORE_MCP_LOCAL_APPROVAL_EXEC_V1\0";
const JOURNAL_DOMAIN: &[u8] = b"PRAETORE_MCP_APPROVAL_JOURNAL_V1\0";
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const DEFAULT_TTL_SECONDS: i64 = 600;
const MAX_TTL_SECONDS: i64 = 86_400;
/// One approval record stays small enough to append in one write.
const MAX_RECORD_BYTES: usize = 48 * 1024;
const MODE_KEY: &str = "praetore.mode";
const APPROVAL_KEY: &str = crate::gate::APPROVAL_CONTEXT_KEY;

const DECISION_KEYS: &[&str] = &[
    "approval_id",
    "approver_key_id",
    "arguments",
    "created_at",
    "decided_at",
    "expires_at",
    "kind",
    "outcome",
    "pending_evidence_id",
    "schema",
    "server",
    "signature",
    "tool",
];
const EXECUTION_KEYS: &[&str] = &[
    "approval_id",
    "arguments",
    "attester_key_id",
    "evidence_id",
    "executed_at",
    "kind",
    "schema",
    "server",
    "signature",
    "tool",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HumanOutcome {
    Approve,
    Reject,
}

impl HumanOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Binding {
    server: String,
    tool: String,
    /// Raw call arguments. Not the copy the engine saw.
    arguments: Value,
    /// `praetore.path_check` from the retained receipt, or from the receipt
    /// of the call being evaluated. `Null` when that receipt has none.
    path_check: Value,
}

/// What enforce does with a `REQUIRE_APPROVAL` verdict.
#[derive(Debug, Clone)]
pub enum HoldOrForward {
    /// The call was not forwarded. The held receipt is in the journal at
    /// `journaled`; `message` is the MCP tool error text.
    Hold { journaled: PathBuf, message: String },
    /// One unused approval matched this exact call and was consumed.
    /// `evidence` is the receipt that names `approval_id` in its signed
    /// context, journaled at `journaled`; the held receipt was not written.
    Forward {
        approval_id: String,
        evidence: Box<Evidence>,
        journaled: PathBuf,
    },
    /// The call was not forwarded. `evidence` is the receipt written for it
    /// (or that could not be written: `journaled` is the error).
    Failed {
        evidence: Box<Evidence>,
        journaled: Result<PathBuf, JournalError>,
        error: String,
    },
}

/// The receipt written for a call on the approval path, and where.
struct Written {
    evidence: Evidence,
    journaled: Result<PathBuf, JournalError>,
}

#[derive(Debug, Clone)]
pub struct PendingInfo {
    pub approval_id: String,
    pub server: String,
    pub tool: String,
    pub arguments_preview: String,
    pub expiry: Expiry,
    pub evidence_id: String,
}

/// The `expires_at` of a pending call, read once with the pending file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expiry {
    text: String,
    at: Option<OffsetDateTime>,
}

impl Expiry {
    pub fn parse(text: &str) -> Self {
        Self {
            text: text.to_owned(),
            at: parse_time(text).ok(),
        }
    }

    /// `expires_at` as written in the pending file.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The time, to show it; `None` when `expires_at` is not RFC 3339.
    /// `clippy.toml` refuses a call to it unless it is marked display only.
    pub fn at(&self) -> Option<OffsetDateTime> {
        self.at
    }

    /// Whether the call can no longer be decided at `now`: strictly past
    /// `expires_at`, or with an `expires_at` that cannot be read. Holding a
    /// call again, `approve`, `reject`, the dashboard and the session
    /// report use this one rule.
    pub fn is_expired_at(&self, now: OffsetDateTime) -> bool {
        self.at.is_none_or(|expires| now > expires)
    }
}

/// The signed approval window. Built only from the retained receipt's
/// signed timestamp and the configured TTL. The pending file's
/// `created_at` and `expires_at` are not inputs.
struct ApprovalWindow {
    created_at: String,
    expires_at: String,
}

impl ApprovalWindow {
    fn from_retained(evidence: &Evidence, ttl: Duration) -> Result<Self, String> {
        let created_at = evidence
            .decided_at
            .clone()
            .filter(|text| !text.is_empty())
            .ok_or("retained receipt has no signed timestamp")?;
        let created = parse_time(&created_at)?;
        let seconds = ttl.whole_seconds();
        if !(1..=MAX_TTL_SECONDS).contains(&seconds) {
            return Err(format!(
                "approval TTL must be from 1 to {MAX_TTL_SECONDS} seconds, got {seconds}"
            ));
        }
        let expires = created
            .checked_add(Duration::seconds(seconds))
            .ok_or("approval expiry is outside the representable range")?;
        let expires_at = expires
            .format(&Rfc3339)
            .map_err(|error| error.to_string())?;
        let span = expires - created;
        if span.is_negative() || span.whole_seconds() > MAX_TTL_SECONDS {
            return Err(format!(
                "approval window is {} seconds; the maximum is {MAX_TTL_SECONDS}",
                span.whole_seconds()
            ));
        }
        Ok(Self {
            created_at,
            expires_at,
        })
    }

    fn created_at(&self) -> &str {
        &self.created_at
    }

    fn expires_at(&self) -> &str {
        &self.expires_at
    }
}

/// How `created_at` on a signed decision sits against the retained
/// receipt's timestamp.
///
/// [`HoldInstant::Exact`] is a new decision: `decide` copies that
/// timestamp, and the strings are equal.
///
/// [`HoldInstant::HistoricalWholeSecond`] is a 0.3.6 decision. Its
/// `created_at` is the receipt timestamp truncated to a whole UTC second
/// (no fractional part). Truncating the receipt the same way yields that
/// second, so the two instants differ by less than one second. `decided_at`
/// is not truncated: `created_at <= decided_at <= expires_at` stays at full
/// precision. The window is still at most [`MAX_TTL_SECONDS`].
enum HoldInstant {
    Exact,
    HistoricalWholeSecond,
}

impl HoldInstant {
    fn check(decision_created: &str, receipt_at: &str) -> Result<Self, String> {
        if decision_created == receipt_at {
            return Ok(Self::Exact);
        }
        Self::historical_whole_second(decision_created, receipt_at)
    }

    /// 0.3.6 shape only: `decision_created` has no fraction, and both
    /// timestamps fall in the same UTC second.
    fn historical_whole_second(decision_created: &str, receipt_at: &str) -> Result<Self, String> {
        if decision_created.contains('.') {
            return Err(hold_instant_mismatch());
        }
        let decision = parse_time(decision_created)?;
        let receipt = parse_time(receipt_at)?;
        if decision.nanosecond() != 0 {
            return Err(hold_instant_mismatch());
        }
        let decision_second = decision
            .replace_nanosecond(0)
            .map_err(|error| error.to_string())?;
        let receipt_second = receipt
            .replace_nanosecond(0)
            .map_err(|error| error.to_string())?;
        if decision_second != receipt_second {
            return Err(hold_instant_mismatch());
        }
        let skew = if receipt >= decision {
            receipt - decision
        } else {
            decision - receipt
        };
        if skew.is_negative() || skew >= Duration::seconds(1) {
            return Err(hold_instant_mismatch());
        }
        Ok(Self::HistoricalWholeSecond)
    }
}

fn hold_instant_mismatch() -> String {
    "created_at does not match the signed timestamp of the retained receipt".into()
}

#[derive(Debug, Clone)]
pub struct Decided {
    pub approval_id: String,
    pub outcome: String,
    pub server: String,
    pub tool: String,
    pub expiry: Expiry,
    pub approver_key_id: String,
}

#[derive(Debug, Default)]
pub struct ApprovalReport {
    pub decisions: usize,
    pub executions: usize,
    pub failures: Vec<String>,
    /// Link after the last approval record. `None` when the journal is
    /// absent or empty. Removing the tail is only visible against a copy of
    /// this value kept outside the home, same as the receipts head.
    pub head: Option<String>,
}

struct JournalEntry {
    seq: u64,
    prev: String,
    record: Value,
    canonical: Vec<u8>,
}

/// Enforce path for a `REQUIRE_APPROVAL` receipt `held`, not journaled yet.
///
/// Under the approval lock: if an approval of this exact call is unused, the
/// call is signed again with the approval id in its context
/// (`sign_forward`), that receipt is journaled (`journal`), then the
/// execution is recorded, and the call may be forwarded once. An approval is
/// used when the approval journal has its execution or when a receipt in the
/// receipts journal names it, so cutting the approval journal alone does not
/// free it. Otherwise `held` is journaled and a pending id is registered (or
/// reused) for the person to approve from a terminal.
pub fn on_require_approval(
    sources: TtlSources<'_>,
    server: &str,
    params: &Value,
    held: &Evidence,
    sign_forward: &dyn Fn(&str) -> Result<Evidence, String>,
    journal: &dyn Fn(&Evidence) -> Result<PathBuf, JournalError>,
) -> HoldOrForward {
    let mut written = None;
    match hold_or_forward(
        sources,
        server,
        params,
        held,
        sign_forward,
        journal,
        &mut written,
    ) {
        Ok(outcome) => outcome,
        Err(error) => {
            let written = written.unwrap_or_else(|| Written {
                evidence: held.clone(),
                journaled: journal(held),
            });
            HoldOrForward::Failed {
                evidence: Box::new(written.evidence),
                journaled: written.journaled,
                error,
            }
        }
    }
}

fn hold_or_forward(
    sources: TtlSources<'_>,
    server: &str,
    params: &Value,
    held: &Evidence,
    sign_forward: &dyn Fn(&str) -> Result<Evidence, String>,
    journal: &dyn Fn(&Evidence) -> Result<PathBuf, JournalError>,
    written: &mut Option<Written>,
) -> Result<HoldOrForward, String> {
    let home = sources.home;
    let binding = binding_from_call(server, params, held)?;
    if held.decision.outcome != DecisionOutcome::RequireApproval {
        return Err("approval handling called for a call that is not REQUIRE_APPROVAL".into());
    }
    binding_matches_evidence(&binding, held)?;
    with_lock(home, |journal_path| {
        let entries = read_journal(home, journal_path)?;
        let now = now_utc()?;
        let named = approvals_named_in_receipts(home)?;
        if let Some(approval_id) = first_unused_approval(home, &entries, &binding, &named, now)? {
            let evidence = sign_forward(&approval_id)?;
            if evidence.decision.outcome != DecisionOutcome::RequireApproval {
                return Err("the call signed with its approval is not REQUIRE_APPROVAL".into());
            }
            binding_matches_evidence(&binding, &evidence)?;
            if approval_named(&evidence)? != Some(approval_id.as_str()) {
                return Err("the call signed with its approval does not name it".into());
            }
            let journaled = journal(&evidence);
            *written = Some(Written {
                evidence: evidence.clone(),
                journaled: journaled.clone(),
            });
            let path = journaled?;
            append_execution(
                home,
                journal_path,
                &entries,
                &approval_id,
                &binding,
                &evidence.evidence_id.to_string(),
                OffsetDateTime::now_utc(),
            )?;
            return Ok(HoldOrForward::Forward {
                approval_id,
                evidence: Box::new(evidence),
                journaled: path,
            });
        }
        let journaled = journal(held);
        *written = Some(Written {
            evidence: held.clone(),
            journaled: journaled.clone(),
        });
        let path = journaled?;
        let ttl = approval_ttl(sources)?;
        let pending = reuse_or_create_pending(home, &entries, &binding, held, now, ttl)?;
        Ok(HoldOrForward::Hold {
            journaled: path,
            message: hold_message(home, &pending),
        })
    })
}

/// The approval id a receipt names in its signed context, if any. A value
/// that is not 64 lowercase hex characters is an error.
pub fn approval_named(evidence: &Evidence) -> Result<Option<&str>, String> {
    match evidence.context.get(APPROVAL_KEY) {
        None => Ok(None),
        Some(value) => match value.as_str() {
            Some(id) if valid_id(id) => Ok(Some(id)),
            _ => Err(format!("{APPROVAL_KEY} is not 64 lowercase hex characters")),
        },
    }
}

/// Approval ids named by receipts in the receipts journal. Every line is
/// parsed as `verify` parses it; one that cannot be read is an error, so
/// the call is not forwarded. A substring test on the raw text is not
/// enough: a line written again with the key as a JSON escape would hide
/// its approval id from it.
fn approvals_named_in_receipts(home: &Home) -> Result<BTreeSet<String>, String> {
    let mut named = BTreeSet::new();
    for line in crate::receipts::read_journal(home)? {
        let entry = crate::journal::parse_line(&line.text).map_err(|e| {
            format!(
                "cannot read {}:{} to check which approvals were used: {e}",
                line.file.shown(),
                line.line_number
            )
        })?;
        if let Some(id) = approval_named(&entry.evidence)? {
            named.insert(id.to_owned());
        }
    }
    Ok(named)
}

pub fn list_pending(home: &Home) -> Result<Vec<PendingInfo>, String> {
    let mut listed = Vec::new();
    let dir = pending_dir(home);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(listed),
        Err(error) => return Err(format!("cannot read {}: {error}", dir.shown())),
    };
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read {}: {e}", dir.shown()))?;
        let path = entry.path();
        if path.extension().is_none_or(|ext| ext != "json") {
            continue;
        }
        let text =
            fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.shown()))?;
        let value: Value = serde_json::from_str(&text)
            .map_err(|e| format!("{} is not JSON: {e}", path.shown()))?;
        listed.push(pending_info(&value).map_err(|e| format!("{}: {e}", path.shown()))?);
    }
    listed.sort_by(|a, b| {
        a.expiry
            .text()
            .cmp(b.expiry.text())
            .then(a.approval_id.cmp(&b.approval_id))
    });
    Ok(listed)
}

/// What `approve` prints before it asks for the confirmation code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingCall {
    pub server: String,
    pub tool: String,
    pub expiry: Expiry,
    pub evidence_id: String,
    /// Canonical JSON of the arguments, not truncated.
    pub arguments_canonical: String,
}

/// Reads one pending file. Does not sign or delete it.
pub fn pending_call(home: &Home, approval_id: &str) -> Result<PendingCall, String> {
    if !valid_id(approval_id) {
        return Err(format!(
            "approval id {approval_id:?} is not a 64-character lowercase hex id"
        ));
    }
    let path = pending_path(home, approval_id);
    let text = fs::read_to_string(&path).map_err(|_| {
        format!("no pending approval {approval_id} (unknown id, or already decided)")
    })?;
    let pending: Value =
        serde_json::from_str(&text).map_err(|e| format!("{} is not JSON: {e}", path.shown()))?;
    let info = pending_info(&pending)?;
    if info.approval_id != approval_id {
        return Err(format!("{} does not match its approval id", path.shown()));
    }
    let arguments = pending
        .get("arguments")
        .cloned()
        .ok_or("pending approval has no arguments")?;
    let canonical = String::from_utf8(canonical_bytes(&arguments)?)
        .map_err(|_| "canonical arguments are not UTF-8".to_owned())?;
    Ok(PendingCall {
        server: info.server,
        tool: info.tool,
        expiry: info.expiry,
        evidence_id: info.evidence_id,
        arguments_canonical: canonical,
    })
}

fn load_signed_receipt(home: &Home, evidence_id: &str) -> Result<Evidence, String> {
    let attester = store::read_attester_pin(&home.attester_pin())?;
    let pins = store::read_issuer_pins(&home.issuer_pins())?;
    for line in crate::receipts::read_journal(home)? {
        let parsed = crate::journal::parse_line(&line.text)
            .map_err(|error| format!("{}:{}: {error}", line.file.shown(), line.line_number))?;
        if parsed.evidence.evidence_id.to_string() != evidence_id {
            continue;
        }
        return crate::receipts::verify_line(&line.text, &attester, &pins).map_err(|error| {
            format!(
                "pending evidence {evidence_id} does not verify ({error}); nothing was signed and the pending file was kept"
            )
        });
    }
    Err(format!(
        "pending evidence {evidence_id} is not in the receipts journal; nothing was signed and the pending file was kept"
    ))
}

/// Why `approve` or `reject` of an expired pending call signs nothing, and
/// what to do next.
#[expect(clippy::disallowed_methods, reason = "display only")]
pub fn expired_message(approval_id: &str, expiry: &Expiry, outcome: HumanOutcome) -> String {
    let at = expiry.at().map_or_else(
        || format!("an unreadable time ({:?})", expiry.text()),
        crate::when::clock_local,
    );
    match outcome {
        HumanOutcome::Approve => format!(
            "this approval expired at {at}; run the agent again so the call is held again, then approve the new id. Approval {approval_id} expired; nothing was signed"
        ),
        HumanOutcome::Reject => format!(
            "this approval expired at {at}; the call was not forwarded and there is nothing left to reject. Approval {approval_id} expired; nothing was signed"
        ),
    }
}

/// Signs a decision for a pending id and appends it to the approval journal.
/// The `approve` command is what requires an interactive terminal.
pub fn decide(
    home: &Home,
    approval_id: &str,
    outcome: HumanOutcome,
    shown: Option<&PendingCall>,
) -> Result<Decided, String> {
    if !valid_id(approval_id) {
        return Err(format!(
            "approval id {approval_id:?} is not a 64-character lowercase hex id"
        ));
    }
    with_lock(home, |journal| {
        if let Some(existing) = find_decision(&read_journal(home, journal)?, approval_id)? {
            let previous = existing["outcome"].as_str().unwrap_or("?");
            return Err(format!(
                "approval {approval_id} was already decided ({previous}); nothing new was signed"
            ));
        }
        let path = pending_path(home, approval_id);
        let text = fs::read_to_string(&path).map_err(|_| {
            format!("no pending approval {approval_id} (unknown id, or already decided)")
        })?;
        let pending: Value = serde_json::from_str(&text)
            .map_err(|e| format!("{} is not JSON: {e}", path.shown()))?;
        let info = pending_info(&pending)?;
        if info.approval_id != approval_id {
            return Err(format!("{} does not match its approval id", path.shown()));
        }
        let now = now_utc()?;
        let binding = binding_from_pending(&pending)?;
        if let Some(shown) = shown {
            let current = String::from_utf8(canonical_bytes(&binding.arguments)?)
                .map_err(|_| "canonical arguments are not UTF-8".to_owned())?;
            if shown.server != binding.server
                || shown.tool != binding.tool
                || shown.arguments_canonical != current
                || shown.evidence_id != info.evidence_id
            {
                return Err(
                    "the pending call changed after it was shown; nothing was signed and the pending file was kept"
                        .into(),
                );
            }
        }
        // The pending file is not signed. Refuse to sign it unless it still
        // matches the receipt written when the call was held.
        let evidence = load_signed_receipt(home, &info.evidence_id)?;
        binding_matches_evidence(&binding, &evidence).map_err(|error| {
            format!("{error}; nothing was signed and the pending file was kept")
        })?;
        // The signed window is the retained receipt's timestamp plus the
        // TTL. A pending file that names another window is not signed.
        let window = ApprovalWindow::from_retained(
            &evidence,
            approval_ttl(TtlSources {
                home,
                env: ttl_env().as_deref(),
            })?,
        )?;
        let pending_created = pending["created_at"].as_str().unwrap_or("");
        if pending_created != window.created_at() || info.expiry.text() != window.expires_at() {
            if info.expiry.is_expired_at(now) {
                return Err(expired_message(approval_id, &info.expiry, outcome));
            }
            return Err(
                "pending approval window does not match the retained receipt; nothing was signed and the pending file was kept"
                    .into(),
            );
        }
        if info.expiry.is_expired_at(now) {
            return Err(expired_message(approval_id, &info.expiry, outcome));
        }
        let approver = store::approver_secret(home)?;
        let approver_key_id = public_hex(&approver);
        let pin = read_approver_pin(home)?;
        if hex::encode(pin.as_bytes()) != approver_key_id {
            return Err(
                "approver-public-key.hex does not match the approver key; nothing was signed"
                    .into(),
            );
        }
        let arguments = pending
            .get("arguments")
            .cloned()
            .ok_or("pending approval has no arguments")?;
        let record = json!({
            "schema": 1,
            "kind": "decision",
            "approval_id": approval_id,
            "approver_key_id": approver_key_id,
            "outcome": outcome.as_str(),
            "server": info.server,
            "tool": info.tool,
            "arguments": arguments,
            "pending_evidence_id": info.evidence_id,
            "created_at": window.created_at(),
            "expires_at": window.expires_at(),
            // Full precision. Truncating to the second can put this before
            // the receipt timestamp taken earlier in the same second.
            "decided_at": OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .map_err(|error| error.to_string())?,
        });
        let signed = sign_record(&record, DECISION_DOMAIN, &approver)?;
        let entries = read_journal(home, journal)?;
        append_signed(journal, &entries, &signed)?;
        fs::remove_file(&path).map_err(|e| format!("cannot remove {}: {e}", path.shown()))?;
        Ok(Decided {
            approval_id: approval_id.to_owned(),
            outcome: outcome.as_str().to_owned(),
            server: info.server,
            tool: info.tool,
            expiry: info.expiry,
            approver_key_id,
        })
    })
}

/// Signs and appends another execution for an approval that already has one.
///
/// The proxy does not call this. `on_require_approval` consumes an approval
/// once before it forwards. `verify` rejects a journal with two executions
/// of one approval. Tests use this to build that journal.
pub fn record_duplicate_execution(
    home: &Home,
    approval_id: &str,
    evidence: &Evidence,
) -> Result<(), String> {
    if !valid_id(approval_id) {
        return Err("approval id is not 64 lowercase hex characters".into());
    }
    with_lock(home, |journal| {
        let entries = read_journal(home, journal)?;
        let decision = find_decision(&entries, approval_id)?
            .ok_or_else(|| format!("no signed decision for {approval_id}"))?;
        if decision["outcome"] != "approve" {
            return Err(format!("approval {approval_id} was not approved"));
        }
        let binding = binding_from_record(decision)?;
        binding_matches_evidence(&binding, evidence)?;
        append_execution(
            home,
            journal,
            &entries,
            approval_id,
            &binding,
            &evidence.evidence_id.to_string(),
            OffsetDateTime::now_utc(),
        )
    })
}

/// The approval journal records (decisions and executions) in file order,
/// for read-only views such as the session report. Nothing is checked here:
/// `verify` checks signatures, bindings and order.
pub fn records(home: &Home) -> Result<Vec<Value>, String> {
    Ok(read_journal_unlocked(home)?
        .into_iter()
        .map(|entry| entry.record)
        .collect())
}

/// Each line of the approval journal exactly as written, with its record.
/// Fails if the journal cannot be read or a line is not a valid entry.
pub fn raw_records(home: &Home) -> Result<Vec<(String, Value)>, String> {
    let path = journal_path(home);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text =
        fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.shown()))?;
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let entry =
            parse_journal_text(line).map_err(|e| format!("{}:{}: {e}", path.shown(), index + 1))?;
        out.push((line.to_owned(), entry.record));
    }
    Ok(out)
}

/// Evidence id → short status for `receipts`. Not a signature check; `verify`
/// does that. A missing approval directory yields an empty map.
pub fn status_by_evidence(home: &Home) -> Result<BTreeMap<String, String>, String> {
    status_by_evidence_at(home, OffsetDateTime::now_utc())
}

/// [`status_by_evidence`] at `now`. A held call nobody decided is
/// `pending` until its `expires_at`, then `expired`. The held receipt of an approved call
/// reads `approve by KEY` while the approval can still be used,
/// `approve by KEY, executed once` once the retried call ran, and
/// `approve by KEY, expired unused` when it expired before any retry ran.
pub fn status_by_evidence_at(
    home: &Home,
    now: OffsetDateTime,
) -> Result<BTreeMap<String, String>, String> {
    let mut status = BTreeMap::new();
    if let Ok(entries) = read_journal_unlocked(home) {
        let executed: BTreeSet<&str> = entries
            .iter()
            .filter(|entry| entry.record["kind"].as_str() == Some("execution"))
            .filter_map(|entry| entry.record["approval_id"].as_str())
            .collect();
        for entry in &entries {
            match entry.record["kind"].as_str() {
                Some("decision") => {
                    let Some(id) = entry.record["pending_evidence_id"].as_str() else {
                        continue;
                    };
                    let outcome = entry.record["outcome"].as_str().unwrap_or("?");
                    let key: String = entry.record["approver_key_id"]
                        .as_str()
                        .unwrap_or("?")
                        .chars()
                        .take(16)
                        .collect();
                    let mut text = format!("{outcome} by {key}");
                    if outcome == HumanOutcome::Approve.as_str() {
                        let approval_id = entry.record["approval_id"].as_str().unwrap_or("");
                        let expires = entry.record["expires_at"]
                            .as_str()
                            .and_then(|t| parse_time(t).ok());
                        if executed.contains(approval_id) {
                            text.push_str(", executed once");
                        } else if expires.is_some_and(|expires| now > expires) {
                            text.push_str(", expired unused");
                        }
                    }
                    status.insert(id.to_owned(), text);
                }
                Some("execution") => {
                    let Some(id) = entry.record["evidence_id"].as_str() else {
                        continue;
                    };
                    status.insert(id.to_owned(), "executed once".into());
                }
                _ => {}
            }
        }
    }
    if let Ok(pending) = list_pending(home) {
        for item in pending {
            let open = !item.expiry.is_expired_at(now);
            status
                .entry(item.evidence_id)
                .or_insert_with(|| if open { "pending" } else { "expired" }.into());
        }
    }
    Ok(status)
}

/// Evidence id of a held call -> `decided_at` of the human decision on it
/// (approve or reject), from the approval journal. Not a signature check;
/// `verify` does that. An unreadable or absent journal yields an empty map.
pub fn decided_at_by_evidence(home: &Home) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Ok(entries) = read_journal_unlocked(home) {
        for entry in &entries {
            if entry.record["kind"].as_str() != Some("decision") {
                continue;
            }
            if let (Some(id), Some(at)) = (
                entry.record["pending_evidence_id"].as_str(),
                entry.record["decided_at"].as_str(),
            ) {
                out.insert(id.to_owned(), at.to_owned());
            }
        }
    }
    out
}

/// Checks the approval journal: signatures, binding to the named receipts,
/// expiry, and one use per approval (an approval whose execution and
/// forwarded receipt are both cut from the end of the journals can run
/// again; only the saved heads, `--expected-head` and
/// `--expected-approval-head`, detect it). Then the receipts that name an
/// approval in their signed context: one receipt per approval, a signed
/// approve decision for it, and its execution for that receipt. An absent
/// journal is success when no receipt names an approval (homes from
/// v0.3.3).
pub fn verify(home: &Home, evidence: &[Evidence]) -> Result<ApprovalReport, String> {
    let path = journal_path(home);
    if !path.exists() {
        let mut report = ApprovalReport::default();
        check_named_approvals(&[], evidence, &mut report.failures);
        return Ok(report);
    }
    let entries = read_journal_unlocked(home)?;
    let mut report = ApprovalReport::default();
    let approver = match read_approver_pin(home) {
        Ok(key) => Some(key),
        Err(_) if entries.is_empty() => None,
        Err(error) => {
            report
                .failures
                .push(format!("FAIL approvals: cannot read approver key: {error}"));
            return Ok(report);
        }
    };
    let attester = store::read_attester_pin(&home.attester_pin()).ok();
    let mut expected_seq = 0u64;
    let mut expected_prev = GENESIS.to_owned();
    let mut head = GENESIS.to_owned();
    let mut executions_of: BTreeMap<String, usize> = BTreeMap::new();
    let mut seen_decision: BTreeSet<String> = BTreeSet::new();
    for entry in &entries {
        let at = format!("{} seq {}", path.shown(), entry.seq);
        if entry.seq != expected_seq || entry.prev != expected_prev {
            report.failures.push(format!(
                "FAIL {at}: approval journal does not follow the previous record (expected seq {expected_seq})"
            ));
        }
        expected_prev = hex::encode(link_bytes(entry.seq, &entry.prev, &entry.canonical));
        expected_seq = expected_seq.saturating_add(1);
        head.clone_from(&expected_prev);
        match entry.record["kind"].as_str() {
            Some("decision") => {
                report.decisions += 1;
                if let Err(error) =
                    verify_decision(entry, approver.as_ref(), evidence, &mut seen_decision)
                {
                    report.failures.push(format!("FAIL {at}: {error}"));
                }
            }
            Some("execution") => {
                report.executions += 1;
                if let Some(id) = entry.record["approval_id"].as_str() {
                    *executions_of.entry(id.to_owned()).or_default() += 1;
                }
                if let Err(error) = verify_execution(entry, attester.as_ref(), evidence) {
                    report.failures.push(format!("FAIL {at}: {error}"));
                }
            }
            other => report.failures.push(format!(
                "FAIL {at}: unknown approval record kind {}",
                other.unwrap_or("missing")
            )),
        }
    }
    for (approval_id, count) in &executions_of {
        let decision = entries.iter().find(|entry| {
            entry.record["kind"] == "decision"
                && entry.record["approval_id"] == approval_id.as_str()
        });
        match decision {
            None => report.failures.push(format!(
                "FAIL approvals: execution of {approval_id} has no signed decision"
            )),
            Some(decision) if decision.record["outcome"] != "approve" => {
                report.failures.push(format!(
                    "FAIL approvals: {approval_id} was rejected and still has an execution"
                ));
            }
            Some(decision) => {
                if let Err(error) = execution_within_window(&decision.record, &entries, approval_id)
                {
                    report
                        .failures
                        .push(format!("FAIL approvals: {approval_id}: {error}"));
                }
                let execution = entries.iter().find(|entry| {
                    entry.record["kind"] == "execution"
                        && entry.record["approval_id"] == approval_id.as_str()
                });
                if execution.and_then(|entry| binding_from_record(&entry.record).ok())
                    != binding_from_record(&decision.record).ok()
                {
                    report.failures.push(format!(
                        "FAIL approvals: execution of {approval_id} is not bound to the signed call"
                    ));
                }
            }
        }
        if *count > 1 {
            report.failures.push(format!(
                "FAIL approvals: {approval_id} was reused: {count} execution records, and an approval authorizes one call"
            ));
        }
    }
    check_named_approvals(&entries, evidence, &mut report.failures);
    if !entries.is_empty() {
        report.head = Some(head);
    }
    Ok(report)
}

/// Receipts that name an approval id in their signed context. Old receipts
/// (v0.3.6 and before) name none and are not checked here.
fn check_named_approvals(
    entries: &[JournalEntry],
    evidence: &[Evidence],
    failures: &mut Vec<String>,
) {
    let mut named: BTreeMap<&str, Vec<&Evidence>> = BTreeMap::new();
    for receipt in evidence {
        match approval_named(receipt) {
            Ok(Some(id)) => named.entry(id).or_default().push(receipt),
            Ok(None) => {}
            Err(error) => failures.push(format!(
                "FAIL approvals: receipt {}: {error}",
                receipt.evidence_id
            )),
        }
    }
    for (approval_id, receipts) in &named {
        if receipts.len() > 1 {
            failures.push(format!(
                "FAIL approvals: {} forwarded receipts name approval {approval_id}, and an approval authorizes one call",
                receipts.len()
            ));
        }
        let decision = entries.iter().find(|entry| {
            entry.record["kind"] == "decision" && entry.record["approval_id"] == *approval_id
        });
        match decision {
            None => {
                for receipt in receipts {
                    failures.push(format!(
                        "FAIL approvals: receipt {} names approval {approval_id}, which has no signed decision in the approval journal",
                        receipt.evidence_id
                    ));
                }
                continue;
            }
            Some(decision) if decision.record["outcome"] != "approve" => {
                failures.push(format!(
                    "FAIL approvals: a forwarded receipt names approval {approval_id}, which was rejected"
                ));
                continue;
            }
            Some(_) => {}
        }
        for receipt in receipts {
            let evidence_id = receipt.evidence_id.to_string();
            let executed = entries.iter().any(|entry| {
                entry.record["kind"] == "execution"
                    && entry.record["approval_id"] == *approval_id
                    && entry.record["evidence_id"] == evidence_id.as_str()
            });
            if !executed {
                failures.push(format!(
                    "FAIL approvals: receipt {evidence_id} names approval {approval_id} and the approval journal has no execution of it for that receipt"
                ));
            }
        }
    }
}

fn verify_decision(
    entry: &JournalEntry,
    approver: Option<&VerifiedPublicKey>,
    evidence: &[Evidence],
    seen: &mut BTreeSet<String>,
) -> Result<(), String> {
    exact_keys(&entry.record, DECISION_KEYS)?;
    let approver = approver.ok_or("approver public key is missing")?;
    let key_id = required_str(&entry.record, "approver_key_id")?;
    if key_id != hex::encode(approver.as_bytes()) {
        return Err("approver_key_id does not match approver-public-key.hex".into());
    }
    check_signature(&entry.record, DECISION_DOMAIN, approver)?;
    let approval_id = required_str(&entry.record, "approval_id")?;
    if !valid_id(approval_id) {
        return Err("approval_id is not 64 lowercase hex characters".into());
    }
    if !seen.insert(approval_id.to_owned()) {
        return Err(format!(
            "approval_id {approval_id} is signed more than once"
        ));
    }
    let outcome = required_str(&entry.record, "outcome")?;
    if outcome != "approve" && outcome != "reject" {
        return Err(format!("outcome {outcome:?} is not approve or reject"));
    }
    if entry.record["schema"] != 1 || entry.record["kind"] != "decision" {
        return Err("decision schema or kind is not 1/decision".into());
    }
    let created = parse_time(required_str(&entry.record, "created_at")?)?;
    let decided = parse_time(required_str(&entry.record, "decided_at")?)?;
    let expires = parse_time(required_str(&entry.record, "expires_at")?)?;
    if created > decided || decided > expires {
        return Err("decision times are not created_at <= decided_at <= expires_at".into());
    }
    let span = expires - created;
    if span.is_negative() || span.whole_seconds() > MAX_TTL_SECONDS {
        return Err(format!(
            "approval window is {} seconds; the maximum is {MAX_TTL_SECONDS}",
            span.whole_seconds()
        ));
    }
    let pending_id = required_str(&entry.record, "pending_evidence_id")?;
    let evidence = find_evidence(evidence, pending_id)?;
    let receipt_at = evidence
        .decided_at
        .as_deref()
        .ok_or("retained receipt has no signed timestamp")?;
    match HoldInstant::check(required_str(&entry.record, "created_at")?, receipt_at)? {
        HoldInstant::Exact | HoldInstant::HistoricalWholeSecond => {}
    }
    if evidence.decision.outcome != DecisionOutcome::RequireApproval {
        return Err("pending evidence is not a REQUIRE_APPROVAL receipt".into());
    }
    if mode_of(evidence) != Some("enforce") {
        return Err("pending evidence is not an enforce receipt".into());
    }
    binding_matches_evidence(&binding_from_record(&entry.record)?, evidence)
}

fn verify_execution(
    entry: &JournalEntry,
    attester: Option<&VerifiedPublicKey>,
    evidence: &[Evidence],
) -> Result<(), String> {
    exact_keys(&entry.record, EXECUTION_KEYS)?;
    let attester = attester.ok_or("attester public key is missing")?;
    let key_id = required_str(&entry.record, "attester_key_id")?;
    if key_id != hex::encode(attester.as_bytes()) {
        return Err("attester_key_id does not match attester-public-key.hex".into());
    }
    check_signature(&entry.record, EXECUTION_DOMAIN, attester)?;
    let approval_id = required_str(&entry.record, "approval_id")?;
    if !valid_id(approval_id) {
        return Err("approval_id is not 64 lowercase hex characters".into());
    }
    if entry.record["schema"] != 1 || entry.record["kind"] != "execution" {
        return Err("execution schema or kind is not 1/execution".into());
    }
    let evidence_id = required_str(&entry.record, "evidence_id")?;
    let evidence = find_evidence(evidence, evidence_id)?;
    if evidence.decision.outcome != DecisionOutcome::RequireApproval {
        return Err("executed evidence is not a REQUIRE_APPROVAL receipt".into());
    }
    if mode_of(evidence) != Some("enforce") {
        return Err("executed evidence is not an enforce receipt".into());
    }
    binding_matches_evidence(&binding_from_record(&entry.record)?, evidence)
}

fn execution_within_window(
    decision: &Value,
    entries: &[JournalEntry],
    approval_id: &str,
) -> Result<(), String> {
    let decided = parse_time(required_str(decision, "decided_at")?)?;
    let expires = parse_time(required_str(decision, "expires_at")?)?;
    for entry in entries.iter().filter(|entry| {
        entry.record["kind"] == "execution" && entry.record["approval_id"] == approval_id
    }) {
        let executed = parse_time(required_str(&entry.record, "executed_at")?)?;
        if executed < decided || executed > expires {
            return Err(
                "execution is outside the approval window (decided_at <= executed_at <= expires_at)"
                    .into(),
            );
        }
    }
    Ok(())
}

/// The first approval of `binding` that is signed, not expired and not used:
/// no execution in the approval journal and not in `named`, the ids that
/// receipts in the receipts journal name.
fn first_unused_approval(
    home: &Home,
    entries: &[JournalEntry],
    binding: &Binding,
    named: &BTreeSet<String>,
    now: OffsetDateTime,
) -> Result<Option<String>, String> {
    // A path that no longer resolves the way it did when the call was held
    // does not consume an approval. `same` is required on every checked
    // argument; an absent path check has nothing to disagree with.
    if !path_check_is_same(&binding.path_check) {
        return Ok(None);
    }
    let mut used: BTreeSet<&str> = entries
        .iter()
        .filter(|entry| entry.record["kind"] == "execution")
        .filter_map(|entry| entry.record["approval_id"].as_str())
        .collect();
    used.extend(named.iter().map(String::as_str));
    let approver = read_approver_pin(home).ok();
    for entry in entries {
        if entry.record["kind"] != "decision" || entry.record["outcome"] != "approve" {
            continue;
        }
        let id = required_str(&entry.record, "approval_id")?;
        if used.contains(id) {
            continue;
        }
        let pending_id = required_str(&entry.record, "pending_evidence_id")?;
        let retained = load_signed_receipt(home, pending_id)?;
        let mut held = binding_from_record(&entry.record)?;
        held.path_check = path_check_of(&retained);
        if held != *binding {
            continue;
        }
        let expires = parse_time(required_str(&entry.record, "expires_at")?)?;
        if now > expires {
            continue;
        }
        let Some(approver) = approver.as_ref() else {
            return Err(format!(
                "an approval is signed but approver-public-key.hex is missing; run `{}` to add the approver key",
                crate::commands::command("init", &home.root)
            ));
        };
        check_signature(&entry.record, DECISION_DOMAIN, approver)?;
        if required_str(&entry.record, "approver_key_id")? != hex::encode(approver.as_bytes()) {
            return Err("approval signature key does not match approver-public-key.hex".into());
        }
        return Ok(Some(id.to_owned()));
    }
    Ok(None)
}

/// The open pending call for `binding`, or a new one. `entries` is the
/// approval journal, read under the same lock: a pending file whose id
/// already has a decision is what a `decide` cut before it removed the file
/// leaves. That id can never be decided again, so it is not handed out;
/// its file is removed, the step `decide` did not reach.
fn reuse_or_create_pending(
    home: &Home,
    entries: &[JournalEntry],
    binding: &Binding,
    held: &Evidence,
    now: OffsetDateTime,
    ttl: Duration,
) -> Result<PendingInfo, String> {
    for pending in list_pending(home)? {
        let path = pending_path(home, &pending.approval_id);
        if !matches!(find_decision(entries, &pending.approval_id), Ok(None)) {
            fs::remove_file(&path).map_err(|e| {
                format!(
                    "approval {} is already decided but its pending file {} cannot be removed: {e}",
                    pending.approval_id,
                    path.shown()
                )
            })?;
            continue;
        }
        let text =
            fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.shown()))?;
        let value: Value = serde_json::from_str(&text)
            .map_err(|e| format!("{} is not JSON: {e}", path.shown()))?;
        let mut existing = binding_from_pending(&value)?;
        if let Ok(evidence) = load_signed_receipt(home, &pending.evidence_id) {
            existing.path_check = path_check_of(&evidence);
        }
        if existing == *binding && !pending.expiry.is_expired_at(now) {
            return pending_info(&value);
        }
    }
    let approval_id = random_id();
    let window = ApprovalWindow::from_retained(held, ttl)?;
    let value = json!({
        "schema": 1,
        "approval_id": approval_id,
        "server": binding.server,
        "tool": binding.tool,
        "arguments": binding.arguments,
        "evidence_id": held.evidence_id.to_string(),
        "created_at": window.created_at(),
        "expires_at": window.expires_at(),
    });
    let path = pending_path(home, &approval_id);
    if let Some(parent) = path.parent() {
        store::ensure_dir(parent, false)?;
    }
    let text = serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?;
    write_private(&path, &text)?;
    pending_info(&value)
}

fn append_execution(
    home: &Home,
    journal: &Path,
    entries: &[JournalEntry],
    approval_id: &str,
    binding: &Binding,
    evidence_id: &str,
    now: OffsetDateTime,
) -> Result<(), String> {
    let attester = store::attester_secret(home)?;
    let record = json!({
        "schema": 1,
        "kind": "execution",
        "approval_id": approval_id,
        "evidence_id": evidence_id,
        "server": binding.server,
        "tool": binding.tool,
        "arguments": binding.arguments,
        // Full precision. A timestamp truncated to the second can fall
        // before decided_at when both are in the same second.
        "executed_at": now.format(&Rfc3339).map_err(|error| error.to_string())?,
        "attester_key_id": public_hex(&attester),
    });
    let signed = sign_record(&record, EXECUTION_DOMAIN, &attester)?;
    append_signed(journal, entries, &signed)
}

fn append_signed(journal: &Path, entries: &[JournalEntry], record: &Value) -> Result<(), String> {
    let canonical = canonical_bytes(record)?;
    if canonical.len() > MAX_RECORD_BYTES {
        return Err(format!(
            "approval record is {} bytes; the limit is {MAX_RECORD_BYTES}",
            canonical.len()
        ));
    }
    let (seq, prev) = next_position(entries)?;
    let canonical_text = std::str::from_utf8(&canonical)
        .map_err(|_| "canonical approval record is not UTF-8".to_owned())?;
    let line = format!("{{\"seq\":{seq},\"prev\":\"{prev}\",\"record\":{canonical_text}}}\n");
    // The line we write must be the line verify parses back.
    let parsed = parse_journal_text(line.trim_end_matches('\n'))?;
    if parsed.seq != seq || parsed.prev != prev || parsed.canonical != canonical {
        return Err("approval journal line did not round-trip".into());
    }
    append_line(journal, line.as_bytes())
}

fn next_position(entries: &[JournalEntry]) -> Result<(u64, String), String> {
    let Some(last) = entries.last() else {
        return Ok((0, GENESIS.to_owned()));
    };
    let seq = last
        .seq
        .checked_add(1)
        .ok_or("approval journal sequence number overflow")?;
    let prev = hex::encode(link_bytes(last.seq, &last.prev, &last.canonical));
    Ok((seq, prev))
}

fn sign_record(unsigned: &Value, domain: &[u8], secret: &[u8; 32]) -> Result<Value, String> {
    let payload = canonical_bytes(unsigned)?;
    let signature = sign(secret, domain, &payload);
    let mut record = unsigned
        .as_object()
        .ok_or("approval record is not an object")?
        .clone();
    record.insert("signature".into(), Value::String(hex::encode(signature)));
    Ok(Value::Object(record))
}

fn sign(secret: &[u8; 32], domain: &[u8], payload: &[u8]) -> [u8; 64] {
    let key = SigningKey::from_bytes(secret);
    let mut message = Vec::with_capacity(domain.len() + payload.len());
    message.extend_from_slice(domain);
    message.extend_from_slice(payload);
    key.sign(&message).to_bytes()
}

fn check_signature(
    record: &Value,
    domain: &[u8],
    public: &VerifiedPublicKey,
) -> Result<(), String> {
    let signature = required_str(record, "signature")?;
    if !praetore_core::canonical::is_canonical_signature_hex(signature) {
        return Err("signature is not 128 lowercase hex characters".into());
    }
    let bytes = hex::decode(signature).map_err(|_| "signature is not hex")?;
    let mut unsigned = record
        .as_object()
        .ok_or("approval record is not an object")?
        .clone();
    unsigned.remove("signature");
    let payload = canonical_bytes(&Value::Object(unsigned))?;
    public
        .verify_domain_message(domain, &payload, &bytes)
        .map_err(|_| "signature is invalid".to_owned())
}

fn public_hex(secret: &[u8; 32]) -> String {
    hex::encode(SigningKey::from_bytes(secret).verifying_key().to_bytes())
}

fn binding_from_call(server: &str, params: &Value, evidence: &Evidence) -> Result<Binding, String> {
    let Some(tool) = params.get("name").and_then(Value::as_str) else {
        return Err("tool name is not a string, so the call cannot be bound to an approval".into());
    };
    if tool.is_empty() || tool.chars().any(char::is_control) {
        return Err("tool name is empty or contains a control character".into());
    }
    Ok(Binding {
        server: server.to_owned(),
        tool: tool.to_owned(),
        arguments: params.get("arguments").cloned().unwrap_or(Value::Null),
        path_check: path_check_of(evidence),
    })
}

fn path_check_of(evidence: &Evidence) -> Value {
    evidence
        .context
        .get(crate::gate::PATH_CHECK_CONTEXT_KEY)
        .cloned()
        .unwrap_or(Value::Null)
}

/// Every checked path is `same`. No path check counts as same.
fn path_check_is_same(path_check: &Value) -> bool {
    match path_check {
        Value::Null => true,
        Value::Object(entries) => entries
            .values()
            .all(|entry| entry.get("status").and_then(Value::as_str) == Some("same")),
        _ => false,
    }
}

fn binding_from_record(record: &Value) -> Result<Binding, String> {
    Ok(Binding {
        server: required_str(record, "server")?.to_owned(),
        tool: required_str(record, "tool")?.to_owned(),
        arguments: record
            .get("arguments")
            .cloned()
            .ok_or("approval record has no arguments")?,
        path_check: Value::Null,
    })
}

fn binding_from_pending(pending: &Value) -> Result<Binding, String> {
    binding_from_record(pending)
}

fn binding_matches_evidence(binding: &Binding, evidence: &Evidence) -> Result<(), String> {
    if evidence.action.target.as_deref() != Some(binding.server.as_str()) {
        return Err("server does not match the approval".into());
    }
    let params = &evidence.action.parameters;
    match params.get("tool") {
        Some(Value::String(tool)) if tool == &binding.tool => {}
        _ if params.get("tool_omitted") == Some(&Value::Bool(true)) => {
            let digest = sha256_hex(
                &serde_json::to_vec(&Value::String(binding.tool.clone()))
                    .map_err(|e| e.to_string())?,
            );
            if params.get("tool_sha256").and_then(Value::as_str) != Some(digest.as_str()) {
                return Err("tool does not match the approval".into());
            }
        }
        _ => return Err("tool does not match the approval".into()),
    }
    if params.get("arguments_omitted") == Some(&Value::Bool(true)) {
        let digest =
            sha256_hex(&serde_json::to_vec(&binding.arguments).map_err(|e| e.to_string())?);
        if params.get("arguments_sha256").and_then(Value::as_str) != Some(digest.as_str()) {
            return Err("arguments do not match the approval".into());
        }
        return Ok(());
    }
    let actual = params.get("arguments").cloned().unwrap_or(Value::Null);
    if canonical_bytes(&actual)? != canonical_bytes(&binding.arguments)? {
        return Err("arguments do not match the approval".into());
    }
    Ok(())
}

fn pending_info(value: &Value) -> Result<PendingInfo, String> {
    let approval_id = required_str(value, "approval_id")?.to_owned();
    if !valid_id(&approval_id) {
        return Err("approval id is not 64 lowercase hex characters".into());
    }
    let arguments = value
        .get("arguments")
        .cloned()
        .ok_or("pending approval has no arguments")?;
    let preview = canonical_bytes(&arguments)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_else(|| arguments.to_string());
    Ok(PendingInfo {
        approval_id,
        server: required_str(value, "server")?.to_owned(),
        tool: required_str(value, "tool")?.to_owned(),
        arguments_preview: crate::proxy::display_safe(&preview),
        expiry: Expiry::parse(required_str(value, "expires_at")?),
        evidence_id: required_str(value, "evidence_id")?.to_owned(),
    })
}

#[expect(clippy::disallowed_methods, reason = "display only")]
fn hold_message(home: &Home, pending: &PendingInfo) -> String {
    let commands = DecisionCommands::new(home, &pending.approval_id);
    let expires = pending
        .expiry
        .at()
        .map_or_else(|| pending.expiry.text().to_owned(), crate::when::expiry_now);
    let mut message = format!(
        "This tool call is waiting for local human approval and was not executed.\n\
         Approval id: {id}\n\
         Server: {server}\n\
         Tool: {tool}\n\
         Expires (UTC): {expires_utc}\n\
         Expires: {expires}\n\
         A person at this computer has to approve it in a terminal:\n\
           {approve}\n\
         To reject it:\n\
           {reject}\n\
         Evidence id: {evidence}\n",
        id = pending.approval_id,
        server = crate::proxy::display_safe(&pending.server),
        tool = crate::proxy::display_safe(&pending.tool),
        expires_utc = pending.expiry.text(),
        approve = commands.approve,
        reject = commands.reject,
        evidence = pending.evidence_id,
    );
    if !home.approver_key().is_file() || !home.approver_pin().is_file() {
        message.push_str(&format!(
            "This home has no approver key yet. Run `{}` first; it adds that key and leaves existing keys and receipts in place.\n",
            crate::commands::command("init", &home.root)
        ));
    }
    message
}

/// The `approve` and `reject` commands for one pending id, as printed by
/// `wrap`, `approvals` and the dashboard (see [`crate::commands`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionCommands {
    pub approve: String,
    pub reject: String,
}

impl DecisionCommands {
    pub fn new(home: &Home, approval_id: &str) -> Self {
        Self {
            approve: crate::commands::command(&format!("approve {approval_id}"), &home.root),
            reject: crate::commands::command(&format!("reject {approval_id}"), &home.root),
        }
    }
}

/// What `approvals` prints for an expired pending call, in place of the
/// commands: `approve` and `reject` of it sign nothing.
pub const EXPIRED_PENDING: &str = "expired: run the agent again so the call is held again";

/// What `approvals` prints for a pending file whose id is already decided,
/// in place of the commands, after the outcome.
pub const DECIDED_PENDING: &str =
    "a decide was interrupted before it removed this file; holding the call again removes it";

/// What can be done with a pending call at a given time: nothing once the
/// approval journal has a decision for it (a `decide` that stopped between
/// appending the decision and removing the pending file), nothing once it
/// expired (the rule of `decide`, [`Expiry::is_expired_at`]), and decide it
/// otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingDecision {
    Open(DecisionCommands),
    Expired,
    /// The journal's outcome for this id, `approve` or `reject`.
    Decided(String),
}

impl PendingInfo {
    fn decision(
        &self,
        home: &Home,
        entries: &[JournalEntry],
        now: OffsetDateTime,
    ) -> Result<PendingDecision, String> {
        if let Some(record) = find_decision(entries, &self.approval_id)? {
            let outcome = record["outcome"].as_str().unwrap_or("?").to_owned();
            return Ok(PendingDecision::Decided(outcome));
        }
        Ok(if self.expiry.is_expired_at(now) {
            PendingDecision::Expired
        } else {
            PendingDecision::Open(DecisionCommands::new(home, &self.approval_id))
        })
    }
}

/// Every pending file with what can be done with it at `now`, read against
/// the approval journal. An unreadable journal is an error: a pending id is
/// never offered for a decision without knowing whether it has one.
pub fn pending_decisions(
    home: &Home,
    now: OffsetDateTime,
) -> Result<Vec<(PendingInfo, PendingDecision)>, String> {
    let entries = read_journal_unlocked(home)?;
    list_pending(home)?
        .into_iter()
        .map(|item| {
            let decision = item.decision(home, &entries, now)?;
            Ok((item, decision))
        })
        .collect()
}

fn exact_keys(record: &Value, expected: &[&str]) -> Result<(), String> {
    let keys: BTreeSet<&str> = record
        .as_object()
        .ok_or("approval record is not an object")?
        .keys()
        .map(String::as_str)
        .collect();
    let expected: BTreeSet<&str> = expected.iter().copied().collect();
    if keys != expected {
        return Err("approval record fields are not the expected set".into());
    }
    Ok(())
}

fn required_str<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string field {key}"))
}

fn find_decision<'a>(
    entries: &'a [JournalEntry],
    approval_id: &str,
) -> Result<Option<&'a Value>, String> {
    let mut found = None;
    for entry in entries {
        if entry.record["kind"] == "decision" && entry.record["approval_id"] == approval_id {
            if found.is_some() {
                return Err(format!("approval {approval_id} is signed more than once"));
            }
            found = Some(&entry.record);
        }
    }
    Ok(found)
}

fn find_evidence<'a>(evidence: &'a [Evidence], id: &str) -> Result<&'a Evidence, String> {
    evidence
        .iter()
        .find(|item| item.evidence_id.to_string() == id)
        .ok_or_else(|| format!("evidence {id} is not in the receipts journal"))
}

fn mode_of(evidence: &Evidence) -> Option<&str> {
    evidence.context.get(MODE_KEY).and_then(Value::as_str)
}

fn valid_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn random_id() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn canonical_bytes(value: &Value) -> Result<Vec<u8>, String> {
    let text = serde_json::to_string(value).map_err(|e| format!("cannot serialize JSON: {e}"))?;
    praetore_core::canonical::canonicalize_json(&text).map_err(|e| e.to_string())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Where [`approval_ttl`] looks. `env` is [`ttl_env`] where the environment
/// is the person's, and `None` in `hook run`.
#[derive(Clone, Copy)]
pub struct TtlSources<'a> {
    pub home: &'a Home,
    pub env: Option<&'a OsStr>,
}

/// `PRAETORE_MCP_APPROVAL_TTL_SECONDS` of this process.
pub fn ttl_env() -> Option<OsString> {
    std::env::var_os("PRAETORE_MCP_APPROVAL_TTL_SECONDS")
}

/// How long a pending approval stays open. Every source that is set is
/// read and checked first: `PRAETORE_MCP_APPROVAL_TTL_SECONDS`,
/// `approval_ttl_seconds` in `DIR/config.toml` and the file
/// `DIR/approvals/ttl-seconds`. A value out of 1..=86400, not a number or
/// unreadable in any of them is an error that names its source, even when
/// a source of higher priority is valid. Then the first set source in that
/// order is used, or 600. `wrap` calls this before it starts, so a bad
/// value stops it at startup; the config value also reaches `wrap` when
/// the MCP client passes it a filtered environment.
pub fn approval_ttl(sources: TtlSources<'_>) -> Result<Duration, String> {
    let TtlSources { home, env } = sources;
    let env = match env {
        Some(raw) => {
            let raw = raw
                .to_str()
                .ok_or("PRAETORE_MCP_APPROVAL_TTL_SECONDS is not UTF-8")?;
            Some(parse_ttl(raw, "PRAETORE_MCP_APPROVAL_TTL_SECONDS")?)
        }
        None => None,
    };
    let config = match crate::config::approval_ttl_seconds(home)? {
        Some(raw) => Some(parse_ttl(&raw, "config.toml approval_ttl_seconds")?),
        None => None,
    };
    let file = match read_ttl_file(home)? {
        Some(raw) => Some(parse_ttl(raw.trim(), "approvals/ttl-seconds")?),
        None => None,
    };
    Ok(Duration::seconds(
        env.or(config).or(file).unwrap_or(DEFAULT_TTL_SECONDS),
    ))
}

fn parse_ttl(raw: &str, source: &str) -> Result<i64, String> {
    let seconds: i64 = raw
        .parse()
        .map_err(|_| format!("{source} {raw:?} is not an integer number of seconds"))?;
    if !(1..=MAX_TTL_SECONDS).contains(&seconds) {
        return Err(format!(
            "{source} must be from 1 to {MAX_TTL_SECONDS} seconds, got {seconds}"
        ));
    }
    Ok(seconds)
}

fn read_ttl_file(home: &Home) -> Result<Option<String>, String> {
    let path = approvals_dir(home).join("ttl-seconds");
    match fs::read_to_string(&path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("cannot read {}: {error}", path.shown())),
    }
}

fn now_utc() -> Result<OffsetDateTime, String> {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .map_err(|e| e.to_string())
}

fn parse_time(value: &str) -> Result<OffsetDateTime, String> {
    OffsetDateTime::parse(value, &Rfc3339).map_err(|_| format!("time {value:?} is not RFC 3339"))
}

fn read_approver_pin(home: &Home) -> Result<VerifiedPublicKey, String> {
    store::read_attester_pin(&home.approver_pin())
}

struct ApprovalLock {
    _file: fs::File,
}

fn with_lock<T>(home: &Home, body: impl FnOnce(&Path) -> Result<T, String>) -> Result<T, String> {
    store::ensure_dir(&approvals_dir(home), false)?;
    let _lock = ApprovalLock::acquire(home)?;
    body(&journal_path(home))
}

impl ApprovalLock {
    fn acquire(home: &Home) -> Result<Self, String> {
        let path = approvals_dir(home).join(".lock");
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            options.custom_flags(crate::journal::nofollow_flag());
        }
        let file = options
            .open(&path)
            .map_err(|e| format!("cannot open {}: {e}", path.shown()))?;
        crate::journal::lock_exclusive(&file, &path, crate::journal::LOCK_TIMEOUT)?;
        Ok(Self { _file: file })
    }
}

fn read_journal(home: &Home, path: &Path) -> Result<Vec<JournalEntry>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text =
        fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.shown()))?;
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        entries.push(
            parse_journal_text(line).map_err(|e| format!("{}:{}: {e}", path.shown(), index + 1))?,
        );
    }
    let mut expected_seq = 0u64;
    let mut expected_prev = GENESIS.to_owned();
    for entry in &entries {
        if entry.seq != expected_seq || entry.prev != expected_prev {
            return Err(format!(
                "{}: approval journal seq {} does not follow the previous record; run `{}`",
                path.shown(),
                entry.seq,
                crate::commands::command("verify", &home.root)
            ));
        }
        expected_prev = hex::encode(link_bytes(entry.seq, &entry.prev, &entry.canonical));
        expected_seq = expected_seq.saturating_add(1);
    }
    Ok(entries)
}

fn read_journal_unlocked(home: &Home) -> Result<Vec<JournalEntry>, String> {
    let path = journal_path(home);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text =
        fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.shown()))?;
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        match parse_journal_text(line) {
            Ok(entry) => entries.push(entry),
            Err(error) => {
                return Err(format!("{}:{}: {error}", path.shown(), index + 1));
            }
        }
    }
    Ok(entries)
}

fn parse_journal_text(text: &str) -> Result<JournalEntry, String> {
    let value = praetore_core::canonical::parse_json_rejecting_duplicates(text)
        .map_err(|e| format!("not JSON: {e}"))?;
    let object = value
        .as_object()
        .ok_or("approval journal line is not an object")?;
    if object.len() != 3
        || !object.contains_key("seq")
        || !object.contains_key("prev")
        || !object.contains_key("record")
    {
        return Err("approval journal line must contain only seq, prev and record".into());
    }
    let seq = object["seq"].as_u64().ok_or("seq is not an integer")?;
    let prev = object["prev"]
        .as_str()
        .filter(|prev| {
            prev.len() == 64 && prev.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
        .ok_or("prev is not 64 lowercase hex characters")?
        .to_owned();
    let canonical = canonical_bytes(&object["record"])?;
    let canonical_text = std::str::from_utf8(&canonical)
        .map_err(|_| "canonical approval record is not UTF-8".to_owned())?;
    let expected = format!("{{\"seq\":{seq},\"prev\":\"{prev}\",\"record\":{canonical_text}}}");
    if text != expected {
        return Err("approval journal line is not in canonical form".into());
    }
    Ok(JournalEntry {
        seq,
        prev,
        record: object["record"].clone(),
        canonical,
    })
}

fn link_bytes(seq: u64, prev: &str, canonical: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(JOURNAL_DOMAIN);
    hasher.update(seq.to_be_bytes());
    hasher.update(prev.as_bytes());
    hasher.update(canonical);
    hasher.finalize().into()
}

fn append_line(path: &Path, bytes: &[u8]) -> Result<(), String> {
    crate::journal_io::append_journal_file(path, bytes)
        .map_err(|e| format!("cannot append to {}: {e}", path.shown()))
}

fn write_private(path: &Path, contents: &str) -> Result<(), String> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.shown()))?;
    file.write_all(contents.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", path.shown()))?;
    if let Some(dir) = path.parent() {
        crate::fsutil::sync_dir(dir).map_err(|e| format!("cannot sync {}: {e}", dir.shown()))?;
    }
    Ok(())
}

fn approvals_dir(home: &Home) -> PathBuf {
    home.root.join("approvals")
}

fn pending_dir(home: &Home) -> PathBuf {
    approvals_dir(home).join("pending")
}

fn pending_path(home: &Home, approval_id: &str) -> PathBuf {
    pending_dir(home).join(format!("{approval_id}.json"))
}

fn journal_path(home: &Home) -> PathBuf {
    approvals_dir(home).join("journal.jsonl")
}

/// One signed decision, so `verify` has a real approval journal to keep.
#[cfg(test)]
pub(crate) fn seed_one_decision(home: &Home) -> PathBuf {
    use crate::gate::{Evaluator, Gate, Mode};
    use praetore_core::{PolicyCondition, PolicyEffect, PolicyRule};

    let mut policy = store::default_policy();
    policy.rules.push(
        PolicyRule::new(
            "approve-echo",
            store::ACTION_TYPE,
            PolicyEffect::RequireApproval,
        )
        .with_capability(store::CAPABILITY)
        .with_parameter_condition(PolicyCondition::exact("tool", json!("echo"))),
    );
    fs::write(home.policy(), serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
    let mut gate = Gate::load(home, Mode::Enforce).unwrap();
    let verdict = Evaluator::evaluate(
        &mut gate,
        "fake",
        &json!({"name": "echo", "arguments": {"n": 1}}),
    )
    .unwrap();
    assert!(
        verdict.journaled.is_ok(),
        "receipt was not stored: {:?}",
        verdict.journaled
    );
    assert_eq!(verdict.outcome, DecisionOutcome::RequireApproval);
    let pending = list_pending(home).unwrap();
    assert_eq!(pending.len(), 1, "{pending:?}");
    decide(home, &pending[0].approval_id, HumanOutcome::Approve, None).unwrap();
    let path = journal_path(home);
    assert!(fs::metadata(&path).unwrap().len() > 0);
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A writer that stores 180 bytes of a 401-byte line and then stops.
    /// The approval file stays at its previous length and `verify` still passes.
    #[test]
    fn approval_journal_short_write_keeps_previous_length() {
        fail_approval_append(
            crate::journal_io::FaultMode::Short,
            std::io::ErrorKind::StorageFull,
        );
    }

    /// Same prefix, then `FileTooLarge` (EFBIG) after the file has grown.
    #[test]
    fn approval_journal_file_too_large_keeps_previous_length() {
        fail_approval_append(
            crate::journal_io::FaultMode::FileTooLarge,
            std::io::ErrorKind::FileTooLarge,
        );
    }

    fn fail_approval_append(mode: crate::journal_io::FaultMode, kind: std::io::ErrorKind) {
        let (_temp, home) = crate::journal_io::temp_home();
        let path = seed_one_decision(&home);
        let original = fs::read(&path).unwrap();
        assert!(original.ends_with(b"\n"));
        let report = crate::receipts::verify_journal(&home, None).unwrap();
        assert!(
            report.failures.is_empty(),
            "seed verify: {:?}",
            report.failures
        );
        let mut writer =
            crate::journal_io::FaultyFile::open(&path, crate::journal_io::PROBE_ROOM, mode)
                .unwrap();
        let error =
            crate::journal_io::commit_journal_line(&mut writer, &crate::journal_io::line_of_401())
                .unwrap_err();
        crate::journal_io::assert_journal_intact(&home, &path, &original, &writer, &error, kind);
        assert_eq!(report.approval_decisions, 1, "{report:?}");
    }

    #[test]
    fn spec_defines_consumed_approval_path_check_equals_held() {
        let spec = include_str!("../../../docs/formal/ApprovalPath.tla");
        let cfg = include_str!("../../../docs/formal/ApprovalPath.cfg");
        assert!(spec.contains("ConsumedApprovalPathCheckEqualsHeld =="));
        assert!(cfg.contains("ConsumedApprovalPathCheckEqualsHeld"));
    }

    /// The approval is consumed when the path still resolves to itself.
    #[cfg(unix)]
    #[test]
    fn an_unchanged_path_still_consumes_the_approval() {
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("work");
        fs::create_dir(&work).unwrap();
        fs::write(work.join("a"), b"x").unwrap();
        let work = fs::canonicalize(&work).unwrap();
        let (_temp, home) = approve_path_call(&work);
        let mut gate = crate::gate::Gate::load(&home, crate::gate::Mode::Enforce).unwrap();
        let verdict = crate::gate::Evaluator::evaluate(
            &mut gate,
            "fake",
            &json!({"name": "echo", "arguments": {"path": work.join("a").to_str().unwrap()}}),
        )
        .unwrap();
        assert_eq!(verdict.outcome, DecisionOutcome::RequireApproval);
        assert!(verdict.consumed_approval.is_some(), "{verdict:?}");
        assert!(verdict.hold_message.is_none());
        assert_eq!(execution_count(&home), 1);
    }

    /// Replacing the directory with a symlink must not consume the approval.
    #[cfg(unix)]
    #[test]
    fn a_symlink_in_place_of_the_held_directory_does_not_consume_the_approval() {
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("work");
        fs::create_dir(&work).unwrap();
        fs::write(work.join("a"), b"x").unwrap();
        let work = fs::canonicalize(&work).unwrap();
        let (_temp, home) = approve_path_call(&work);
        let moved = work.with_file_name("work.real");
        fs::rename(&work, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &work).unwrap();
        let mut gate = crate::gate::Gate::load(&home, crate::gate::Mode::Enforce).unwrap();
        let verdict = crate::gate::Evaluator::evaluate(
            &mut gate,
            "fake",
            &json!({"name": "echo", "arguments": {"path": work.join("a").to_str().unwrap()}}),
        )
        .unwrap();
        assert_eq!(verdict.outcome, DecisionOutcome::RequireApproval);
        assert!(
            verdict.consumed_approval.is_none(),
            "forwarded: {verdict:?}"
        );
        assert!(verdict.hold_message.is_some(), "{verdict:?}");
        assert_eq!(execution_count(&home), 0);
    }

    #[cfg(unix)]
    fn approve_path_call(work: &std::path::Path) -> (tempfile::TempDir, Home) {
        use crate::gate::{Evaluator, Gate, Mode};
        use praetore_core::{PolicyCondition, PolicyEffect, PolicyRule};
        let (temp, home) = crate::journal_io::temp_home();
        let mut policy = store::default_policy();
        policy.rules.push(
            PolicyRule::new(
                "approve-path",
                store::ACTION_TYPE,
                PolicyEffect::RequireApproval,
            )
            .with_capability(store::CAPABILITY)
            .with_parameter_condition(PolicyCondition::exact("tool", json!("echo")))
            .with_parameter_condition(PolicyCondition::path_prefix(
                "arguments.path",
                work.to_str().unwrap(),
            )),
        );
        fs::write(home.policy(), serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
        let mut gate = Gate::load(&home, Mode::Enforce).unwrap();
        let verdict = Evaluator::evaluate(
            &mut gate,
            "fake",
            &json!({"name": "echo", "arguments": {"path": work.join("a").to_str().unwrap()}}),
        )
        .unwrap();
        assert_eq!(verdict.outcome, DecisionOutcome::RequireApproval);
        assert!(verdict.hold_message.is_some(), "{verdict:?}");
        assert!(verdict.consumed_approval.is_none());
        let pending = list_pending(&home).unwrap();
        assert_eq!(pending.len(), 1, "{pending:?}");
        decide(&home, &pending[0].approval_id, HumanOutcome::Approve, None).unwrap();
        assert_eq!(execution_count(&home), 0);
        (temp, home)
    }

    #[cfg(unix)]
    fn execution_count(home: &Home) -> usize {
        let path = journal_path(home);
        if !path.exists() {
            return 0;
        }
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|line| line.contains("\"kind\":\"execution\""))
            .count()
    }

    #[test]
    fn spec_defines_decision_window_within_signed_hold_plus_ttl() {
        let spec = include_str!("../../../docs/formal/ApprovalWindow.tla");
        let cfg = include_str!("../../../docs/formal/ApprovalWindow.cfg");
        assert!(
            spec.contains("DecisionWindowWithinSignedHoldPlusTtl =="),
            "the spec no longer defines DecisionWindowWithinSignedHoldPlusTtl =="
        );
        assert!(
            spec.contains("whole_second(held_timestamp)"),
            "the spec no longer truncates a 0.3.6 hold to a whole second"
        );
        assert!(
            spec.contains("MaxTtl * Second"),
            "the spec no longer bounds the window by MaxTtl"
        );
        assert!(cfg.contains("DecisionWindowWithinSignedHoldPlusTtl"));
    }

    /// A pending file edited to 2099 is not signed. `decide` takes the
    /// window from the retained receipt and the TTL.
    #[test]
    fn decide_refuses_a_pending_file_edited_to_2099() {
        let (_temp, home) = crate::journal_io::temp_home();
        let id = hold_echo(&home);
        let path = pending_path(&home, &id);
        let mut pending: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        pending["created_at"] = json!("2099-01-01T00:00:00Z");
        pending["expires_at"] = json!("2099-01-02T00:00:00Z");
        fs::write(&path, serde_json::to_vec_pretty(&pending).unwrap()).unwrap();
        for outcome in [HumanOutcome::Approve, HumanOutcome::Reject] {
            let error = decide(&home, &id, outcome, None).unwrap_err();
            assert!(
                error.contains("does not match the retained receipt")
                    && error.contains("nothing was signed"),
                "{outcome:?}: {error}"
            );
        }
        assert!(!journal_path(&home).exists(), "a decision was signed");
        assert!(path.is_file(), "the pending file is kept");
    }

    /// A signed decision whose window is longer than a day fails `verify`
    /// with exit 1. The fixture is signed here, not by the approve command.
    #[test]
    fn verify_rejects_a_signed_window_longer_than_a_day() {
        let (_temp, home) = crate::journal_io::temp_home();
        let id = hold_echo(&home);
        let pending: Value =
            serde_json::from_str(&fs::read_to_string(pending_path(&home, &id)).unwrap()).unwrap();
        let evidence = held_receipt(&home);
        let created = evidence.decided_at.clone().unwrap();
        let created_at = parse_time(&created).unwrap();
        let expires = (created_at + Duration::seconds(MAX_TTL_SECONDS + 1))
            .format(&Rfc3339)
            .unwrap();
        let approver = store::approver_secret(&home).unwrap();
        let record = json!({
            "schema": 1,
            "kind": "decision",
            "approval_id": id,
            "approver_key_id": public_hex(&approver),
            "outcome": "approve",
            "server": pending["server"],
            "tool": pending["tool"],
            "arguments": pending["arguments"],
            "pending_evidence_id": pending["evidence_id"],
            "created_at": created,
            "expires_at": expires,
            "decided_at": created,
        });
        let signed = sign_record(&record, DECISION_DOMAIN, &approver).unwrap();
        with_lock(&home, |journal| append_signed(journal, &[], &signed)).unwrap();

        let (code, stdout, stderr) = run_verify(&home);
        assert_eq!(code, Some(1), "{stdout}\n{stderr}");
        assert!(stdout.contains("maximum is 86400"), "{stdout}\n{stderr}");
    }

    fn sign_decision(home: &Home, id: &str, created: &str, expires: &str) {
        let pending: Value =
            serde_json::from_str(&fs::read_to_string(pending_path(home, id)).unwrap()).unwrap();
        let approver = store::approver_secret(home).unwrap();
        let record = json!({
            "schema": 1,
            "kind": "decision",
            "approval_id": id,
            "approver_key_id": public_hex(&approver),
            "outcome": "approve",
            "server": pending["server"],
            "tool": pending["tool"],
            "arguments": pending["arguments"],
            "pending_evidence_id": pending["evidence_id"],
            "created_at": created,
            "expires_at": expires,
            "decided_at": created,
        });
        let signed = sign_record(&record, DECISION_DOMAIN, &approver).unwrap();
        with_lock(home, |journal| append_signed(journal, &[], &signed)).unwrap();
    }

    fn run_verify(home: &Home) -> (Option<i32>, String, String) {
        use crate::shown::Show;
        let bin = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/debug/praetore-mcp");
        assert!(
            bin.is_file(),
            "build praetore-mcp before this test ({})",
            bin.shown()
        );
        let out = std::process::Command::new(&bin)
            .args(["verify", "--dir", home.root.to_str().unwrap()])
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// A signed `created_at` in 2099 is not the receipt timestamp, even at
    /// whole-second precision. The span itself is within the TTL cap.
    /// `verify` exits 1.
    #[test]
    fn verify_rejects_a_created_at_in_2099() {
        let (_temp, home) = crate::journal_io::temp_home();
        let id = hold_echo(&home);
        sign_decision(&home, &id, "2099-01-01T00:00:00Z", "2099-01-01T00:10:00Z");
        let (code, stdout, stderr) = run_verify(&home);
        assert_eq!(code, Some(1), "{stdout}\n{stderr}");
        assert!(
            stdout.contains("does not match the signed timestamp"),
            "{stdout}\n{stderr}"
        );
    }

    /// Same UTC second as the receipt, but a different fraction. That is not
    /// an exact new decision and not the 0.3.6 whole-second form.
    #[test]
    fn verify_rejects_a_different_fraction_in_the_receipt_second() {
        let (_temp, home) = crate::journal_io::temp_home();
        let id = hold_echo(&home);
        let receipt = held_receipt(&home).decided_at.unwrap();
        let created_at = parse_time(&receipt).unwrap();
        let other = created_at
            .replace_nanosecond(if created_at.nanosecond() == 500_000_000 {
                100_000_000
            } else {
                500_000_000
            })
            .unwrap()
            .format(&Rfc3339)
            .unwrap();
        assert_ne!(other, receipt);
        let expires = (parse_time(&other).unwrap() + Duration::seconds(600))
            .format(&Rfc3339)
            .unwrap();
        sign_decision(&home, &id, &other, &expires);
        let (code, stdout, stderr) = run_verify(&home);
        assert_eq!(code, Some(1), "{stdout}\n{stderr}");
        assert!(
            stdout.contains("does not match the signed timestamp"),
            "{stdout}\n{stderr}"
        );
        assert!(
            !stdout.contains("maximum is 86400"),
            "the TTL cap is not what failed:\n{stdout}"
        );
    }

    fn hold_echo(home: &Home) -> String {
        use crate::gate::{Evaluator, Gate, Mode};
        use praetore_core::{PolicyCondition, PolicyEffect, PolicyRule};
        let mut policy = store::default_policy();
        policy.rules.push(
            PolicyRule::new(
                "approve-echo",
                store::ACTION_TYPE,
                PolicyEffect::RequireApproval,
            )
            .with_capability(store::CAPABILITY)
            .with_parameter_condition(PolicyCondition::exact("tool", json!("echo"))),
        );
        fs::write(home.policy(), serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
        let mut gate = Gate::load(home, Mode::Enforce).unwrap();
        let verdict = Evaluator::evaluate(
            &mut gate,
            "fake",
            &json!({"name": "echo", "arguments": {"n": 1}}),
        )
        .unwrap();
        assert_eq!(verdict.outcome, DecisionOutcome::RequireApproval);
        let pending = list_pending(home).unwrap();
        assert_eq!(pending.len(), 1, "{pending:?}");
        pending[0].approval_id.clone()
    }

    fn held_receipt(home: &Home) -> Evidence {
        let lines = crate::receipts::read_journal(home).unwrap();
        assert_eq!(lines.len(), 1, "{}", lines.len());
        crate::journal::parse_line(&lines[0].text).unwrap().evidence
    }
}
