use praetore_core::approval_delegation::DelegationConfig;
use praetore_core::display::Show;
use praetore_core::{
    PraetoreError,
    authority::Authority,
    engine::TrustedAuthorityIssuer,
    evidence::Evidence,
    identity::{AgentIdentity, VerifiedPublicKey},
    journal_chain::{
        ChainLink, ExpectedDatabaseHead, JournalKind, MAX_CHAIN_BYTES, verify_journal_range,
        verify_journal_receipts, verify_journal_report,
    },
    policy::{Policy, RecordedPolicy},
    safety_ingest::{
        MAX_SAFETY_CHAIN_BYTES, SourcePins, verify_safety_chain, verify_safety_chain_range,
    },
    safety_namespace::SafetyNamespaceManifest,
};
use praetore_receipt::outcomes::{
    KeyPin, MAX_OUTCOME_PINS, MAX_OUTCOMES_BYTES, OutcomeDelegation, OutcomeKeys, verify_outcomes,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashSet},
    env, fs,
    io::Read,
    path::{Path, PathBuf},
    process,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const MAX_INPUT_BYTES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Json,
    Text,
}

#[derive(Debug, Serialize)]
struct Summary {
    ok: bool,
    command: &'static str,
    code: &'static str,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    details: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug)]
struct CliError {
    code: &'static str,
}

impl CliError {
    fn usage() -> Self {
        Self { code: "USAGE" }
    }

    fn from_core(error: PraetoreError) -> Self {
        Self { code: error.code() }
    }
}

#[derive(Debug)]
enum Command {
    Evidence {
        evidence: PathBuf,
        attester_pin: PathBuf,
        issuer_pins: Option<PathBuf>,
        require_intent: bool,
        require_decision_time: bool,
        policy: Option<PathBuf>,
    },
    Journal {
        journal: PathBuf,
        /// One or more pins (repeated `--attester-pin`): the retired and the
        /// current attester key across a rotation.
        attester_pins: Vec<PathBuf>,
        expected_head: Option<String>,
        policy: Option<PathBuf>,
        database_journal: Option<PathBuf>,
        expected_database_head: Option<String>,
        /// Fail with JOURNAL_NOT_ANCHORED unless --expected-head was given.
        require_anchored: bool,
        /// The file is one range of a tenant chain: its first line is the
        /// anchor receipt.
        range: bool,
        expected_anchor: Option<String>,
    },
    PolicyDigest {
        policy: PathBuf,
    },
    /// P-002 D3.1: a tenant's approval and execution records, checked
    /// against its journal chain.
    Outcomes {
        outcomes: PathBuf,
        journal: PathBuf,
        attester_pins: Vec<PathBuf>,
        execution_pins: Vec<PathBuf>,
        approver_pins: Vec<PathBuf>,
        /// Delegated decisions: root pins, the delegation document and the
        /// policy, all three or none.
        delegation: Option<DelegationArgs>,
        expected_head: Option<String>,
        /// Fail with JOURNAL_NOT_ANCHORED unless --expected-head was given.
        require_anchored: bool,
    },
    Receipt {
        receipt: PathBuf,
        execution_pin: PathBuf,
        key_id: String,
        evidence_attester_pin: PathBuf,
        /// Fail with RECEIPT_NOT_FINAL unless the signed state is final.
        require_final: bool,
    },
    Authority {
        authority: PathBuf,
        agent: Option<PathBuf>,
        issuer_pins: PathBuf,
        now: Option<String>,
    },
    SafetyManifest {
        manifest: PathBuf,
        pin: PathBuf,
        policy: Option<PathBuf>,
        other_pins: Vec<PathBuf>,
    },
    /// G1: one exported safety chain.
    SafetyJournal {
        journal: PathBuf,
        ingest_pins: Vec<PathBuf>,
        source_pins: Option<PathBuf>,
        expected_head: Option<String>,
        /// The file is one range: its first line is the anchor record.
        range: bool,
        expected_anchor: Option<String>,
        /// Fail with SAFETY_JOURNAL_NOT_ANCHORED unless --expected-head was
        /// given (and, for a range, SAFETY_RANGE_NOT_ANCHORED unless
        /// --expected-anchor was given).
        require_anchored: bool,
    },
}

fn main() {
    let result = env::args().skip(1).collect::<Vec<_>>();
    if matches!(result.as_slice(), [flag] if flag == "--help" || flag == "-h") {
        println!(
            "Usage:\n  praetore-verify evidence --evidence PATH --attester-pin HEX_FILE [--issuer-pins JSONL] [--require-intent] [--require-decision-time] [--policy PATH] [--strict] [--format json|text]\n  praetore-verify journal --journal JSONL --attester-pin HEX_FILE [--attester-pin HEX_FILE ...] [--expected-head HEX] [--policy PATH] [--database-journal JSONL | --expected-database-head HEX | --range [--expected-anchor HEX]] [--require-anchored] [--format json|text]\n  praetore-verify policy-digest --policy PATH [--format json|text]\n  praetore-verify receipt --receipt PATH --execution-pin HEX_FILE --key-id ID --evidence-attester-pin HEX_FILE [--require-final] [--format json|text]\n  praetore-verify outcomes --outcomes JSONL --journal JSONL --attester-pin HEX_FILE [--attester-pin HEX_FILE ...] [--execution-pin PIN_JSON ...] [--approver-pin PIN_JSON ...] [--delegation-root-pin PIN_JSON ... --delegations JSON --policy PATH] [--expected-head HEX] [--require-anchored] [--format json|text]\n  praetore-verify authority --authority PATH --issuer-pins JSONL [--agent PATH] [--now RFC3339] [--format json|text]\n  praetore-verify safety-manifest --manifest PATH --pin HEX_FILE [--policy PATH] [--other-pin HEX_FILE]... [--format json|text]\n  praetore-verify safety-journal --journal JSONL --ingest-pin HEX_FILE [--ingest-pin HEX_FILE ...] [--source-pins JSONL] [--expected-head HEX] [--range [--expected-anchor HEX]] [--require-anchored] [--format json|text]\n\nThe evidence command verifies a historical receipt's integrity and attester signature; with --policy it also requires the receipt to record that policy's digest (receipts without a digest fail). A --policy document may be policy format 1 (the earlier format, without action classes) or format 2; it is only digested and compared, never evaluated. With --issuer-pins it checks the embedded authority (issuer pin, signature, subject binding, not-before and expiry) at the receipt's signed decision time (decided_at, HighAssurance receipts) and reports it as authority_checked_at; receipts that record no decision time are checked at the verifier's current time (authority_checked_at_source=verifier_clock); with --require-decision-time such receipts fail with DECISION_TIME_MISSING instead. This shows the authority was valid when the decision was recorded, not that it is valid now, and the decision time is only as trustworthy as the attester key that signed it: the issuer pin is also checked at decided_at, and the attester pin has no validity window. authority_verified is always reported: false when no --issuer-pins were given (the embedded authority was then not checked). --strict runs every check of this command: it requires --issuer-pins and --policy (USAGE otherwise) and implies --require-intent and --require-decision-time. A receipt that is not HighAssurance does not record the engine mode that produced it, so no flag can show it. The receipt command reports final=false, with non_final_reason, for a receipt whose state can still change: awaiting_approval (schema v5: the receipt returned while an approval is pending; it stays so even after the request was approved and executed), awaiting_approval_or_legacy (requires_approval, not_dispatched and no signed not_dispatched_reason: a pending receipt written before schema v5, or one written before signed closing reasons existed) and outcome_unknown; --require-final then fails with RECEIPT_NOT_FINAL. Verifiers up to 0.3.3 reject schema v5 receipts and the reason approved_claim_expired (RECEIPT_INVALID). The outcomes command verifies a tenant's approval and execution records (one JSONL file, such as approvals.jsonl in the console's compliance package) against its journal chain, which it verifies first like the journal command: every human decision (approve or reject) against the challenge derived from the journal receipt of its request and an --approver-pin, every approval-expiration receipt and every execution receipt (schema v1 to v5) against an --execution-pin, the evidence embedded in each execution receipt against the journal's receipt, and that the records of one request agree (a dispatched held request was approved, approval_rejected has a reject decision). It reports how many records of each kind there are and, for every request the policy held for approval, its outcome: pending (no record yet; the window may also have closed without the gateway recording it), rejected, expired, approved_pending_dispatch, approved_executed, approved_failed, approved_outcome_unknown, approved_not_dispatched or not_dispatched. A delegated decision (schema version 2) is checked only with --delegation-root-pin (repeatable, one per tenant), --delegations (the gateway's delegation document) and --policy (format 2; its digest must be the challenge's policy_digest, and root_may_approve is read from it): its chain must verify from the tenant's pinned root to the key that signed it, with every delegation valid from the evidence's decided_at to the challenge's expires_at; a revocation effective at or before expires_at fails it with DELEGATION_REVOKED. Without those flags a delegated decision fails with DELEGATION_UNVERIFIED. details.delegated_decisions lists each with its delegation chain and root_approved. Pins that verified no record are listed by position. An approver or delegation-root pin whose key is also an execution pin or an attester pin is refused (OUTCOME_PIN_SAME_KEY): a gateway key cannot stand in for a human. Without --expected-head the journal, and so the outcomes, are not anchored: the command reports the head_not_anchored warning and, with --require-anchored, fails with JOURNAL_NOT_ANCHORED (exit 1) after everything verifies, as the journal command does. It shows what the gateway recorded, not that the action had an effect, and it does not show that no other request or record exists. The journal command verifies a hash-linked JSONL export (see docs/proposals/journal-chain-jsonl.md) and every receipt's signature; with --expected-head it also requires the final link to equal that value. Without --expected-head a truncated or re-linked chain also verifies: the command then reports the head_not_anchored warning (on stderr and in details.warnings), and with --require-anchored it fails with JOURNAL_NOT_ANCHORED (exit 1) after the chain verifies. --require-anchored is opt-in: without it and without --expected-head the exit code is 0, so exit 0 alone does not show that the chain is anchored; a script that checks only the exit code must pass --expected-head or --require-anchored. (praetore-mcp verify reports the same state as UNANCHORED, exit 3.) Every receipt of a tenant chain must name the same tenant in its signed authority, reported as tenant_id (null when the receipts name none); a receipt for another tenant fails with JOURNAL_TENANT_MISMATCH. A database journal (storage records, from `praetore journal-export --database`) is verified the same way; with --database-journal (verified too) or --expected-database-head, a tenant journal must reference that database head, reported as database_head_consistent; database_head_anchored is true only with --expected-database-head, because the head of a --database-journal file is not anchored by that file. --attester-pin may be repeated (up to 16 keys) for a chain that spans an attester key rotation: each entry must be signed by the pinned key its key id names, so pin the retired key as well as the current one. --policy applies to receipts; with a database journal it fails with INVALID_REQUEST. With --range the file is one range of a tenant chain from `praetore journal-export --tenant --from-seq N`: its first line is the anchor (the receipt before the range), whose signature is checked and whose link is the starting point, not counted; --expected-anchor requires that link to equal the head of the previous range; without it the anchor's seq and prev are only what the file says, so range_start is null and the command reports the anchor_not_checked warning, and --require-anchored then fails with JOURNAL_RANGE_NOT_ANCHORED (exit 1) even when --expected-head was given. --from-seq counts receipts only: in a database without storage records the last range's head equals the head of the whole-chain export, but in a database with storage records the whole-chain export starts with a database_head line at seq 0 and ranges do not, so the head of a range and the head of the whole-chain export are not interchangeable. A range has no database reference, and an evidence_id repeated from an earlier range is not detected. It does not establish current authorization, freshness, replay state, or permission to execute an action. The safety-manifest command verifies a safety namespace manifest (from `praetore policy safety-manifest`) against the pinned namespace key; with --policy (format 2) it also requires the manifest to match that policy exactly (id, version, digest and the list of Safety names); each --other-pin (repeatable, alias --attester-pin) names the public key of another role (the attester or an issuer), and a namespace pin equal to any of them is refused (SAFETY_MANIFEST_SAME_KEY). The manifest file must be its canonical JSON followed by one newline. It shows namespace agreement at that policy digest; it authorizes nothing. The safety-journal command verifies one exported chain of post-hoc safety records (from `praetore journal-export --safety`, see docs/proposals/safety-ingestion-jsonl.md): every record's hash and signature against the pinned ingestion key(s), the hash chain (chain_seq, prev_record_hash), source_seq continuity (every gap covered by a signed loss record), the consistency of duplicate, conflict and late records, and with --source-pins every event's signature against its source key; with --expected-head the last record_hash must equal that value. It reports the count of each status. It shows what the ingester recorded, after the fact and by the source's clock; it does not show that an action ran or that nothing else ran, and without --expected-head a truncated chain still verifies (it then reports the head_not_anchored warning, on stderr and in details.warnings; with --require-anchored it fails with SAFETY_JOURNAL_NOT_ANCHORED, exit 1, after the chain verifies). With --range the file is one range from `praetore journal-export --safety --from-seq N`: its first line is the anchor (the record before the range), checked and used as the starting point but not counted; --expected-anchor requires its record_hash to equal the head of the previous range; without it range_start is null, the command reports the anchor_not_checked warning and --require-anchored fails with SAFETY_RANGE_NOT_ANCHORED; duplicate, conflict and late records whose earlier record lies before the range are counted as unchecked_references.\n\nAttester and namespace pin files contain a lowercase 32-byte Ed25519 public-key hex value. Execution and approver pin files (outcomes) contain one JSON document {{\"schema_version\":1,\"key_id\":\"...\",\"public_key_hex\":\"<64 lowercase hex>\"}}, the format of the approver-pin.json that praetore init writes. Issuer pin files contain one compact exported pin JSON document per line."
        );
        return;
    }
    let (summary, format) = match parse_command(&result) {
        Ok((command, format)) => match execute(command, OffsetDateTime::now_utc()) {
            Ok(summary) => (summary, format),
            Err(error) => (
                Summary {
                    ok: false,
                    command: command_name(&result),
                    code: error.code,
                    details: BTreeMap::new(),
                },
                format,
            ),
        },
        Err(error) => (
            Summary {
                ok: false,
                command: command_name(&result),
                code: error.code,
                details: BTreeMap::new(),
            },
            requested_format(&result).unwrap_or(OutputFormat::Text),
        ),
    };

    match format {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string(&summary).unwrap_or_else(|_| {
                    r#"{"ok":false,"command":"unknown","code":"INTERNAL"}"#.into()
                })
            );
        }
        OutputFormat::Text => {
            print!(
                "{} {} {}",
                if summary.ok { "OK" } else { "ERROR" },
                summary.command,
                summary.code
            );
            // The authority time source comes first so a reader cannot miss
            // whether the check used the receipt's signed decision time or
            // the verifier's clock.
            let source = summary.details.get("authority_checked_at_source");
            // Text is for people: values are JSON-encoded, then characters
            // that render invisibly or reorder text (zero-width, bidi,
            // control) are written as `\u{XXXX}` so an action type or tool
            // name cannot pass for another. JSON output stays exact.
            let text = |value: &serde_json::Value| {
                praetore_core::display::escape_invisible(
                    &serde_json::to_string(value).unwrap_or_else(|_| "null".into()),
                )
            };
            if let Some(source) = source {
                print!(" authority_checked_at_source={}", text(source));
            }
            for (key, value) in &summary.details {
                if source.is_some() && key == "authority_checked_at_source" {
                    continue;
                }
                print!(" {key}={}", text(value));
            }
            println!();
        }
    }

    if !summary.ok {
        process::exit(1);
    }
}

/// `outcomes --delegation-root-pin ... --delegations FILE --policy PATH`.
#[derive(Debug)]
struct DelegationArgs {
    root_pins: Vec<PathBuf>,
    delegations: PathBuf,
    policy: PathBuf,
}

fn parse_command(args: &[String]) -> Result<(Command, OutputFormat), CliError> {
    let command_name = args.first().ok_or_else(CliError::usage)?;
    let mut values = BTreeMap::<String, Option<String>>::new();
    let mut format = OutputFormat::Text;
    let mut format_seen = false;
    let mut journal_pins = Vec::new();
    // `outcomes` takes several execution and approver pins.
    let mut execution_pins = Vec::new();
    let mut approver_pins = Vec::new();
    let mut delegation_root_pins = Vec::new();
    let mut index = 1;
    // `safety-manifest --other-pin` (alias `--attester-pin`) repeats.
    let mut other_pins = Vec::new();

    while index < args.len() {
        let flag = &args[index];
        if command_name == "safety-manifest" && (flag == "--other-pin" || flag == "--attester-pin")
        {
            index += 1;
            let value = args.get(index).ok_or_else(CliError::usage)?;
            if value.starts_with("--") {
                return Err(CliError::usage());
            }
            other_pins.push(PathBuf::from(value));
            index += 1;
            continue;
        }
        if flag == "--format" {
            if format_seen {
                return Err(CliError::usage());
            }
            format_seen = true;
            index += 1;
            format = match args.get(index).map(String::as_str) {
                Some("json") => OutputFormat::Json,
                Some("text") => OutputFormat::Text,
                _ => return Err(CliError::usage()),
            };
        } else if flag == "--require-intent"
            || flag == "--require-decision-time"
            || (command_name == "evidence" && flag == "--strict")
            || (matches!(
                command_name.as_str(),
                "journal" | "outcomes" | "safety-journal"
            ) && flag == "--require-anchored")
            || (command_name == "receipt" && flag == "--require-final")
            || ((command_name == "safety-journal" || command_name == "journal")
                && flag == "--range")
        {
            if values.insert(flag.clone(), None).is_some() {
                return Err(CliError::usage());
            }
        } else if flag.starts_with("--") {
            index += 1;
            let value = args.get(index).ok_or_else(CliError::usage)?.clone();
            if value.starts_with("--") {
                return Err(CliError::usage());
            }
            // `journal` takes several attester pins (a chain that spans a
            // key rotation); every other flag is given at most once.
            if command_name == "safety-journal" && flag == "--ingest-pin" {
                if journal_pins.len() == MAX_ATTESTER_PINS {
                    return Err(CliError::usage());
                }
                journal_pins.push(PathBuf::from(value));
                index += 1;
                continue;
            }
            if command_name == "outcomes"
                && (flag == "--execution-pin"
                    || flag == "--approver-pin"
                    || flag == "--delegation-root-pin")
            {
                let pins = match flag.as_str() {
                    "--execution-pin" => &mut execution_pins,
                    "--approver-pin" => &mut approver_pins,
                    _ => &mut delegation_root_pins,
                };
                if pins.len() == MAX_OUTCOME_PINS {
                    return Err(CliError::usage());
                }
                pins.push(PathBuf::from(value));
                index += 1;
                continue;
            }
            if (command_name == "journal" || command_name == "outcomes") && flag == "--attester-pin"
            {
                if journal_pins.len() == MAX_ATTESTER_PINS {
                    return Err(CliError::usage());
                }
                journal_pins.push(PathBuf::from(value));
                index += 1;
                continue;
            }
            if values.insert(flag.clone(), Some(value)).is_some() {
                return Err(CliError::usage());
            }
        } else {
            return Err(CliError::usage());
        }
        index += 1;
    }

    let path = |flag: &str| -> Result<PathBuf, CliError> {
        values
            .get(flag)
            .and_then(Option::as_ref)
            .map(PathBuf::from)
            .ok_or_else(CliError::usage)
    };
    let optional_path = |flag: &str| -> Option<PathBuf> {
        values.get(flag).and_then(Option::as_ref).map(PathBuf::from)
    };

    let command = match command_name.as_str() {
        "evidence" => {
            if values.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "--evidence"
                        | "--attester-pin"
                        | "--issuer-pins"
                        | "--require-intent"
                        | "--require-decision-time"
                        | "--policy"
                        | "--strict"
                )
            }) {
                return Err(CliError::usage());
            }
            // --strict: every check this command offers. It needs the issuer
            // pins and the policy, and implies --require-intent and
            // --require-decision-time.
            let strict = values.contains_key("--strict");
            if strict && (!values.contains_key("--issuer-pins") || !values.contains_key("--policy"))
            {
                return Err(CliError::usage());
            }
            Command::Evidence {
                evidence: path("--evidence")?,
                attester_pin: path("--attester-pin")?,
                issuer_pins: optional_path("--issuer-pins"),
                require_intent: strict || values.contains_key("--require-intent"),
                require_decision_time: strict || values.contains_key("--require-decision-time"),
                policy: optional_path("--policy"),
            }
        }
        "receipt" => {
            if values.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "--receipt"
                        | "--execution-pin"
                        | "--key-id"
                        | "--evidence-attester-pin"
                        | "--require-final"
                )
            }) {
                return Err(CliError::usage());
            }
            Command::Receipt {
                receipt: path("--receipt")?,
                execution_pin: path("--execution-pin")?,
                key_id: values
                    .get("--key-id")
                    .and_then(Option::as_ref)
                    .cloned()
                    .ok_or_else(CliError::usage)?,
                evidence_attester_pin: path("--evidence-attester-pin")?,
                require_final: values.contains_key("--require-final"),
            }
        }
        "journal" => {
            if values.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "--journal"
                        | "--attester-pin"
                        | "--expected-head"
                        | "--policy"
                        | "--database-journal"
                        | "--expected-database-head"
                        | "--require-anchored"
                        | "--range"
                        | "--expected-anchor"
                )
            }) || (values.contains_key("--database-journal")
                && values.contains_key("--expected-database-head"))
                || (values.contains_key("--expected-anchor") && !values.contains_key("--range"))
                // A range carries no database reference.
                || (values.contains_key("--range")
                    && (values.contains_key("--database-journal")
                        || values.contains_key("--expected-database-head")))
            {
                return Err(CliError::usage());
            }
            Command::Journal {
                journal: path("--journal")?,
                attester_pins: if journal_pins.is_empty() {
                    return Err(CliError::usage());
                } else {
                    journal_pins
                },
                expected_head: match values.get("--expected-head") {
                    None => None,
                    Some(Some(value)) => Some(value.clone()),
                    Some(None) => return Err(CliError::usage()),
                },
                policy: optional_path("--policy"),
                database_journal: optional_path("--database-journal"),
                expected_database_head: match values.get("--expected-database-head") {
                    None => None,
                    Some(Some(value)) => Some(value.clone()),
                    Some(None) => return Err(CliError::usage()),
                },
                require_anchored: values.contains_key("--require-anchored"),
                range: values.contains_key("--range"),
                expected_anchor: match values.get("--expected-anchor") {
                    None => None,
                    Some(Some(value)) => Some(value.clone()),
                    Some(None) => return Err(CliError::usage()),
                },
            }
        }
        "outcomes" => {
            if values.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "--outcomes"
                        | "--journal"
                        | "--expected-head"
                        | "--delegations"
                        | "--policy"
                        | "--require-anchored"
                )
            }) || journal_pins.is_empty()
            {
                return Err(CliError::usage());
            }
            // Delegated decisions need all three, or none.
            let delegation = match (
                delegation_root_pins.is_empty(),
                values.contains_key("--delegations"),
                values.contains_key("--policy"),
            ) {
                (true, false, false) => None,
                (false, true, true) => Some(DelegationArgs {
                    root_pins: delegation_root_pins,
                    delegations: path("--delegations")?,
                    policy: path("--policy")?,
                }),
                _ => return Err(CliError::usage()),
            };
            Command::Outcomes {
                outcomes: path("--outcomes")?,
                journal: path("--journal")?,
                attester_pins: journal_pins,
                execution_pins,
                approver_pins,
                delegation,
                expected_head: match values.get("--expected-head") {
                    None => None,
                    Some(Some(value)) => Some(value.clone()),
                    Some(None) => return Err(CliError::usage()),
                },
                require_anchored: values.contains_key("--require-anchored"),
            }
        }
        "policy-digest" => {
            if values.keys().any(|key| key != "--policy") {
                return Err(CliError::usage());
            }
            Command::PolicyDigest {
                policy: path("--policy")?,
            }
        }
        "authority" => {
            if values.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "--authority" | "--agent" | "--issuer-pins" | "--now"
                )
            }) {
                return Err(CliError::usage());
            }
            Command::Authority {
                authority: path("--authority")?,
                agent: optional_path("--agent"),
                issuer_pins: path("--issuer-pins")?,
                now: values.get("--now").and_then(Option::as_ref).cloned(),
            }
        }
        "safety-manifest" => {
            if values
                .keys()
                .any(|key| !matches!(key.as_str(), "--manifest" | "--pin" | "--policy"))
            {
                return Err(CliError::usage());
            }
            Command::SafetyManifest {
                manifest: path("--manifest")?,
                pin: path("--pin")?,
                policy: optional_path("--policy"),
                other_pins: std::mem::take(&mut other_pins),
            }
        }
        "safety-journal" => {
            if values.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "--journal"
                        | "--source-pins"
                        | "--expected-head"
                        | "--range"
                        | "--expected-anchor"
                        | "--require-anchored"
                )
            }) || journal_pins.is_empty()
                || (values.contains_key("--expected-anchor") && !values.contains_key("--range"))
            {
                return Err(CliError::usage());
            }
            Command::SafetyJournal {
                journal: path("--journal")?,
                ingest_pins: std::mem::take(&mut journal_pins),
                source_pins: optional_path("--source-pins"),
                expected_head: values.get("--expected-head").and_then(Option::clone),
                range: values.contains_key("--range"),
                expected_anchor: values.get("--expected-anchor").and_then(Option::clone),
                require_anchored: values.contains_key("--require-anchored"),
            }
        }
        _ => return Err(CliError::usage()),
    };
    Ok((command, format))
}

/// `verifier_now` is the verifier's clock. The evidence command uses it for
/// the authority check only when the receipt records no signed decision time
/// (see [`authority_check_time`]); the authority command uses it when `--now`
/// is absent. Tests pass a fixed instant.
fn execute(command: Command, verifier_now: OffsetDateTime) -> Result<Summary, CliError> {
    let mut details = BTreeMap::new();
    let command_name = match command {
        Command::Evidence {
            evidence,
            attester_pin,
            issuer_pins,
            require_intent,
            require_decision_time,
            policy,
        } => {
            let policy = policy.as_deref().map(read_policy).transpose()?;
            let evidence =
                Evidence::from_json(&read_limited(&evidence)?).map_err(CliError::from_core)?;
            let attester = read_attester_pin(&attester_pin)?;
            evidence
                .verify_attester_signature(&attester)
                .map_err(CliError::from_core)?;
            // What the receipt is about, exactly as signed (JSON output is
            // exact; `--format text` escapes invisible characters).
            details.insert(
                "receipt_action_type".into(),
                serde_json::Value::String(evidence.action.action_type.clone()),
            );
            if let Some(tool) = evidence
                .action
                .parameters
                .get("tool")
                .filter(|t| t.is_string())
            {
                details.insert("receipt_tool".into(), tool.clone());
            }
            details.insert(
                "receipt_decision".into(),
                serde_json::to_value(evidence.decision.outcome).unwrap_or(serde_json::Value::Null),
            );
            if let Some(decided_by) = evidence.decision.decided_by() {
                details.insert(
                    "receipt_decided_by".into(),
                    serde_json::to_value(decided_by).unwrap_or(serde_json::Value::Null),
                );
            }
            if require_decision_time && !evidence.is_high_assurance_shape() {
                return Err(CliError {
                    code: "DECISION_TIME_MISSING",
                });
            }
            if let Some(policy) = &policy {
                verify_receipt_policy(&evidence, policy)?;
                details.insert("policy_verified".into(), serde_json::Value::Bool(true));
            }
            if let Some(pin_path) = issuer_pins {
                let (checked_at, source) = authority_check_time(&evidence, verifier_now)?;
                verify_evidence_authority(&evidence, &read_issuer_pins(&pin_path)?, checked_at)?;
                details.insert("authority_verified".into(), serde_json::Value::Bool(true));
                details.insert(
                    "authority_checked_at".into(),
                    serde_json::Value::String(format_rfc3339(checked_at)?),
                );
                details.insert(
                    "authority_checked_at_source".into(),
                    serde_json::Value::String(source.into()),
                );
            } else if require_intent {
                return Err(CliError {
                    code: "TRUST_STORE_FAIL",
                });
            } else {
                // Always present: false when no --issuer-pins were given, so
                // a reader cannot take a missing field for a checked one.
                details.insert("authority_verified".into(), serde_json::Value::Bool(false));
            }
            if require_intent {
                evidence
                    .verify_agent_intent()
                    .map_err(CliError::from_core)?;
            }
            details.insert(
                "intent_verified".into(),
                serde_json::Value::Bool(require_intent),
            );
            details.insert(
                "verification_scope".into(),
                serde_json::Value::String("historical_receipt_integrity_and_attestation".into()),
            );
            details.insert(
                "current_authorization".into(),
                serde_json::Value::Bool(false),
            );
            details.insert(
                "evidence_id".into(),
                serde_json::Value::String(evidence.evidence_id.to_string()),
            );
            "evidence"
        }
        Command::Receipt {
            receipt,
            execution_pin,
            key_id,
            evidence_attester_pin,
            require_final,
        } => {
            let public_key = read_attester_pin(&execution_pin)?;
            let evidence_attester = read_attester_pin(&evidence_attester_pin)?;
            let receipt = praetore_receipt::verify_gateway_receipt_json(
                &read_limited(&receipt)?,
                &public_key,
                &key_id,
                &evidence_attester,
            )
            .map_err(|error| CliError {
                code: match error {
                    praetore_receipt::ExecutionAttestationError::InvalidPayload => {
                        "RECEIPT_INVALID"
                    }
                    praetore_receipt::ExecutionAttestationError::InvalidEvidenceSignature => {
                        "RECEIPT_EVIDENCE_SIGNATURE_INVALID"
                    }
                    _ => "RECEIPT_SIGNATURE_INVALID",
                },
            })?;
            let attestation = &receipt.execution_attestation;
            details.insert(
                "schema_version".into(),
                serde_json::Value::Number(attestation.schema_version.into()),
            );
            details.insert(
                "execution".into(),
                serde_json::to_value(receipt.execution).unwrap_or_default(),
            );
            details.insert(
                "not_dispatched_reason".into(),
                serde_json::to_value(attestation.not_dispatched_reason).unwrap_or_default(),
            );
            // Signed classification of a `failed` execution (schema v4):
            // `{"class": "no_effect", "reason": ...}` or
            // `{"class": "effect_failed"}`; null otherwise.
            details.insert(
                "failure".into(),
                serde_json::to_value(&attestation.failure).unwrap_or_default(),
            );
            // Whether a later receipt for the same request can record another
            // state (T-015): a pending approval receipt and outcome_unknown
            // verify but are not final. Read from the signed attestation.
            let non_final_reason = receipt.non_final_reason();
            details.insert(
                "final".into(),
                serde_json::Value::Bool(non_final_reason.is_none()),
            );
            details.insert(
                "non_final_reason".into(),
                non_final_reason.map_or(serde_json::Value::Null, |reason| {
                    serde_json::Value::String(reason.as_str().into())
                }),
            );
            if require_final && let Some(reason) = non_final_reason {
                eprintln!(
                    "receipt: signatures verify, but the state is not final ({})",
                    reason.as_str()
                );
                return Err(CliError {
                    code: "RECEIPT_NOT_FINAL",
                });
            }
            details.insert(
                "verification_scope".into(),
                serde_json::Value::String("historical_execution_attestation".into()),
            );
            details.insert(
                "current_authorization".into(),
                serde_json::Value::Bool(false),
            );
            "receipt"
        }
        Command::Journal {
            journal,
            attester_pins,
            expected_head,
            policy,
            database_journal,
            expected_database_head,
            require_anchored,
            range,
            expected_anchor,
        } => {
            let expected_anchor = expected_anchor
                .as_deref()
                .map(|value| {
                    ChainLink::from_hex(value).ok_or(CliError {
                        code: "INVALID_REQUEST",
                    })
                })
                .transpose()?;
            let expected_head = expected_head
                .as_deref()
                .map(|value| {
                    ChainLink::from_hex(value).ok_or(CliError {
                        code: "INVALID_REQUEST",
                    })
                })
                .transpose()?;
            let policy = policy.as_deref().map(read_policy).transpose()?;
            let attesters = read_attester_pins(&attester_pins)?;
            // Signing key ids of the --database-journal file, reported apart
            // from those of --journal.
            let mut database_signed_by = None;
            let expected_database = match (&database_journal, &expected_database_head) {
                (Some(path), _) => {
                    let text = read_limited_to(path, MAX_CHAIN_BYTES)?;
                    let database_report = verify_journal_report(
                        &text, &attesters, None, None, None,
                    )
                    .map_err(|error| {
                        eprintln!("database journal: {}", error.to_string().shown());
                        CliError { code: error.code() }
                    })?;
                    let summary = database_report.summary;
                    database_signed_by = Some(database_report.signed_by);
                    if summary.kind != JournalKind::Database {
                        eprintln!("database journal: not a database journal");
                        return Err(CliError {
                            code: "INVALID_REQUEST",
                        });
                    }
                    Some(ExpectedDatabaseHead {
                        head: summary.head.head,
                        entries: Some(summary.head.entries),
                    })
                }
                (None, Some(value)) => Some(ExpectedDatabaseHead {
                    head: ChainLink::from_hex(value).ok_or(CliError {
                        code: "INVALID_REQUEST",
                    })?,
                    entries: None,
                }),
                (None, None) => None,
            };
            let text = read_limited_to(&journal, MAX_CHAIN_BYTES)?;
            let report = if range {
                verify_journal_range(
                    &text,
                    &attesters,
                    policy.as_ref(),
                    expected_anchor.as_ref(),
                    expected_head.as_ref(),
                )
            } else {
                verify_journal_report(
                    &text,
                    &attesters,
                    policy.as_ref(),
                    expected_head.as_ref(),
                    expected_database.as_ref(),
                )
            }
            .map_err(|error| {
                eprintln!("journal: {}", error.to_string().shown());
                CliError { code: error.code() }
            })?;
            let summary = report.summary;
            let chain = summary.head;
            // Which pinned key signed how many entries: with several pins,
            // entries signed by a retired key after a rotation show here.
            details.insert(
                "database_attester_key_ids".into(),
                database_signed_by.map_or(serde_json::Value::Null, |signed_by| {
                    serde_json::Value::Object(
                        signed_by
                            .into_iter()
                            .map(|(key_id, entries)| (key_id, entries.into()))
                            .collect(),
                    )
                }),
            );
            details.insert(
                "attester_key_ids".into(),
                serde_json::Value::Object(
                    report
                        .signed_by
                        .iter()
                        .map(|(key_id, entries)| (key_id.clone(), (*entries).into()))
                        .collect(),
                ),
            );
            let (kind, database_head) = match summary.kind {
                JournalKind::Database => ("database", None),
                JournalKind::Tenant { database_head } => ("tenant", database_head),
            };
            details.insert("kind".into(), serde_json::Value::String(kind.into()));
            details.insert(
                "database_head".into(),
                database_head.map_or(serde_json::Value::Null, |reference| {
                    serde_json::json!({
                        "entries": reference.entries.get(),
                        "head": reference.head.to_hex(),
                    })
                }),
            );
            // `consistent`: the tenant chain's reference matched the database
            // head given by --database-journal or --expected-database-head.
            // `anchored`: that head came from --expected-database-head, a
            // value the caller holds; a --database-journal file is verified,
            // but its own head is not anchored by that.
            details.insert(
                "database_head_consistent".into(),
                serde_json::Value::Bool(expected_database.is_some()),
            );
            details.insert(
                "database_head_anchored".into(),
                serde_json::Value::Bool(expected_database_head.is_some()),
            );
            // Every receipt of a tenant chain names this tenant in its signed
            // authority (a second tenant fails with JOURNAL_TENANT_MISMATCH);
            // null for a database chain or receipts without a tenant.
            details.insert(
                "tenant_id".into(),
                report
                    .tenant_id
                    .map_or(serde_json::Value::Null, |tenant| tenant.to_string().into()),
            );
            // A range counts its own entries, not the anchor.
            let range_start = report.range.map_or(0, |range| range.start);
            details.insert(
                "entries".into(),
                serde_json::Value::Number((chain.entries.get() - range_start).into()),
            );
            // The anchor's `seq` is read from the file; only --expected-anchor
            // ties it to the previous range, so the position is reported
            // only when it was checked (null otherwise, as for a whole chain).
            details.insert(
                "range_start".into(),
                report
                    .range
                    .filter(|_| expected_anchor.is_some())
                    .map_or(serde_json::Value::Null, |range| range.start.into()),
            );
            details.insert(
                "anchor".into(),
                report.range.map_or(serde_json::Value::Null, |range| {
                    range.anchor.to_hex().into()
                }),
            );
            details.insert(
                "expected_anchor_verified".into(),
                serde_json::Value::Bool(range && expected_anchor.is_some()),
            );
            details.insert(
                "head".into(),
                serde_json::Value::String(chain.head.to_hex()),
            );
            details.insert(
                "expected_head_verified".into(),
                serde_json::Value::Bool(expected_head.is_some()),
            );
            details.insert(
                "policy_verified".into(),
                serde_json::Value::Bool(policy.is_some()),
            );
            details.insert(
                "verification_scope".into(),
                serde_json::Value::String("historical_journal_integrity_and_attestation".into()),
            );
            // Without an anchored head a truncated or re-linked chain
            // verifies: say so, as safety-journal does.
            let mut warnings = Vec::new();
            if expected_head.is_none() {
                warnings.push(serde_json::Value::String(
                    "head_not_anchored: no --expected-head was given, so a truncated or \
                     re-linked chain also verifies; pass a head anchored outside the \
                     operator's control"
                        .into(),
                ));
            }
            if range && expected_anchor.is_none() {
                warnings.push(serde_json::Value::String(
                    "anchor_not_checked: no --expected-anchor was given, so this range is not \
                     linked to the previous one"
                        .into(),
                ));
            }
            if range {
                warnings.push(serde_json::Value::String(
                    "range_only: an evidence_id repeated from an earlier range is not detected; \
                     only a whole-chain verification sees every receipt"
                        .into(),
                ));
            }
            for warning in &warnings {
                if let Some(text) = warning.as_str() {
                    eprintln!("journal: warning: {}", text.to_string().shown());
                }
            }
            details.insert("warnings".into(), serde_json::Value::Array(warnings));
            if require_anchored {
                require_anchoring(
                    "journal",
                    expected_head.is_some(),
                    range.then_some(expected_anchor.is_some()),
                    ["JOURNAL_NOT_ANCHORED", "JOURNAL_RANGE_NOT_ANCHORED"],
                )?;
            }
            "journal"
        }
        Command::Outcomes {
            outcomes,
            journal,
            attester_pins,
            execution_pins,
            approver_pins,
            delegation,
            expected_head,
            require_anchored,
        } => {
            let expected_head = expected_head
                .as_deref()
                .map(|value| {
                    ChainLink::from_hex(value).ok_or(CliError {
                        code: "INVALID_REQUEST",
                    })
                })
                .transpose()?;
            let attesters = read_attester_pins(&attester_pins)?;
            let execution = read_key_pins(&execution_pins)?;
            let approvers = read_key_pins(&approver_pins)?;
            let delegation = delegation.as_ref().map(read_delegation).transpose()?;
            // The records are bound to the receipts of a verified chain.
            let text = read_limited_to(&journal, MAX_CHAIN_BYTES)?;
            let (report, receipts) =
                verify_journal_receipts(&text, &attesters, expected_head.as_ref()).map_err(
                    |error| {
                        eprintln!("journal: {}", error.to_string().shown());
                        CliError { code: error.code() }
                    },
                )?;
            if report.summary.kind == JournalKind::Database {
                eprintln!("journal: a database journal has no requests");
                return Err(CliError {
                    code: "INVALID_REQUEST",
                });
            }
            let text = read_limited_to(&outcomes, MAX_OUTCOMES_BYTES)?;
            let outcomes = verify_outcomes(
                &text,
                &receipts,
                &OutcomeKeys {
                    evidence_attesters: &attesters,
                    execution: &execution,
                    approvers: &approvers,
                    delegation: delegation.as_ref().map(|loaded| OutcomeDelegation {
                        roots: &loaded.roots,
                        delegations: &loaded.config,
                        policy_digest: &loaded.policy_digest,
                        root_may_approve: loaded.root_may_approve,
                    }),
                },
            )
            .map_err(|error| {
                eprintln!("outcomes: {}", error.to_string().shown());
                CliError { code: error.code() }
            })?;
            details.insert(
                "tenant_id".into(),
                report
                    .tenant_id
                    .map_or(serde_json::Value::Null, |tenant| tenant.to_string().into()),
            );
            details.insert(
                "journal_entries".into(),
                report.summary.head.entries.get().into(),
            );
            details.insert(
                "head".into(),
                serde_json::Value::String(report.summary.head.head.to_hex()),
            );
            details.insert(
                "expected_head_verified".into(),
                serde_json::Value::Bool(expected_head.is_some()),
            );
            let counts = &outcomes.counts;
            details.insert(
                "counts".into(),
                serde_json::json!({
                    "approvals": counts.approvals,
                    "rejections": counts.rejections,
                    "expirations": counts.expirations,
                    "execution_receipts": counts.execution_receipts,
                    "execution_receipts_by_state": counts.by_execution,
                }),
            );
            let mut by_outcome = BTreeMap::<&str, u64>::new();
            for held in &outcomes.held {
                *by_outcome.entry(held.outcome.as_str()).or_default() += 1;
            }
            details.insert("held_by_outcome".into(), serde_json::json!(by_outcome));
            details.insert(
                "held".into(),
                serde_json::Value::Array(
                    outcomes
                        .held
                        .iter()
                        .map(|held| {
                            serde_json::json!({
                                "agent_id": held.agent_id.to_string(),
                                "request_id": held.request_id.to_string(),
                                "evidence_id": held.evidence_id.to_string(),
                                "outcome": held.outcome.as_str(),
                                "execution": held.execution.map(|execution| execution.as_str()),
                                "not_dispatched_reason": held.not_dispatched_reason,
                            })
                        })
                        .collect(),
                ),
            );
            // Positions count from 1, in the order the pins were given.
            let positions = |unused: &[usize]| {
                serde_json::Value::Array(unused.iter().map(|index| (index + 1).into()).collect())
            };
            details.insert(
                "unused_execution_pins".into(),
                positions(&outcomes.unused_execution_pins),
            );
            details.insert(
                "unused_approver_pins".into(),
                positions(&outcomes.unused_approver_pins),
            );
            details.insert(
                "delegation_checked".into(),
                serde_json::Value::Bool(delegation.is_some()),
            );
            details.insert(
                "delegated_decisions".into(),
                serde_json::Value::Array(
                    outcomes
                        .delegated
                        .iter()
                        .map(|decision| {
                            serde_json::json!({
                                "agent_id": decision.agent_id.to_string(),
                                "request_id": decision.request_id.to_string(),
                                "approval_id": decision.approval_id.to_string(),
                                "approver_key_id": decision.approver_key_id,
                                "outcome": decision.outcome,
                                "delegation_chain": decision.delegation_chain,
                                "root_approved": decision.root_approved,
                            })
                        })
                        .collect(),
                ),
            );
            details.insert(
                "verification_scope".into(),
                serde_json::Value::String("historical_outcome_integrity_and_attestation".into()),
            );
            details.insert(
                "current_authorization".into(),
                serde_json::Value::Bool(false),
            );
            let mut warnings = Vec::new();
            if expected_head.is_none() {
                warnings.push(serde_json::Value::String(
                    "head_not_anchored: no --expected-head was given, so a truncated or \
                     re-linked chain also verifies; pass a head anchored outside the \
                     operator's control"
                        .into(),
                ));
            }
            for warning in &warnings {
                if let Some(text) = warning.as_str() {
                    eprintln!("outcomes: warning: {}", text.to_string().shown());
                }
            }
            details.insert("warnings".into(), serde_json::Value::Array(warnings));
            if require_anchored {
                // The outcomes are bound to the journal: an unanchored journal
                // leaves them unanchored too. The same code as `journal`.
                require_anchoring(
                    "outcomes",
                    expected_head.is_some(),
                    None,
                    ["JOURNAL_NOT_ANCHORED", "JOURNAL_RANGE_NOT_ANCHORED"],
                )?;
            }
            "outcomes"
        }
        Command::PolicyDigest { policy } => {
            let policy = read_policy(&policy)?;
            details.insert(
                "policy_id".into(),
                serde_json::Value::String(policy.id().to_owned()),
            );
            details.insert(
                "policy_version".into(),
                serde_json::Value::Number(policy.version().into()),
            );
            details.insert(
                "policy_format_version".into(),
                serde_json::Value::Number(policy.format_version().into()),
            );
            details.insert(
                "digest".into(),
                serde_json::Value::String(policy.digest().to_owned()),
            );
            "policy-digest"
        }
        Command::Authority {
            authority,
            agent,
            issuer_pins,
            now,
        } => {
            let authority =
                Authority::from_json(&read_limited(&authority)?).map_err(CliError::from_core)?;
            let now = parse_now(now.as_deref(), verifier_now)?;
            let pins = read_issuer_pins(&issuer_pins)?;
            verify_authority(&authority, &pins, now)?;
            let subject_identity_verified = if let Some(agent_path) = agent {
                let agent = AgentIdentity::from_json(&read_limited(&agent_path)?)
                    .map_err(CliError::from_core)?;
                authority
                    .verify_subject_identity(&agent)
                    .map_err(CliError::from_core)?;
                true
            } else {
                false
            };
            details.insert("issuer".into(), serde_json::Value::String(authority.issuer));
            details.insert(
                "subject_identity_verified".into(),
                serde_json::Value::Bool(subject_identity_verified),
            );
            "authority"
        }
        Command::SafetyManifest {
            manifest,
            pin,
            policy,
            other_pins,
        } => {
            verify_safety_manifest(
                &manifest,
                &pin,
                policy.as_deref(),
                &other_pins,
                &mut details,
            )?;
            "safety-manifest"
        }
        Command::SafetyJournal {
            journal,
            ingest_pins,
            source_pins,
            expected_head,
            range,
            expected_anchor,
            require_anchored,
        } => {
            verify_safety_journal(
                &journal,
                &ingest_pins,
                source_pins.as_deref(),
                expected_head.as_deref(),
                range.then_some(expected_anchor.as_deref()),
                require_anchored,
                &mut details,
            )?;
            "safety-journal"
        }
    };
    Ok(Summary {
        ok: true,
        command: command_name,
        code: "OK",
        details,
    })
}

/// G1: verifies one exported safety chain (see
/// `praetore_core::safety_ingest::verify_safety_chain`) and reports its
/// counts. The reason for a failure goes to stderr, escaped for display.
fn verify_safety_journal(
    journal: &Path,
    ingest_pins: &[PathBuf],
    source_pins: Option<&Path>,
    expected_head: Option<&str>,
    // `Some` for a range file, with the expected anchor if given.
    range: Option<Option<&str>>,
    require_anchored: bool,
    details: &mut BTreeMap<String, serde_json::Value>,
) -> Result<(), CliError> {
    let is_hex64 = |text: &str| {
        text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    if expected_head.is_some_and(|head| !is_hex64(head))
        || range.flatten().is_some_and(|anchor| !is_hex64(anchor))
    {
        return Err(CliError::usage());
    }
    let pins = read_attester_pins(ingest_pins)?;
    let source_pins = source_pins
        .map(|path| {
            SourcePins::from_jsonl(&read_limited(path)?).map_err(|error| {
                eprintln!(
                    "source pins: {}",
                    praetore_core::display::escape_for_display(&error)
                );
                CliError {
                    code: "TRUST_STORE_FAIL",
                }
            })
        })
        .transpose()?;
    let text = read_limited_to(journal, MAX_SAFETY_CHAIN_BYTES)?;
    let report = match range {
        None => verify_safety_chain(&text, &pins, source_pins.as_ref(), expected_head),
        Some(anchor) => {
            verify_safety_chain_range(&text, &pins, source_pins.as_ref(), anchor, expected_head)
        }
    }
    .map_err(|error| {
        eprintln!(
            "safety-journal: {}",
            praetore_core::display::escape_for_display(&error.to_string())
        );
        CliError { code: error.code() }
    })?;
    let json = |value: serde_json::Value| value;
    details.insert("chain".into(), json(report.chain.clone().into()));
    details.insert(
        "tenant_id".into(),
        json(report.tenant_id.to_string().into()),
    );
    details.insert("entries".into(), json(report.entries.into()));
    details.insert("head".into(), json(report.head.clone().into()));
    details.insert("high_water".into(), json(report.high_water.into()));
    details.insert("source_epoch".into(), json(report.source_epoch.into()));
    details.insert(
        "counts".into(),
        serde_json::to_value(&report.counts).map_err(|_| CliError { code: "INTERNAL" })?,
    );
    details.insert(
        "head_verified".into(),
        serde_json::Value::Bool(expected_head.is_some()),
    );
    details.insert(
        "source_signatures_verified".into(),
        serde_json::Value::Bool(report.source_signatures_verified),
    );
    details.insert(
        "ingest_key_ids".into(),
        serde_json::to_value(&report.signed_by).map_err(|_| CliError { code: "INTERNAL" })?,
    );
    // The anchor's `chain_seq` is read from the file; only --expected-anchor
    // ties it to the previous range, so the position is reported only when
    // it was checked (null otherwise, as for a whole chain).
    details.insert(
        "range_start".into(),
        serde_json::to_value(report.range_start.filter(|_| range.flatten().is_some()))
            .map_err(|_| CliError { code: "INTERNAL" })?,
    );
    details.insert(
        "anchor".into(),
        serde_json::to_value(&report.anchor).map_err(|_| CliError { code: "INTERNAL" })?,
    );
    details.insert(
        "anchor_verified".into(),
        serde_json::Value::Bool(range.flatten().is_some()),
    );
    details.insert(
        "unchecked_references".into(),
        report.unchecked_references.into(),
    );
    let mut warnings = Vec::new();
    if let Some(count) = report.counts.rejected_by_reason.get("seq_jump_too_large") {
        // A verified event that was too far ahead of its chain: a source
        // bug or a compromised source key. It did not move the chain.
        warnings.push(serde_json::Value::String(format!(
            "seq_jump_too_large: {count} verified events were too far ahead of their chain"
        )));
    }
    for (reason, count) in &report.counts.rejected_by_reason {
        if matches!(reason.as_str(), "stale_epoch" | "epoch_jump_too_large") {
            warnings.push(serde_json::Value::String(format!(
                "{reason}: {count} verified events had a wrong source_epoch"
            )));
        }
    }
    // Without an anchored head a truncated chain verifies: say so.
    if expected_head.is_none() {
        warnings.push(serde_json::Value::String(
            "head_not_anchored: no --expected-head was given, so a truncated chain (a prefix) \
             also verifies; pass a head anchored outside the operator's control"
                .into(),
        ));
    }
    if matches!(range, Some(None)) {
        warnings.push(serde_json::Value::String(
            "anchor_not_checked: no --expected-anchor was given, so this range is not linked \
             to the previous one"
                .into(),
        ));
    }
    for warning in &warnings {
        if let Some(text) = warning.as_str() {
            eprintln!("safety-journal: warning: {}", text.to_string().shown());
        }
    }
    details.insert("warnings".into(), serde_json::Value::Array(warnings));
    details.insert(
        "verification_scope".into(),
        serde_json::Value::String("post_hoc_safety_records_integrity".into()),
    );
    if require_anchored {
        require_anchoring(
            "safety-journal",
            expected_head.is_some(),
            range.map(|anchor| anchor.is_some()),
            ["SAFETY_JOURNAL_NOT_ANCHORED", "SAFETY_RANGE_NOT_ANCHORED"],
        )?;
    }
    Ok(())
}

/// `--require-anchored`: the chain verified, but the caller must have tied
/// it to something outside the file. Without `--expected-head` the command
/// fails with `codes[0]`; a range (`anchor_given` is `Some`) without
/// `--expected-anchor` fails with `codes[1]`, because its first `seq` and
/// its link to the previous range are then only what the file says. Called
/// after the warnings, so the reason is on stderr before the code.
fn require_anchoring(
    command: &str,
    head_given: bool,
    anchor_given: Option<bool>,
    codes: [&'static str; 2],
) -> Result<(), CliError> {
    if !head_given {
        eprintln!(
            "{command}: the chain verifies, but its head is not anchored (no --expected-head)"
        );
        return Err(CliError { code: codes[0] });
    }
    if anchor_given == Some(false) {
        eprintln!(
            "{command}: the range verifies, but its anchor was not checked (no --expected-anchor)"
        );
        return Err(CliError { code: codes[1] });
    }
    Ok(())
}

/// G2: verifies a safety namespace manifest against the pinned namespace key
/// and, with `policy`, checks that it was derived from that format 2 policy.
/// The namespace pin must differ from every `other_pins` key (attester,
/// issuers). This offline check is opt-in; the ingestion path and online
/// loaders run it without a flag.
/// The manifest file must be the canonical document and one newline. The
/// reason for a failure goes to stderr, escaped for display; JSON output is
/// exact by design.
fn verify_safety_manifest(
    manifest: &Path,
    pin: &Path,
    policy: Option<&Path>,
    other_pins: &[PathBuf],
    details: &mut BTreeMap<String, serde_json::Value>,
) -> Result<(), CliError> {
    let fail = |error: praetore_core::SafetyNamespaceError| {
        eprintln!(
            "safety-manifest: {}",
            praetore_core::display::escape_for_display(&error.to_string())
        );
        CliError { code: error.code() }
    };
    let policy = policy
        .map(|path| Policy::from_json(&read_limited(path)?).map_err(CliError::from_core))
        .transpose()?;
    // A manifest file is at most MAX_INPUT_BYTES of canonical JSON plus one
    // newline.
    let text = read_limited_to(manifest, MAX_INPUT_BYTES + 1)?;
    let manifest = SafetyNamespaceManifest::from_file(&text).map_err(fail)?;
    let pin = read_attester_pin(pin)?;
    for other in other_pins {
        praetore_core::safety_namespace::ensure_distinct_keys(&pin, &read_attester_pin(other)?)
            .map_err(fail)?;
    }
    manifest.verify(&pin).map_err(fail)?;
    if let Some(policy) = &policy {
        manifest.verify_matches_policy(policy).map_err(fail)?;
    }
    let string = |value: &str| serde_json::Value::String(value.to_owned());
    details.insert(
        "schema_version".into(),
        serde_json::Value::Number(manifest.schema_version().into()),
    );
    details.insert("policy_id".into(), string(manifest.policy_id()));
    details.insert(
        "policy_version".into(),
        serde_json::Value::Number(manifest.policy_version().into()),
    );
    details.insert("policy_digest".into(), string(manifest.policy_digest()));
    details.insert(
        "safety_actions".into(),
        serde_json::to_value(manifest.safety_actions()).unwrap_or_default(),
    );
    details.insert("issued_at".into(), string(manifest.issued_at()));
    details.insert("key_id".into(), string(manifest.key_id()));
    details.insert("signature_verified".into(), serde_json::Value::Bool(true));
    details.insert(
        "policy_verified".into(),
        serde_json::Value::Bool(policy.is_some()),
    );
    details.insert(
        "verification_scope".into(),
        string("safety_namespace_at_policy_digest"),
    );
    details.insert(
        "current_authorization".into(),
        serde_json::Value::Bool(false),
    );
    Ok(())
}

/// Reads a policy document as historical evidence recorded it: format 1
/// (before G7) or format 2. The verifier only digests it and compares the
/// digest with the one a receipt recorded; it never evaluates it.
fn read_policy(path: &Path) -> Result<RecordedPolicy, CliError> {
    RecordedPolicy::from_json(&read_limited(path)?).map_err(CliError::from_core)
}

fn verify_receipt_policy(evidence: &Evidence, policy: &RecordedPolicy) -> Result<(), CliError> {
    evidence
        .verify_recorded_policy(policy)
        .map_err(|_| CliError {
            code: "POLICY_MISMATCH",
        })
}

fn read_limited(path: &Path) -> Result<String, CliError> {
    read_limited_to(path, MAX_INPUT_BYTES)
}

fn read_limited_to(path: &Path, limit: usize) -> Result<String, CliError> {
    let file = fs::File::open(path).map_err(|_| CliError { code: "INPUT_IO" })?;
    let mut bytes = Vec::with_capacity(limit.min(MAX_INPUT_BYTES) + 1);
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| CliError { code: "INPUT_IO" })?;
    if bytes.len() > limit {
        return Err(CliError {
            code: "INPUT_TOO_LARGE",
        });
    }
    String::from_utf8(bytes).map_err(|_| CliError {
        code: "INPUT_INVALID_UTF8",
    })
}

fn read_attester_pin(path: &Path) -> Result<VerifiedPublicKey, CliError> {
    let text = read_limited(path)?;
    let encoded = text.trim();
    if encoded.len() != 64 || encoded.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(CliError {
            code: "TRUST_STORE_FAIL",
        });
    }
    let key = hex::decode(encoded).map_err(|_| CliError {
        code: "TRUST_STORE_FAIL",
    })?;
    VerifiedPublicKey::from_bytes(&key).map_err(|_| CliError {
        code: "TRUST_STORE_FAIL",
    })
}

/// Most attester pins one `journal` run accepts.
const MAX_ATTESTER_PINS: usize = 16;

/// Reads every pin; the same key given twice is a trust-store error.
fn read_attester_pins(paths: &[PathBuf]) -> Result<Vec<VerifiedPublicKey>, CliError> {
    let mut keys: Vec<VerifiedPublicKey> = Vec::with_capacity(paths.len());
    for path in paths {
        let key = read_attester_pin(path)?;
        if keys.contains(&key) {
            eprintln!("attester pin {} repeats a key", path.shown());
            return Err(CliError {
                code: "TRUST_STORE_FAIL",
            });
        }
        keys.push(key);
    }
    Ok(keys)
}

/// The trust for delegated decisions, read from the files of
/// [`DelegationArgs`].
struct LoadedDelegation {
    roots: Vec<KeyPin>,
    config: DelegationConfig,
    policy_digest: String,
    root_may_approve: bool,
}

fn read_delegation(args: &DelegationArgs) -> Result<LoadedDelegation, CliError> {
    let roots = read_key_pins(&args.root_pins)?;
    let config =
        DelegationConfig::from_json(&read_limited(&args.delegations)?).map_err(|error| {
            eprintln!("delegations: {}", error.to_string().shown());
            CliError { code: error.code() }
        })?;
    // Format 2 only: the option is read from the policy, so it must load.
    let policy = Policy::from_json(&read_limited(&args.policy)?).map_err(CliError::from_core)?;
    Ok(LoadedDelegation {
        roots,
        config,
        policy_digest: policy.digest().map_err(CliError::from_core)?,
        root_may_approve: policy.root_may_approve(),
    })
}

/// Execution or approver pins (`{"schema_version":1,"key_id":...,
/// "public_key_hex":...}`); a repeated key or key id is refused.
fn read_key_pins(paths: &[PathBuf]) -> Result<Vec<KeyPin>, CliError> {
    let mut pins: Vec<KeyPin> = Vec::with_capacity(paths.len());
    for path in paths {
        let pin = KeyPin::from_json(&read_limited(path)?).map_err(|_| CliError {
            code: "TRUST_STORE_FAIL",
        })?;
        if pins
            .iter()
            .any(|other| other.key_id == pin.key_id || other.public_key == pin.public_key)
        {
            eprintln!("pin {} repeats a key or key id", path.shown());
            return Err(CliError {
                code: "TRUST_STORE_FAIL",
            });
        }
        pins.push(pin);
    }
    Ok(pins)
}

fn read_issuer_pins(path: &Path) -> Result<Vec<TrustedAuthorityIssuer>, CliError> {
    let text = read_limited(path)?;
    let mut pins = Vec::new();
    let mut key_ids = HashSet::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let pin = TrustedAuthorityIssuer::from_pin_json(line).map_err(CliError::from_core)?;
        if !key_ids.insert(pin.key_id().to_owned()) {
            return Err(CliError {
                code: "TRUST_STORE_FAIL",
            });
        }
        pins.push(pin);
    }
    if pins.is_empty() {
        return Err(CliError {
            code: "TRUST_STORE_FAIL",
        });
    }
    Ok(pins)
}

fn verify_evidence_authority(
    evidence: &Evidence,
    pins: &[TrustedAuthorityIssuer],
    now: OffsetDateTime,
) -> Result<(), CliError> {
    evidence
        .authority
        .verify_subject_identity(&evidence.agent)
        .map_err(CliError::from_core)?;
    verify_authority(&evidence.authority, pins, now)
}

fn verify_authority(
    authority: &Authority,
    pins: &[TrustedAuthorityIssuer],
    now: OffsetDateTime,
) -> Result<(), CliError> {
    let known_issuer = pins.iter().any(|pin| pin.issuer() == authority.issuer);
    let pin = pins
        .iter()
        .find(|pin| {
            pin.issuer() == authority.issuer
                && authority.issuer_key_id.as_deref() == Some(pin.key_id())
        })
        .ok_or(CliError {
            code: if known_issuer {
                "AUTHORITY_VERIFY_FAIL"
            } else {
                "TRUST_STORE_FAIL"
            },
        })?;
    pin.verify_authority_at(authority, now)
        .map_err(CliError::from_core)
}

fn parse_now(
    value: Option<&str>,
    verifier_now: OffsetDateTime,
) -> Result<OffsetDateTime, CliError> {
    match value {
        Some(value) => OffsetDateTime::parse(value, &Rfc3339).map_err(|_| CliError {
            code: "INVALID_REQUEST",
        }),
        None => Ok(verifier_now),
    }
}

/// The instant at which the evidence command checks the receipt's embedded
/// authority (issuer pin validity, authority signature, `not_before` and
/// `not_after`), and where it came from.
///
/// HighAssurance receipts record `decided_at`: the engine's trusted clock at
/// evaluation, the instant it checked the authority. It is covered by the
/// context hash and the attester signature (verified before this is called),
/// and `Evidence::from_json` requires it to be canonical RFC 3339 inside the
/// agent-signed intent window. It is only as trustworthy as the attester
/// key: whoever holds that key can sign any `decided_at`.
///
/// Receipts without HighAssurance metadata (v1, and v3/v4 without it) record
/// no signed time, so the check falls back to the verifier's clock, as before,
/// unless `--require-decision-time` rejected them earlier with
/// `DECISION_TIME_MISSING`.
fn authority_check_time(
    evidence: &Evidence,
    verifier_now: OffsetDateTime,
) -> Result<(OffsetDateTime, &'static str), CliError> {
    if !evidence.is_high_assurance_shape() {
        return Ok((verifier_now, "verifier_clock"));
    }
    evidence
        .decided_at
        .as_deref()
        .and_then(|value| OffsetDateTime::parse(value, &Rfc3339).ok())
        .map(|decided_at| (decided_at, "receipt_decided_at"))
        .ok_or(CliError {
            code: "EVIDENCE_FAIL",
        })
}

fn format_rfc3339(value: OffsetDateTime) -> Result<String, CliError> {
    value
        .to_offset(time::UtcOffset::UTC)
        .format(&Rfc3339)
        .map_err(|_| CliError { code: "INTERNAL" })
}

fn command_name(args: &[String]) -> &'static str {
    match args.first().map(String::as_str) {
        Some("evidence") => "evidence",
        Some("journal") => "journal",
        Some("policy-digest") => "policy-digest",
        Some("authority") => "authority",
        Some("receipt") => "receipt",
        Some("outcomes") => "outcomes",
        Some("safety-manifest") => "safety-manifest",
        Some("safety-journal") => "safety-journal",
        _ => "unknown",
    }
}

fn requested_format(args: &[String]) -> Option<OutputFormat> {
    args.windows(2)
        .find(|pair| pair[0] == "--format")
        .and_then(|pair| match pair[1].as_str() {
            "json" => Some(OutputFormat::Json),
            "text" => Some(OutputFormat::Text),
            _ => None,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_parser_rejects_unknown_and_duplicate_options() {
        let unknown = vec![
            "policy-digest".into(),
            "--policy".into(),
            "policy.json".into(),
            "--trust-me".into(),
        ];
        assert_eq!(parse_command(&unknown).unwrap_err().code, "USAGE");

        let duplicate = vec![
            "policy-digest".into(),
            "--policy".into(),
            "one.json".into(),
            "--policy".into(),
            "two.json".into(),
        ];
        assert_eq!(parse_command(&duplicate).unwrap_err().code, "USAGE");
    }

    #[test]
    fn parses_text_and_json_output_modes() {
        let args = vec![
            "policy-digest".into(),
            "--policy".into(),
            "policy.json".into(),
            "--format".into(),
            "json".into(),
        ];
        assert_eq!(parse_command(&args).unwrap().1, OutputFormat::Json);
    }

    /// Verifies the first receipt of a committed Claude Code hook evidence
    /// set as `verify.sh` does, with the verifier clock fixed at `now`.
    fn verify_committed_set(set: &str, now: &str) -> Result<Summary, CliError> {
        verify_committed_set_with(set, now, false)
    }

    fn verify_committed_set_with(
        set: &str,
        now: &str,
        require_decision_time: bool,
    ) -> Result<Summary, CliError> {
        let set = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/claude-code-hook/evidence")
            .join(set);
        let mut receipts = fs::read_dir(set.join("evidence"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        receipts.sort();
        execute(
            Command::Evidence {
                evidence: receipts[0].clone(),
                attester_pin: set.join("attester-public-key.hex"),
                issuer_pins: Some(set.join("issuer-pins.jsonl")),
                require_intent: true,
                require_decision_time,
                policy: Some(set.join("policy.json")),
            },
            OffsetDateTime::parse(now, &Rfc3339).unwrap(),
        )
    }

    #[test]
    fn committed_sets_record_no_decision_time_and_use_the_verifier_clock() {
        // 03 (authority until 2036) verifies on 2027-02-01.
        let summary =
            verify_committed_set("03-bundle-demo-reproducible", "2027-02-01T00:00:00Z").unwrap();
        assert_eq!(
            summary.details["authority_checked_at"],
            "2027-02-01T00:00:00Z"
        );
        assert_eq!(
            summary.details["authority_checked_at_source"],
            "verifier_clock"
        );

        // 04 and 05 are v1 receipts without `decided_at`: no signed time to
        // check against, so they keep the verifier-clock behaviour and stop
        // verifying on 2027-01-29, when their issuer pin and authority
        // expire. The pin is checked first, hence TRUST_STORE_FAIL.
        for set in ["04-sesion-real-bloqueada-web-fetch", "05-sesion-real-final"] {
            let summary = verify_committed_set(set, "2027-01-29T00:00:00Z").unwrap();
            assert_eq!(
                summary.details["authority_checked_at_source"],
                "verifier_clock"
            );
            assert_eq!(
                verify_committed_set(set, "2027-02-01T00:00:00Z")
                    .unwrap_err()
                    .code,
                "TRUST_STORE_FAIL"
            );
        }
    }

    #[test]
    fn require_decision_time_rejects_committed_sets_without_decided_at() {
        // 03 holds v4 receipts without HighAssurance metadata, 04 and 05 v1
        // receipts. None records a signed decision time.
        for set in [
            "03-bundle-demo-reproducible",
            "04-sesion-real-bloqueada-web-fetch",
            "05-sesion-real-final",
        ] {
            assert_eq!(
                verify_committed_set_with(set, "2026-11-01T00:00:00Z", true)
                    .unwrap_err()
                    .code,
                "DECISION_TIME_MISSING"
            );
            // Without the flag the result is unchanged.
            assert!(verify_committed_set_with(set, "2026-11-01T00:00:00Z", false).is_ok());
        }
    }

    #[test]
    fn require_decision_time_is_only_accepted_by_the_evidence_command() {
        let journal = vec![
            "journal".into(),
            "--journal".into(),
            "chain.jsonl".into(),
            "--attester-pin".into(),
            "pin.hex".into(),
            "--require-decision-time".into(),
        ];
        assert_eq!(parse_command(&journal).unwrap_err().code, "USAGE");
    }
}
