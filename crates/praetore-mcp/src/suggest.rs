//! `praetore-mcp policy suggest`: a first set of rules for one MCP server,
//! from what its `tools/list` says. Reading tools get an ALLOW rule, tools
//! that look like they change something get a REQUIRE_APPROVAL rule, and
//! the rest get no rule (default deny).
//!
//! A suggestion is a starting point for a person to read, not a judgment of
//! what a tool does. Its two sources are the tool's name and the MCP tool
//! annotations (`readOnlyHint`, `destructiveHint`), which the server writes
//! about itself. Neither is evidence, so the fold is one-sided:
//!
//! **The most restrictive signal wins.** Any sign that a tool changes
//! something makes it [`Class::Risky`], whatever else says it only reads.
//! No signal can turn a risky tool into an allowed one.

use crate::coverage::ToolInfo;
use crate::policy::{self, Outcome, RuleSpec, ToolCoverage};
use praetore_core::{Policy, PolicyEffect, PolicyRule};

/// What a tool looks like from its name and annotations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Only signs of reading: suggested ALLOW.
    Read,
    /// A sign that it changes something: suggested REQUIRE_APPROVAL.
    Risky,
    /// No sign either way: no rule, so default deny.
    Unknown,
}

/// A word in a tool name that means the tool changes something, sends
/// something out or runs something.
const RISKY_WORDS: &[&str] = &[
    "add",
    "append",
    "apply",
    "approve",
    "cancel",
    "commit",
    "copy",
    "create",
    "delete",
    "deploy",
    "destroy",
    "drop",
    "edit",
    "erase",
    "eval",
    "exec",
    "execute",
    "grant",
    "insert",
    "install",
    "kill",
    "merge",
    "modify",
    "move",
    "overwrite",
    "patch",
    "pay",
    "post",
    "publish",
    "purge",
    "push",
    "put",
    "remove",
    "rename",
    "replace",
    "reset",
    "restart",
    "restore",
    "revoke",
    "rm",
    "run",
    "save",
    "send",
    "set",
    "shell",
    "spawn",
    "start",
    "stop",
    "transfer",
    "truncate",
    "uninstall",
    "update",
    "upload",
    "wipe",
    "write",
];

/// A first word of a tool name that means the tool reads.
const READ_VERBS: &[&str] = &[
    "cat", "check", "count", "describe", "diff", "fetch", "find", "get", "head", "info", "list",
    "lookup", "ls", "read", "search", "show", "stat", "status", "tail", "tree", "view",
];

/// The lowercase words of a tool name: split at every character that is not
/// a letter or digit and at each lower-to-upper step (`deleteFile`).
pub fn words(name: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut previous_lower = false;
    for character in name.chars() {
        if !character.is_alphanumeric() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            previous_lower = false;
            continue;
        }
        if character.is_uppercase() && previous_lower && !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
        previous_lower = character.is_lowercase() || character.is_numeric();
        current.extend(character.to_lowercase());
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// The class of a tool and, in a few words, the signal that decided it.
pub fn classify(tool: &ToolInfo) -> (Class, String) {
    let words = words(&tool.name);
    let risky_word = words
        .iter()
        .find(|word| RISKY_WORDS.contains(&word.as_str()));
    // Every sign of a change is looked at before any sign of reading.
    if tool.destructive_hint == Some(true) {
        return (Class::Risky, "the server marks it destructive".into());
    }
    if tool.read_only_hint == Some(false) {
        return (Class::Risky, "the server says it is not read-only".into());
    }
    if let Some(word) = risky_word {
        return (Class::Risky, format!("its name has the word {word:?}"));
    }
    if tool.read_only_hint == Some(true) {
        return (Class::Read, "the server marks it read-only".into());
    }
    if let Some(verb) = words
        .first()
        .filter(|word| READ_VERBS.contains(&word.as_str()))
    {
        return (Class::Read, format!("its name starts with {verb:?}"));
    }
    (Class::Unknown, "no sign of what it does".into())
}

/// What `suggest` proposes for one tool.
#[derive(Debug, Clone, PartialEq)]
pub enum Proposal {
    /// A new rule with this effect.
    Rule(Outcome, PolicyRule),
    /// Left to default deny.
    NoRule,
    /// The policy already decides this tool, or the gate handles it before
    /// any rule: nothing is proposed.
    Kept(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Suggestion {
    pub tool: String,
    pub class: Class,
    pub why: String,
    pub proposal: Proposal,
}

/// The id of the rule suggested for `tool` of `server`.
pub fn rule_id(server: &str, tool: &str) -> String {
    format!("suggested-{server}-{tool}")
}

/// One suggestion per tool, in the server's order. A tool the policy
/// already decides without looking at arguments keeps its rules.
pub fn suggest(
    policy: &Policy,
    server: &str,
    tools: &[ToolInfo],
) -> Result<Vec<Suggestion>, String> {
    let names: Vec<String> = tools.iter().map(|tool| tool.name.clone()).collect();
    let coverage = policy::coverage(policy, server, &names);
    tools
        .iter()
        .zip(&coverage)
        .map(|(tool, covered)| {
            let (class, why) = classify(tool);
            Ok(Suggestion {
                tool: tool.name.clone(),
                class,
                why,
                proposal: proposal(policy, server, tool, class, covered)?,
            })
        })
        .collect()
}

fn proposal(
    policy: &Policy,
    server: &str,
    tool: &ToolInfo,
    class: Class,
    covered: &ToolCoverage,
) -> Result<Proposal, String> {
    if let Some(note) = covered.note.filter(|_| covered.outcome.is_none()) {
        return Ok(Proposal::Kept(note.to_owned()));
    }
    if !covered.rules.is_empty() {
        return Ok(Proposal::Kept(format!(
            "already decided by {}",
            covered.rules.join(", ")
        )));
    }
    let (outcome, effect) = match class {
        Class::Read => (Outcome::Allow, PolicyEffect::Allow),
        Class::Risky => (Outcome::RequireApproval, PolicyEffect::RequireApproval),
        Class::Unknown => return Ok(Proposal::NoRule),
    };
    let id = rule_id(server, &tool.name);
    if policy.rules.iter().any(|rule| rule.id == id) {
        return Ok(Proposal::Kept(format!("a rule named {id} already exists")));
    }
    let rule = policy::build_rule(
        effect,
        &RuleSpec {
            stage: policy::Stage::Call,
            id,
            server: Some(server.to_owned()),
            tool: Some(tool.name.clone()),
            args: Vec::new(),
            detect: Vec::new(),
            any_tool: false,
        },
    )?;
    Ok(Proposal::Rule(outcome, rule))
}

/// The rules of the suggestions, in order.
pub fn rules(suggestions: &[Suggestion]) -> Vec<PolicyRule> {
    suggestions
        .iter()
        .filter_map(|suggestion| match &suggestion.proposal {
            Proposal::Rule(_, rule) => Some(rule.clone()),
            Proposal::NoRule | Proposal::Kept(_) => None,
        })
        .collect()
}

/// The table `policy suggest` prints.
pub fn render(server: &str, suggestions: &[Suggestion]) -> String {
    let shown = crate::proxy::display_safe;
    let mut out = format!(
        "server {:?}: {} tool(s)\n{:<28} {:<17} WHY\n",
        shown(server),
        suggestions.len(),
        "TOOL",
        "SUGGESTED",
    );
    let mut counts = [0usize; 4];
    for suggestion in suggestions {
        let (label, why, slot) = match &suggestion.proposal {
            Proposal::Rule(outcome, _) => (
                outcome.label(),
                suggestion.why.clone(),
                usize::from(*outcome != Outcome::Allow),
            ),
            Proposal::NoRule => ("no rule (DENY)", suggestion.why.clone(), 2),
            Proposal::Kept(reason) => ("unchanged", reason.clone(), 3),
        };
        counts[slot] += 1;
        out.push_str(&format!(
            "{:<28} {:<17} {}\n",
            shown(&suggestion.tool),
            label,
            shown(&why)
        ));
    }
    out.push_str(&format!(
        "\n{} ALLOW, {} REQUIRE_APPROVAL, {} left to default deny, {} unchanged\n",
        counts[0], counts[1], counts[2], counts[3]
    ));
    out.push_str(
        "These are suggestions from tool names and from what the server says about itself (MCP annotations). They are not a review of what each tool does: read the table before you apply it. Any sign that a tool changes something wins over every sign that it only reads.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use praetore_core::Policy;

    fn tool(name: &str, read_only: Option<bool>, destructive: Option<bool>) -> ToolInfo {
        ToolInfo {
            name: name.to_owned(),
            read_only_hint: read_only,
            destructive_hint: destructive,
        }
    }

    fn class_of(name: &str) -> Class {
        classify(&tool(name, None, None)).0
    }

    fn empty_policy() -> Policy {
        Policy::new_v2("test", 1, vec![]).with_mission_actions([crate::store::ACTION_TYPE])
    }

    #[test]
    fn a_name_is_split_at_separators_and_at_camel_case() {
        assert_eq!(words("delete_file"), ["delete", "file"]);
        assert_eq!(words("deleteFile"), ["delete", "file"]);
        assert_eq!(words("fs.write-text/v2"), ["fs", "write", "text", "v2"]);
        assert_eq!(words("HTTPGet"), ["httpget"]);
        assert_eq!(words("__"), Vec::<String>::new());
    }

    #[test]
    fn names_alone_give_the_three_classes() {
        for name in [
            "read_file",
            "list_directory",
            "get_file_info",
            "search_files",
            "directory_tree_x",
        ] {
            let expected = if name == "directory_tree_x" {
                Class::Unknown
            } else {
                Class::Read
            };
            assert_eq!(class_of(name), expected, "{name}");
        }
        for name in [
            "write_file",
            "append_file",
            "edit_file",
            "create_directory",
            "move_file",
            "copy_file",
            "delete_file",
            "run_query",
            "sendEmail",
            // A reading first word does not outweigh a risky one after it.
            "get_or_create_user",
            "list_and_delete",
        ] {
            assert_eq!(class_of(name), Class::Risky, "{name}");
        }
        for name in ["echo", "query", "frobnicate", "settings", "reader"] {
            assert_eq!(class_of(name), Class::Unknown, "{name}");
        }
    }

    /// Every combination of name and annotations: once any sign of a change
    /// is present, the class is Risky, and nothing else changes that.
    #[test]
    fn any_sign_of_a_change_wins_over_every_sign_of_reading() {
        let hints = [None, Some(false), Some(true)];
        for name in ["read_file", "delete_file", "frobnicate"] {
            for read_only in hints {
                for destructive in hints {
                    let risky_sign = destructive == Some(true)
                        || read_only == Some(false)
                        || name == "delete_file";
                    let (class, why) = classify(&tool(name, read_only, destructive));
                    assert_eq!(
                        class == Class::Risky,
                        risky_sign,
                        "{name} readOnly={read_only:?} destructive={destructive:?}: {why}"
                    );
                }
            }
        }
        // The server calling a deleting tool read-only does not allow it.
        assert_eq!(
            classify(&tool("purge_cache", Some(true), None)).0,
            Class::Risky
        );
        assert_eq!(
            classify(&tool("read_file", Some(true), Some(true))).0,
            Class::Risky
        );
    }

    #[test]
    fn each_class_gets_its_effect_and_unknown_gets_no_rule() {
        let tools = [
            tool("read_file", None, None),
            tool("delete_file", None, None),
            tool("frobnicate", None, None),
        ];
        let suggestions = suggest(&empty_policy(), "fs", &tools).unwrap();
        let effects: Vec<Option<(Outcome, PolicyEffect)>> = suggestions
            .iter()
            .map(|suggestion| match &suggestion.proposal {
                Proposal::Rule(outcome, rule) => Some((*outcome, rule.effect.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(
            effects,
            [
                Some((Outcome::Allow, PolicyEffect::Allow)),
                Some((Outcome::RequireApproval, PolicyEffect::RequireApproval)),
                None,
            ]
        );
        assert_eq!(suggestions[2].proposal, Proposal::NoRule);
        let ids: Vec<String> = rules(&suggestions).into_iter().map(|r| r.id).collect();
        assert_eq!(ids, ["suggested-fs-read_file", "suggested-fs-delete_file"]);
    }

    /// The suggested rules, once in the policy, decide what the table said,
    /// and a second run proposes nothing for those tools.
    #[test]
    fn applied_suggestions_decide_what_was_shown_and_are_not_proposed_again() {
        let tools = [
            tool("read_file", None, None),
            tool("delete_file", None, None),
            tool("frobnicate", None, None),
        ];
        let policy = empty_policy();
        let first = suggest(&policy, "fs", &tools).unwrap();
        let text = policy::add_rules(&policy, rules(&first)).unwrap();
        let applied = Policy::from_json(&text).unwrap();
        assert_eq!(
            applied.version,
            policy.version + 1,
            "one change, one version"
        );

        let names: Vec<String> = tools.iter().map(|t| t.name.clone()).collect();
        let outcomes: Vec<Option<Outcome>> = policy::coverage(&applied, "fs", &names)
            .into_iter()
            .map(|covered| covered.outcome)
            .collect();
        assert_eq!(
            outcomes,
            [
                Some(Outcome::Allow),
                Some(Outcome::RequireApproval),
                Some(Outcome::Deny)
            ]
        );
        // Another server's tools of the same name are not covered.
        assert!(
            policy::coverage(&applied, "other", &names)
                .iter()
                .all(|covered| covered.outcome == Some(Outcome::Deny))
        );

        let second = suggest(&applied, "fs", &tools).unwrap();
        assert!(rules(&second).is_empty(), "{second:?}");
        assert!(matches!(second[0].proposal, Proposal::Kept(_)));
        assert!(matches!(second[1].proposal, Proposal::Kept(_)));
        assert_eq!(second[2].proposal, Proposal::NoRule);
    }

    #[test]
    fn a_tool_the_policy_already_decides_keeps_its_rule() {
        let policy = empty_policy();
        let deny = policy::build_rule(
            PolicyEffect::Deny,
            &RuleSpec {
                stage: policy::Stage::Call,
                id: "no-reads".into(),
                server: Some("fs".into()),
                tool: Some("read_file".into()),
                args: Vec::new(),
                detect: Vec::new(),
                any_tool: false,
            },
        )
        .unwrap();
        let policy = Policy::from_json(&policy::add_rules(&policy, vec![deny]).unwrap()).unwrap();
        let suggestions = suggest(&policy, "fs", &[tool("read_file", Some(true), None)]).unwrap();
        assert_eq!(
            suggestions[0].proposal,
            Proposal::Kept("already decided by no-reads".into())
        );
        assert!(rules(&suggestions).is_empty());
    }

    #[test]
    fn a_safety_named_tool_gets_no_suggestion() {
        let suggestions = suggest(
            &empty_policy(),
            "fs",
            &[tool("safety_stop", Some(true), None)],
        )
        .unwrap();
        assert!(
            matches!(suggestions[0].proposal, Proposal::Kept(_)),
            "{suggestions:?}"
        );
        assert!(rules(&suggestions).is_empty());
    }

    #[test]
    fn the_table_counts_each_kind_and_says_what_a_suggestion_is() {
        let tools = [
            tool("read_file", None, None),
            tool("delete_file", None, None),
            tool("frobnicate", None, None),
        ];
        let text = render("fs", &suggest(&empty_policy(), "fs", &tools).unwrap());
        assert!(
            text.contains(
                "read_file                    ALLOW             its name starts with \"read\""
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "delete_file                  REQUIRE_APPROVAL  its name has the word \"delete\""
            ),
            "{text}"
        );
        assert!(
            text.contains("frobnicate                   no rule (DENY)    no sign of what it does"),
            "{text}"
        );
        assert!(
            text.contains("1 ALLOW, 1 REQUIRE_APPROVAL, 1 left to default deny, 0 unchanged"),
            "{text}"
        );
        assert!(
            text.contains("They are not a review of what each tool does"),
            "{text}"
        );
    }
}
