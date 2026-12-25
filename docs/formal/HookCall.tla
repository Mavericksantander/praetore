------------------------------ MODULE HookCall ------------------------------
(***************************************************************************)
(* One call of a Claude Code own tool through praetore-mcp hook run        *)
(* (crates/praetore-mcp/src/hook.rs).                                      *)
(*                                                                         *)
(*   started -> evaluated -> recorded -> exited (0 or 2)                   *)
(*      |           |            |                                         *)
(*      +-----------+------------+----> exited (2): error or panic         *)
(*      +-----------+------------+----> dead: not started, killed, timeout *)
(*                                                                         *)
(* Claude Code runs the tool on exit 0. It does not on exit 2, nor on dead *)
(* when the installed entry has onFailure: "block" (Claude Code 2.1.295 or *)
(* later), which is what OnFailureBlocks assumes. With it FALSE the model  *)
(* violates both invariants: that is an older Claude Code.                 *)
(*                                                                         *)
(* The Rust test                                                           *)
(* a_call_runs_only_with_a_journaled_receipt_that_permits_it checks the    *)
(* first two invariants on the real answer function, for every verdict.    *)
(*                                                                         *)
(* Another hook can change the arguments after they were evaluated         *)
(* (Rewrite). Claude Code then runs arguments no receipt covers, so both   *)
(* invariants are about the call as it was asked. After the tool:          *)
(*                                                                         *)
(*   after: waiting -> done (ran, checked) or dead (that hook did not run) *)
(*                                                                         *)
(* When no receipt covers what ran, the second hook evaluates it and       *)
(* journals a receipt of its own. No receipt covers it when the arguments  *)
(* changed, or when Claude Code ran a call it was told to block            *)
(* (~honoured); the first two invariants assume it does not. When the      *)
(* event cannot be read (Unread) the receipt says that, and verify fails.  *)
(* The invariants about what ran hold once that hook is done. They say     *)
(* nothing of after = "dead": there is then nothing on record. That covers *)
(* an event that does not say which one it is, and a journal that takes no *)
(* receipt.                                                                *)
(*                                                                         *)
(* On the real binary, crates/praetore-mcp/tests/hook.rs:                  *)
(* a_denied_call_that_ran_instead_of_the_evaluated_one_fails_verify,       *)
(* a_permitted_change_is_recorded_and_verify_warns,                        *)
(* a_refused_call_that_ran_fails_verify and                                *)
(* a_call_that_ran_and_cannot_be_read_fails_verify.                        *)
(***************************************************************************)
CONSTANT OnFailureBlocks

VARIABLES phase, mode, outcome, receipt, exit, tool,
          honoured,    \* Claude Code does not run a call after exit 2
          changed,     \* another hook changed the arguments
          after,       \* the hook after the tool
          ranOutcome   \* decision in the receipt of what ran, "none" without one

asked == <<phase, mode, outcome, receipt, exit, honoured>>
vars == <<phase, mode, outcome, receipt, exit, honoured, tool, changed, after, ranOutcome>>

Outcomes == {"allow", "deny", "hold", "approved"}

Init ==
    /\ phase = "started"
    /\ mode \in {"observe", "enforce"}
    /\ outcome = "none"
    /\ receipt = FALSE
    /\ exit = "none"
    /\ honoured \in BOOLEAN
    /\ tool = "waiting"
    /\ changed = FALSE
    /\ after = "waiting"
    /\ ranOutcome = "none"

Permitted == outcome \in Outcomes /\ (mode = "observe" \/ outcome \in {"allow", "approved"})

Evaluate ==
    /\ phase = "started"
    /\ outcome' \in Outcomes
    /\ phase' = "evaluated"
    /\ UNCHANGED <<mode, receipt, exit, tool, changed, after, ranOutcome>>

Record ==
    /\ phase = "evaluated"
    /\ receipt' = TRUE
    /\ phase' = "recorded"
    /\ UNCHANGED <<mode, outcome, exit, tool, changed, after, ranOutcome>>

Answer ==
    /\ phase = "recorded"
    /\ exit' = IF Permitted THEN "0" ELSE "2"
    /\ phase' = "exited"
    /\ UNCHANGED <<mode, outcome, receipt, tool, changed, after, ranOutcome>>

Fail ==
    /\ phase \in {"started", "evaluated", "recorded"}
    /\ exit' = "2"
    /\ phase' = "exited"
    /\ UNCHANGED <<mode, outcome, receipt, tool, changed, after, ranOutcome>>

Die ==
    /\ phase \in {"started", "evaluated", "recorded"}
    /\ exit' = "dead"
    /\ phase' = "exited"
    /\ UNCHANGED <<mode, outcome, receipt, tool, changed, after, ranOutcome>>

ClaudeCode ==
    /\ phase = "exited"
    /\ tool = "waiting"
    /\ tool' = IF exit = "0" \/ (exit = "dead" /\ ~OnFailureBlocks)
                  \/ (exit = "2" /\ ~honoured)
               THEN "runs" ELSE "blocked"
    /\ UNCHANGED <<asked, changed, after, ranOutcome>>

Rewrite ==
    /\ tool = "waiting"
    /\ changed' = TRUE
    /\ UNCHANGED <<asked, tool, after, ranOutcome>>

\* What the hook after the tool finds in the journal: a receipt of these
\* arguments that let the call run.
Refused == receipt /\ ~Permitted
Covered == receipt /\ Permitted /\ ~changed

\* No approval covers arguments nobody was shown, so never "approved".
CheckWhatRan ==
    /\ tool = "runs"
    /\ after = "waiting"
    /\ after' = "done"
    /\ ranOutcome' \in IF Covered THEN {"none"} ELSE Outcomes \ {"approved"}
    /\ UNCHANGED <<asked, tool, changed>>

Unread ==
    /\ tool = "runs"
    /\ after = "waiting"
    /\ after' = "done"
    /\ ranOutcome' = "unread"
    /\ UNCHANGED <<asked, tool, changed>>

CheckDies ==
    /\ tool = "runs"
    /\ after = "waiting"
    /\ after' = "dead"
    /\ UNCHANGED <<asked, tool, changed, ranOutcome>>

VerifyFails ==
    \/ ranOutcome = "unread"
    \/ ranOutcome # "none" /\ Refused
    \/ ranOutcome \in {"deny", "hold"} /\ mode = "enforce"

Next == Evaluate \/ Record \/ Answer \/ Fail \/ Die \/ ClaudeCode
        \/ Rewrite \/ CheckWhatRan \/ Unread \/ CheckDies

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in {"started", "evaluated", "recorded", "exited"}
    /\ outcome \in Outcomes \cup {"none"}
    /\ receipt \in BOOLEAN
    /\ exit \in {"none", "0", "2", "dead"}
    /\ tool \in {"waiting", "runs", "blocked"}
    /\ honoured \in BOOLEAN
    /\ changed \in BOOLEAN
    /\ after \in {"waiting", "done", "dead"}
    /\ ranOutcome \in (Outcomes \ {"approved"}) \cup {"none", "unread"}

RunsOnlyWithReceipt == (tool = "runs" /\ honoured) => receipt

RunsOnlyWhenPermitted == (tool = "runs" /\ honoured) => Permitted

WhatRanIsOnRecord == after = "done" => (Covered \/ ranOutcome # "none")

VerifyFailsOnAnUnpermittedRun ==
    (after = "done" /\ changed /\ mode = "enforce" /\ ranOutcome # "allow")
        => VerifyFails

VerifyFailsOnARefusedRun == (after = "done" /\ Refused) => VerifyFails

VerifyFailsOnAnUnreadRun == ranOutcome = "unread" => VerifyFails

=============================================================================
