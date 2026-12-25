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
(* When what ran is not what was evaluated, the second hook evaluates it   *)
(* and journals a receipt of its own. WhatRanIsOnRecord and                *)
(* VerifyFailsOnAnUnpermittedRun hold once it is done. They say nothing    *)
(* of after = "dead": the change is then not on record. The tests          *)
(* a_denied_call_that_ran_instead_of_the_evaluated_one_fails_verify and    *)
(* a_permitted_change_is_recorded_and_verify_warns are the two outcomes on *)
(* the real binary.                                                        *)
(***************************************************************************)
CONSTANT OnFailureBlocks

VARIABLES phase, mode, outcome, receipt, exit, tool,
          changed,     \* another hook changed the arguments
          after,       \* the hook after the tool
          ranOutcome   \* decision in the receipt of what ran, "none" without one

asked == <<phase, mode, outcome, receipt, exit>>
vars == <<phase, mode, outcome, receipt, exit, tool, changed, after, ranOutcome>>

Outcomes == {"allow", "deny", "hold", "approved"}

Init ==
    /\ phase = "started"
    /\ mode \in {"observe", "enforce"}
    /\ outcome = "none"
    /\ receipt = FALSE
    /\ exit = "none"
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
               THEN "runs" ELSE "blocked"
    /\ UNCHANGED <<asked, changed, after, ranOutcome>>

Rewrite ==
    /\ tool = "waiting"
    /\ changed' = TRUE
    /\ UNCHANGED <<asked, tool, after, ranOutcome>>

\* No approval covers arguments nobody was shown, so never "approved".
CheckWhatRan ==
    /\ tool = "runs"
    /\ after = "waiting"
    /\ after' = "done"
    /\ ranOutcome' \in IF changed THEN Outcomes \ {"approved"} ELSE {"none"}
    /\ UNCHANGED <<asked, tool, changed>>

CheckDies ==
    /\ tool = "runs"
    /\ after = "waiting"
    /\ after' = "dead"
    /\ UNCHANGED <<asked, tool, changed, ranOutcome>>

VerifyFails == ranOutcome \in {"deny", "hold"} /\ mode = "enforce"

Next == Evaluate \/ Record \/ Answer \/ Fail \/ Die \/ ClaudeCode
        \/ Rewrite \/ CheckWhatRan \/ CheckDies

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in {"started", "evaluated", "recorded", "exited"}
    /\ outcome \in Outcomes \cup {"none"}
    /\ receipt \in BOOLEAN
    /\ exit \in {"none", "0", "2", "dead"}
    /\ tool \in {"waiting", "runs", "blocked"}
    /\ changed \in BOOLEAN
    /\ after \in {"waiting", "done", "dead"}
    /\ ranOutcome \in (Outcomes \ {"approved"}) \cup {"none"}

RunsOnlyWithReceipt == tool = "runs" => receipt

RunsOnlyWhenPermitted == tool = "runs" => Permitted

WhatRanIsOnRecord == after = "done" => (changed <=> ranOutcome # "none")

VerifyFailsOnAnUnpermittedRun ==
    (after = "done" /\ changed /\ mode = "enforce" /\ ranOutcome # "allow")
        => VerifyFails

=============================================================================
