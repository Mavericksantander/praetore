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
(* a_call_runs_only_with_a_journaled_receipt_that_permits_it checks both   *)
(* invariants on the real answer function, for every verdict.              *)
(***************************************************************************)
CONSTANT OnFailureBlocks

VARIABLES phase, mode, outcome, receipt, exit, tool

vars == <<phase, mode, outcome, receipt, exit, tool>>

Outcomes == {"allow", "deny", "hold", "approved"}

Init ==
    /\ phase = "started"
    /\ mode \in {"observe", "enforce"}
    /\ outcome = "none"
    /\ receipt = FALSE
    /\ exit = "none"
    /\ tool = "waiting"

Permitted == outcome \in Outcomes /\ (mode = "observe" \/ outcome \in {"allow", "approved"})

Evaluate ==
    /\ phase = "started"
    /\ outcome' \in Outcomes
    /\ phase' = "evaluated"
    /\ UNCHANGED <<mode, receipt, exit, tool>>

Record ==
    /\ phase = "evaluated"
    /\ receipt' = TRUE
    /\ phase' = "recorded"
    /\ UNCHANGED <<mode, outcome, exit, tool>>

Answer ==
    /\ phase = "recorded"
    /\ exit' = IF Permitted THEN "0" ELSE "2"
    /\ phase' = "exited"
    /\ UNCHANGED <<mode, outcome, receipt, tool>>

Fail ==
    /\ phase \in {"started", "evaluated", "recorded"}
    /\ exit' = "2"
    /\ phase' = "exited"
    /\ UNCHANGED <<mode, outcome, receipt, tool>>

Die ==
    /\ phase \in {"started", "evaluated", "recorded"}
    /\ exit' = "dead"
    /\ phase' = "exited"
    /\ UNCHANGED <<mode, outcome, receipt, tool>>

ClaudeCode ==
    /\ phase = "exited"
    /\ tool = "waiting"
    /\ tool' = IF exit = "0" \/ (exit = "dead" /\ ~OnFailureBlocks)
               THEN "runs" ELSE "blocked"
    /\ UNCHANGED <<phase, mode, outcome, receipt, exit>>

Next == Evaluate \/ Record \/ Answer \/ Fail \/ Die \/ ClaudeCode

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in {"started", "evaluated", "recorded", "exited"}
    /\ outcome \in Outcomes \cup {"none"}
    /\ receipt \in BOOLEAN
    /\ exit \in {"none", "0", "2", "dead"}
    /\ tool \in {"waiting", "runs", "blocked"}

RunsOnlyWithReceipt == tool = "runs" => receipt

RunsOnlyWhenPermitted == tool = "runs" => Permitted

=============================================================================
