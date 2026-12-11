-------------------------- MODULE ResultInspection --------------------------
(***************************************************************************)
(* The life of one forwarded tools/call in praetore-mcp wrap, from the     *)
(* moment the client thread records it (responses::Pending::insert_all)   *)
(* to what reaches the client for its response                            *)
(* (responses::handle_server_line).                                        *)
(*                                                                         *)
(* Inspecting is whether the policy declares mcp.tools/result (`policy    *)
(* inspect-results`). The server may answer with a strict JSON line, or   *)
(* with a line that is not strict JSON (invalid, or a duplicated key).    *)
(* A strict answer is evaluated: the evaluator may fail, the receipt may  *)
(* fail to reach the journal, or the receipt says ALLOW or DENY.          *)
(*                                                                         *)
(* Not model-checked: TLC is not installed locally or in CI. The Rust     *)
(* tests in responses.rs (unit) and tests/responses.rs (wrap end to end)  *)
(* check each transition below on the real code.                          *)
(***************************************************************************)

CONSTANTS Modes

VARIABLES mode, inspecting, phase, receipt, delivered

vars == <<mode, inspecting, phase, receipt, delivered>>

Init ==
    /\ mode \in Modes
    /\ inspecting \in BOOLEAN
    /\ phase = "pending"
    /\ receipt = "none"
    /\ delivered = "none"

\* Inspection off: the evaluator returns Ok(None), the line is relayed.
RelayUnread ==
    /\ phase = "pending"
    /\ ~inspecting
    /\ phase' = "done"
    /\ delivered' = "original"
    /\ UNCHANGED <<mode, inspecting, receipt>>

\* A strict JSON response is evaluated and its receipt is written.
Evaluate ==
    /\ phase = "pending"
    /\ inspecting
    /\ phase' = "inspected"
    /\ receipt' \in {"allow", "deny", "error", "unjournaled"}
    /\ UNCHANGED <<mode, inspecting, delivered>>

Decide ==
    /\ phase = "inspected"
    /\ phase' = "done"
    /\ delivered' =
         CASE receipt = "allow" -> "original"
           [] receipt = "deny" /\ mode = "observe" -> "original"
           [] OTHER -> "withheld"
    /\ UNCHANGED <<mode, inspecting, receipt>>

\* A line that is not strict JSON names the pending id.
Unreadable ==
    /\ phase = "pending"
    /\ inspecting
    /\ phase' = "done"
    /\ delivered' = IF mode = "enforce" THEN "withheld" ELSE "original"
    /\ UNCHANGED <<mode, inspecting, receipt>>

Next == RelayUnread \/ Evaluate \/ Decide \/ Unreadable

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ mode \in Modes
    /\ inspecting \in BOOLEAN
    /\ phase \in {"pending", "inspected", "done"}
    /\ receipt \in {"none", "allow", "deny", "error", "unjournaled"}
    /\ delivered \in {"none", "original", "withheld"}

(* The invariant this flow protects: in enforce, with inspection on, the  *)
(* server's response reaches the client only with a journaled ALLOW      *)
(* receipt for it.                                                        *)
EnforceRelaysOnlyAllowed ==
    (mode = "enforce" /\ inspecting /\ delivered = "original")
        => receipt = "allow"

(* In either mode, a response that was evaluated reaches the client only *)
(* with a journaled receipt: an evaluation or journal error withholds it. *)
EvaluatedRelaysOnlyWithReceipt ==
    (receipt # "none" /\ delivered = "original")
        => receipt \in {"allow", "deny"}

=============================================================================
