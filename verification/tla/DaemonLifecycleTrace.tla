------------------------ MODULE DaemonLifecycleTrace ------------------------
(***************************************************************************)
(* Trace validation for DaemonLifecycle (#1227): replays the events the    *)
(* daemon's tests record from the real server, tick loop and               *)
(* `ensure_running` (crates/daemon/src/lifecycle/trace_tests.rs, compared  *)
(* with DaemonLifecycleTraces.tla) as steps of the algorithm. Every event  *)
(* is one step of the named process, and every step is an event, so a      *)
(* trace the algorithm cannot produce leaves TLC with no next state: TLC   *)
(* reports a deadlock at the first event the model refuses. After the last *)
(* event the trace stutters. Frozen (verification/frozen.txt), with        *)
(* MCDaemonLifecycleTraces.                                                *)
(***************************************************************************)
EXTENDS DaemonLifecycle, Sequences

\* Name -> sequence of [p |-> process id, e |-> event] (a spawn also names its slot, s).
CONSTANT Traces

VARIABLES trace, i

\* The step of process ev.p that ev records.
Observed(ev) ==
    LET p == ev.p IN
    CASE ev.e = "start"     -> Start(p) /\ pc'[p] = "Serve"
      [] ev.e = "refused"   -> Start(p) /\ pc'[p] = "Done"
      [] ev.e = "closing"   -> Serve(p)
      [] ev.e = "hooked"    -> Hooked(p)
      [] ev.e = "stopped"   -> Drain(p)
      [] ev.e = "tick"      -> TickStart(p)
      [] ev.e = "checked"   -> TickCheck(p) /\ pc'[p] = "TickApply"
      [] ev.e = "cancelled" -> TickCheck(p) /\ pc'[p] = "TickStart"
      [] ev.e = "applied"   -> TickApply(p)
      [] ev.e = "nodaemon"  -> Dial(p) /\ pc'[p] = "Spawn"
      [] ev.e = "spawn"     -> Spawn(p) /\ mine'[p] = ev.s
      [] ev.e = "poll"      -> Poll(p) /\ pc'[p] = "Poll"
      [] ev.e = "timeout"   -> Poll(p) /\ pc'[p] = "Dial"
      [] ev.e = "dial"      -> (Dial(p) \/ Poll(p)) /\ pc'[p] = "Connected" /\ p \in conns'
      [] ev.e = "reply"     -> Connected(p) /\ pc'[p] = "Connected" /\ stops' = stops
      [] ev.e = "shutdown"  -> Connected(p) /\ stops' = stops + 1
      [] ev.e = "closed"    -> ~Live(p) /\ Connected(p) /\ pc'[p] = "Dial"
      [] ev.e = "hangup"    -> Live(p) /\ Connected(p) /\ pc'[p] = "Dial"
      [] OTHER              -> FALSE

TraceVars == <<vars, trace, i>>

TraceInit == Init /\ trace \in DOMAIN Traces /\ i = 0

TraceNext ==
    \/ /\ i < Len(Traces[trace])
       /\ Observed(Traces[trace][i + 1])
       /\ i' = i + 1
       /\ UNCHANGED trace
    \/ /\ i = Len(Traces[trace])
       /\ UNCHANGED TraceVars

TraceSpec == TraceInit /\ [][TraceNext]_TraceVars
=============================================================================
