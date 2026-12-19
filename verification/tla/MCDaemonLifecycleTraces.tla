---------------------- MODULE MCDaemonLifecycleTraces ----------------------
(***************************************************************************)
(* The recorded daemon traces (DaemonLifecycleTraces.tla, written by the   *)
(* daemon's tests) replayed against DaemonLifecycle (#1227), with the      *)
(* model's invariants checked along each. Frozen (verification/frozen.txt) *)
(* with its .cfg; the traces themselves are regenerated, not frozen.       *)
(***************************************************************************)
EXTENDS DaemonLifecycleTrace, DaemonLifecycleTraces

TypeOK ==
    /\ lock \in Slots \cup {None}
    /\ socket \in Slots \cup {None}
    /\ spawned \subseteq Slots
    /\ conns \subseteq Clients
    /\ stops \in 0..MaxStops
    /\ ticks \in 0..MaxTicks

SingleInstance ==
    \A s \in Slots : pc[s] \in {"Serve", "Hooked", "Drain"} => lock = s /\ socket = s

NoTickAfterShutdown == ~late

OnlyTheLockHolderTicks == ~stray
=============================================================================
