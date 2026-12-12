------------------------- MODULE MCDaemonLifecycle -------------------------
(***************************************************************************)
(* What the daemon lifecycle model must satisfy (#1227), checked by TLC    *)
(* through scripts/tlc.sh. Frozen (verification/frozen.txt): changing a    *)
(* property or the bounds in MCDaemonLifecycle.cfg needs the owner's       *)
(* `property-change` label.                                                *)
(*                                                                         *)
(* Shutdown always completes; no tick takes effect after it, nor in a      *)
(* daemon that never held the lock; a client eventually reconnects after   *)
(* a restart.                                                              *)
(***************************************************************************)
EXTENDS DaemonLifecycle

\* Every slot that has started holding the lock and the socket, until it has drained.
Holding == {"Serve", "Hooked", "Drain"}

TypeOK ==
    /\ lock \in Slots \cup {None}
    /\ socket \in Slots \cup {None}
    /\ spawned \subseteq Slots
    /\ conns \subseteq Clients
    /\ stops \in 0..MaxStops
    /\ ticks \in 0..MaxTicks
    /\ watch \in [Slots -> {"off", "running", "stopping", "stopped"}]
    /\ tick \in [Slots -> {"none", "collecting", "applying"}]

\* At most one daemon serves at a time, and it is the one holding the lock and the socket.
SingleInstance ==
    \A s \in Slots : pc[s] \in Holding => lock = s /\ socket = s

\* No tick takes effect once its daemon's watch has been shut down.
NoTickAfterShutdown == ~late

\* A daemon that was refused the lock, or has released it, never ticks.
OnlyTheLockHolderTicks == ~stray

\* Shutdown, once begun, always completes: the watch stops and the daemon drains and exits.
ShutdownCompletes == \A s \in Slots : closing[s] ~> pc[s] = "Done"

\* A client without a connection, after a restart or a hang-up, eventually has a served one.
Reconnects == \A c \in Clients : pc[c] = "Dial" ~> (pc[c] = "Connected" /\ c \in conns)
=============================================================================
