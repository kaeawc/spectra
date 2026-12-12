--------------------------- MODULE DaemonLifecycle ---------------------------
(***************************************************************************)
(* The per-user daemon's lifecycle (#1227): clients starting it, the       *)
(* single-instance lock, requests, the host-watch ticks, shutdown and the  *)
(* client's reconnect after a restart.                                     *)
(*                                                                         *)
(* Modelled:                                                               *)
(*  - A daemon slot is one `spectra daemon run` a client spawned           *)
(*    (`lifecycle::ensure_running`). It takes the lock and binds the       *)
(*    socket, or exits "already running"; then it starts the host watch    *)
(*    (`Server::on_start`) and serves until a client's `daemon.shutdown`   *)
(*    or the idle timeout (no connection). Shutdown fires the closing      *)
(*    signal and the hooks: the watch hook raises the loop's stop and      *)
(*    waits for the tick in flight (`stop_and_wait`). Then the server      *)
(*    drains its connections, removes the socket and releases the lock.    *)
(*  - The watch's ticker (`hostwatch::ticker::tick_loop`) starts a tick,   *)
(*    the tick collects, checks its cancellation, and only then takes      *)
(*    effect: the check and the effect are two steps, as in the code.      *)
(*  - A client dials; with no daemon it spawns one and polls the socket    *)
(*    until one answers. A connection made while the daemon is closing     *)
(*    is never served. A call on a closed connection fails and the client  *)
(*    starts over. A connected client asks for status, asks for shutdown   *)
(*    or hangs up.                                                         *)
(*                                                                         *)
(* Abstractions:                                                           *)
(*  - A started daemon answers within `ensure_running`'s wait: the client  *)
(*    gives up only once its spawned daemon has exited and no socket is    *)
(*    bound.                                                               *)
(*  - The shutdown waits (`TICK_SHUTDOWN_WAIT`, `WATCH_STOP_WAIT`) do    *)
(*    not run out, as in the loom model of the tick loop: a tick that      *)
(*    outlives them is left behind by design.                              *)
(*  - A tick is cancelled only by shutdown, not by overrunning its         *)
(*    interval; a tick may start after the stop is raised (the loop's      *)
(*    timer returned just before), and is then cancelled.                  *)
(*  - Shutdowns (requested or idle) share the budget MaxStops and ticks    *)
(*    the budget MaxTicks, so the state space is finite.                   *)
(*                                                                         *)
(* Process ids are numbers: daemon slots 1..9, the ticker of slot s is     *)
(* s + 10, clients 21..29. DaemonLifecycleTrace.tla replays the events the *)
(* daemon's tests record against this algorithm. The properties are in     *)
(* MCDaemonLifecycle.tla, which is frozen (verification/frozen.txt).       *)
(*                                                                         *)
(* The translation is not committed: scripts/tlc.sh translates the         *)
(* algorithm before every check, so the checked TLA+ always matches it.    *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Slots, Clients, MaxStops, MaxTicks

ASSUME Slots \subseteq 1..9 /\ Clients \subseteq 21..29
ASSUME MaxStops \in Nat /\ MaxTicks \in Nat

None == 0
Ticker(s) == s + 10
SlotOf(t) == t - 10
Tickers == {Ticker(s) : s \in Slots}

(* --algorithm DaemonLifecycle
variables
    lock = None,                         \* the slot holding the single-instance lock
    socket = None,                       \* the slot whose socket is bound
    spawned = {},                        \* the slots a client has started
    closing = [s \in Slots |-> FALSE],   \* the slot's closing signal has fired
    stopReq = [s \in Slots |-> FALSE],   \* a client asked the slot for `daemon.shutdown`
    conns = {},                          \* clients with a served connection to the socket
    stops = 0,                           \* shutdowns so far, requested or idle
    watch = [s \in Slots |-> "off"],     \* off, running, stopping, stopped
    tick = [s \in Slots |-> "none"],     \* none, collecting, applying
    ticks = 0,
    late = FALSE,                        \* a tick took effect after its watch was shut down
    stray = FALSE;                       \* a tick took effect in a daemon without the lock

define
    \* A call on this connection is still served.
    Live(c) == c \in conns /\ socket # None /\ ~closing[socket]
end define;

fair process Daemon \in Slots
begin
Start:
    \* Spawned by a client; "daemon started", then the on-start hooks start the host watch.
    await self \in spawned;
    if lock = None then
        lock := self;
        socket := self;
        watch[self] := "running";
    else
        \* "daemon: already running"
        goto Done;
    end if;
Serve:
    either
        await stopReq[self];
    or
        \* "daemon idle timeout"
        await conns = {} /\ stops < MaxStops;
        stops := stops + 1;
    end either;
    \* The closing signal fires and the watch hook raises the loop's stop.
    closing[self] := TRUE;
    watch[self] := "stopping";
Hooked:
    \* `stop_and_wait` returns once the loop and its tick in flight have finished.
    await tick[self] = "none";
    watch[self] := "stopped";
Drain:
    \* "daemon stopped": connections closed, socket removed, lock released.
    conns := {};
    socket := None;
    lock := None;
end process;

fair process Watch \in Tickers
begin
TickStart:
    while TRUE do
        await /\ watch[SlotOf(self)] \in {"running", "stopping"}
              /\ tick[SlotOf(self)] = "none"
              /\ ticks < MaxTicks;
        tick[SlotOf(self)] := "collecting";
        ticks := ticks + 1;
TickCheck:
        if watch[SlotOf(self)] = "running" then
            tick[SlotOf(self)] := "applying";
        else
            \* "context canceled"
            tick[SlotOf(self)] := "none";
            goto TickStart;
        end if;
TickApply:
        late := late \/ watch[SlotOf(self)] = "stopped";
        stray := stray \/ lock # SlotOf(self);
        tick[SlotOf(self)] := "none";
    end while;
end process;

fair process Client \in Clients
variables mine = None;   \* the slot this client spawned last
begin
Dial:
    if socket # None then
        if ~closing[socket] then
            conns := conns \cup {self};
        end if;
        goto Connected;
    end if;
Spawn:
    with s \in Slots \ spawned do
        spawned := spawned \cup {s};
        mine := s;
    end with;
Poll:
    either
        await socket # None;
        if ~closing[socket] then
            conns := conns \cup {self};
        end if;
        goto Connected;
    or
        \* Nothing answers yet: sleep 25ms and look again.
        await socket = None /\ pc[mine] # "Done";
        goto Poll;
    or
        \* "daemon spawn: timed out waiting for <socket>"
        await socket = None /\ pc[mine] = "Done";
        goto Dial;
    end either;
Connected:
    either
        \* `daemon.status` answered
        await self \in conns;
        goto Connected;
    or
        \* "use of closed network connection"
        await ~Live(self);
        conns := conns \ {self};
        goto Dial;
    or
        \* `daemon.shutdown`
        await Live(self) /\ stops < MaxStops;
        stopReq[socket] := TRUE;
        stops := stops + 1;
        goto Connected;
    or
        \* The client closes its connection.
        await Live(self);
        conns := conns \ {self};
        goto Dial;
    end either;
end process;
end algorithm; *)
\* BEGIN TRANSLATION
\* END TRANSLATION
=============================================================================
