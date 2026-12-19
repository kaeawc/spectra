---------------------------- MODULE HelperTokens ----------------------------
(***************************************************************************)
(* The privileged helper's confirmation tokens (#1226): the launchd       *)
(* mutation (docs/design/helper-launchd-mutation.md) and the root process  *)
(* terminate (docs/design/helper-process-terminate.md).                    *)
(*                                                                         *)
(* `prepare` binds a token to the caller's uid and to the target's facts   *)
(* and puts it in its method's store; launchd and terminate tokens live in *)
(* separate stores. The executing method (`disable`/`enable`, or           *)
(* `terminate`) takes the token out of its store before anything else,     *)
(* then applies the rate limit and the one-mutation-in-flight mutex, then  *)
(* re-checks the uid, the expiry and every bound fact, and only then acts. *)
(*                                                                         *)
(* What is abstracted:                                                     *)
(*  - a target's facts (pid, start time, ruid/euid, executable, CDHash,    *)
(*    launchd state, ...) are one version number per pid, `gen`; any       *)
(*    change to any fact (exec, exit and pid reuse, a replaced file)       *)
(*    bumps it;                                                            *)
(*  - the rate limit refuses nondeterministically, which covers every      *)
(*    count and window;                                                    *)
(*  - the final re-check and the signal (or launchctl run) are one step.   *)
(*    The design's remaining race, an execve or pid reuse between the      *)
(*    kqueue poll and kill(2), is two adjacent system calls and is out of  *)
(*    scope here (helper-process-terminate.md, "Remaining races");         *)
(*  - the clock jumps to just before or to some token's expiry: the token  *)
(*    rules compare times only with expiries, so no other instant differs. *)
(*                                                                         *)
(* The invariants are in MCHelperTokens.tla, which is frozen              *)
(* (verification/frozen.txt). Check with scripts/tlc.sh.                   *)
(*                                                                         *)
(* The translation is not committed: scripts/tlc.sh translates the         *)
(* algorithm before every check, so the checked TLA+ always matches it.    *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS
    Uids,       \* callers
    Pids,       \* target processes (or launchd daemons)
    Workers,    \* concurrent requests being served
    TTL,        \* token lifetime, seconds
    MaxLive,    \* live tokens per uid per store
    MaxTokens,  \* bound: tokens issued in a run
    MaxChanges, \* bound: target fact changes in a run
    MaxTime     \* bound: the clock

Methods == {"launchd", "terminate"}
NoToken == [id |-> 0]

(* --algorithm HelperTokens
variables
    now = 0,
    nextId = 1,
    gen = [p \in Pids |-> 0],
    changes = 0,
    store = [m \in Methods |-> {}],
    mutex = "free",
    taken = {},    \* ids of the tokens executions took out of a store
    takes = 0,     \* how many times an execution took a token out of a store
    acted = {};    \* executions that passed every check and acted

define
    Ids(S) == {b.id : b \in S}
    Live(S) == {b \in S : now < b.expires}
    Mine(S, u) == {b \in S : b.uid = u}
    Oldest(S) == CHOOSE b \in S : \A c \in S : b.created < c.created \/ (b.created = c.created /\ b.id <= c.id)

    \* TokenStore::put: drop expired tokens, evict the caller's oldest while it holds MaxLive.
    Put(S, b) ==
        LET live == Live(S)
            mine == Mine(live, b.uid)
        IN  IF Cardinality(mine) >= MaxLive
            THEN (live \ {Oldest(mine)}) \cup {b}
            ELSE live \cup {b}

    Find(S, id) == IF id \in Ids(S) THEN CHOOSE b \in S : b.id = id ELSE NoToken

    \* Only a stored token's expiry matters: a taken token's check time is fixed at the take.
    Expiries == UNION {{b.expires : b \in store[m]} : m \in Methods}
    Times == {e - 1 : e \in Expiries} \cup Expiries
end define;

\* Back to idle with the request's locals cleared, so finished requests leave no trace.
macro Done() begin
    uid := "none";
    method := "terminate";
    reqId := 0;
    tok := NoToken;
    at := 0;
    goto Idle;
end macro;

process env = "env"
begin
Env:
    while TRUE do
        either
            with t \in {x \in Times : x > now /\ x <= MaxTime} do
                now := t;
            end with;
        or
            await changes < MaxChanges;
            with p \in Pids do
                gen[p] := gen[p] + 1;
            end with;
            changes := changes + 1;
        end either;
    end while;
end process;

process worker \in Workers
variables
    uid = "none",
    method = "terminate",
    reqId = 0,
    tok = NoToken,
    at = 0;
begin
Idle:
    either
        \* prepare(method, target): binds the caller's uid and the target's facts now.
        await nextId <= MaxTokens;
        with u \in Uids, m \in Methods, p \in Pids do
            with b = [id |-> nextId, method |-> m, uid |-> u, pid |-> p, gen |-> gen[p],
                      created |-> now, expires |-> now + TTL] do
                store[m] := Put(store[m], b);
            end with;
        end with;
        nextId := nextId + 1;
        goto Idle;
    or
        \* An execution by any uid with any token ever issued: a fresh one, a replay, another
        \* uid's, an expired one, or one prepared for the other method.
        with u \in Uids, m \in Methods, i \in 1..(nextId - 1) do
            uid := u;
            method := m;
            reqId := i;
        end with;
    end either;
Take:
    \* Out of the store before anything else, whatever happens next.
    tok := Find(store[method], reqId);
    store[method] := {b \in store[method] : b.id /= reqId};
    if tok /= NoToken then
        taken := taken \cup {reqId};
        takes := takes + 1;
    end if;
    reqId := 0;
    at := now;
RateLimit:
    either
        Done();  \* -32001 rate limited: the token is spent
    or
        skip;
    end either;
Lock:
    if mutex /= "free" then
        Done();  \* -32001 busy: the token is spent
    else
        mutex := self;
    end if;
Act:
    \* token_invalid (unknown, used, other uid), token_expired, target_changed; else act.
    if tok /= NoToken /\ tok.uid = uid /\ at < tok.expires /\ gen[tok.pid] = tok.gen then
        acted := acted \cup {[id |-> tok.id, method |-> method, tokenMethod |-> tok.method,
                              uid |-> uid, tokenUid |-> tok.uid, pid |-> tok.pid,
                              boundGen |-> tok.gen, gen |-> gen[tok.pid],
                              created |-> tok.created, at |-> at]};
    end if;
    mutex := "free";
    Done();
end process;
end algorithm; *)
\* BEGIN TRANSLATION
\* END TRANSLATION
=============================================================================
