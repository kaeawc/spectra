---------------------------- MODULE PublishCrates ----------------------------
(***************************************************************************)
(* scripts/publish-crates.sh driving `cargo publish --workspace --locked`  *)
(* against crates.io (#1228). The job can crash between any two steps and  *)
(* is then rerun from the start with an empty exclude list.                *)
(*                                                                         *)
(* Modelled:                                                               *)
(*  - cargo's pre-check names one included crate already in the index;    *)
(*    verification fails while an excluded dependency is not in the index *)
(*    yet; cargo refuses a run with every member excluded.                 *)
(*  - cargo uploads in dependency order and waits for a crate's            *)
(*    dependencies to show in the index first; the wait can time out.     *)
(*  - crates.io refuses a version it already has ("already uploaded"),    *)
(*    may answer 429, and shows uploads in the index after a lag.          *)
(*  - the script excludes the named crate and reruns cargo, sleeps and     *)
(*    reruns after a 429, gives up after MaxAttempts cargo runs, and is    *)
(*    done once every crate is excluded. Any other failure stops the job,  *)
(*    and the operator reruns it.                                          *)
(*                                                                         *)
(* Crashes and 429s share the budget MaxFaults: without a bound, a job     *)
(* that crashes forever never finishes. The properties are in              *)
(* MCPublishCrates.tla, which is frozen (verification/frozen.txt).         *)
(*                                                                         *)
(* The translation is not committed: scripts/tlc.sh translates the         *)
(* algorithm before every check, so the checked TLA+ always matches it.    *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Crates, Deps, MaxFaults, MaxAttempts

ASSUME Deps \in [Crates -> SUBSET Crates]
ASSUME MaxFaults \in Nat /\ MaxAttempts \in Nat \ {0}

\* What an earlier release can have left on crates.io: crates whose own version did not change,
\* each with its dependencies.
Closed == {S \in SUBSET Crates : \A c \in S : Deps[c] \subseteq S}

NoCrate == "none"

(* --algorithm PublishCrates
variables
    pre \in Closed,               \* already on crates.io before the release
    registry = pre,               \* versions crates.io holds
    index = pre,                  \* versions the index shows (lags registry)
    uploads = [c \in Crates |-> 0],
    faults = 0,
    succeeded = FALSE;

define
    \* The crates cargo may upload next: none of their dependencies is still to go.
    Ready(left) == {c \in left : Deps[c] \cap left = {}}
end define;

fair process Indexer = "index"
begin
Sync:
    while ~succeeded \/ index # registry do
        with c \in registry \ index do
            index := index \cup {c};
        end with;
    end while;
end process;

fair process Script = "script"
variables excludes = {}, attempt = 0, todo = {}, cur = NoCrate, named = NoCrate;
begin
\* A fresh job: the first run, or the operator's rerun after a crash or a failure.
Run:
    excludes := {};
    attempt := 0;
    todo := {};
    cur := NoCrate;
    named := NoCrate;
Attempt:
    either
        if attempt = MaxAttempts then
            goto Run;
        else
            attempt := attempt + 1;
            todo := Crates \ excludes;
        end if;
    or
        await faults < MaxFaults; faults := faults + 1; goto Run;
    end either;
Precheck:
    either
        \* "crate <name>@<version> already exists on crates.io index"
        await todo \cap index # {};
        with c \in todo \cap index do
            named := c;
        end with;
        goto Named;
    or
        \* Verification resolves excluded dependencies from the index; one not there yet fails it.
        await \E c \in todo : ~(Deps[c] \subseteq todo \cup index);
        goto Run;
    or
        await /\ todo \cap index = {}
              /\ \A c \in todo : Deps[c] \subseteq todo \cup index;
        \* cargo refuses a workspace with every member excluded.
        if todo = {} then
            goto Run;
        end if;
    or
        await faults < MaxFaults; faults := faults + 1; goto Run;
    end either;
Upload:
    while todo # {} do
        either
            with c \in Ready(todo) do
                cur := c;
            end with;
        or
            await faults < MaxFaults; faults := faults + 1; goto Run;
        end either;
Wait:
        either
            await Deps[cur] \subseteq index;
        or
            \* cargo's index wait timed out: the job fails.
            await ~(Deps[cur] \subseteq index);
            goto Run;
        or
            await faults < MaxFaults; faults := faults + 1; goto Run;
        end either;
Send:
        either
            if cur \in registry then
                \* "crate version `<version>` is already uploaded"
                named := cur;
                goto Named;
            else
                either
                    registry := registry \cup {cur};
                    uploads[cur] := uploads[cur] + 1;
                    todo := todo \ {cur};
                or
                    \* 429: cargo fails; the script sleeps and runs cargo again.
                    await faults < MaxFaults; faults := faults + 1; goto Attempt;
                end either;
            end if;
        or
            await faults < MaxFaults; faults := faults + 1; goto Run;
        end either;
    end while;
Succeed:
    either
        succeeded := TRUE;
        goto Finish;
    or
        await faults < MaxFaults; faults := faults + 1; goto Run;
    end either;
\* The script excludes the crate the failed cargo run named and runs cargo again.
Named:
    either
        if named \in excludes then
            \* "<name> is already published but was excluded; stopping"
            goto Run;
        elsif excludes \cup {named} = Crates then
            \* "every publishable crate is already on crates.io"
            excludes := excludes \cup {named};
            goto Succeed;
        else
            excludes := excludes \cup {named};
            goto Attempt;
        end if;
    or
        await faults < MaxFaults; faults := faults + 1; goto Run;
    end either;
Finish:
    skip;
end process;
end algorithm; *)
\* BEGIN TRANSLATION
\* END TRANSLATION
=============================================================================
