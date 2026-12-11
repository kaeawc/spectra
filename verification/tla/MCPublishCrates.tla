--------------------------- MODULE MCPublishCrates ---------------------------
(***************************************************************************)
(* What the publish-crates model must satisfy (#1228), checked by TLC      *)
(* through scripts/tlc.sh. Frozen (verification/frozen.txt): changing a    *)
(* property, the crate graph or the bounds in MCPublishCrates.cfg needs    *)
(* the owner's `property-change` label.                                    *)
(*                                                                         *)
(* Any sequence of crashes and reruns publishes every crate exactly once,  *)
(* never before its dependencies.                                          *)
(***************************************************************************)
EXTENDS PublishCrates

\* Four of the publishable crates, with their dependency edges among them.
MCCrates == {"kae-spectra-sys", "kae-spectra-base", "kae-spectra-host", "kae-spectra"}

MCDeps == [c \in MCCrates |->
              CASE c = "kae-spectra-sys" -> {}
                [] c = "kae-spectra-base" -> {}
                [] c = "kae-spectra-host" -> {"kae-spectra-base", "kae-spectra-sys"}
                [] c = "kae-spectra" -> {"kae-spectra-base", "kae-spectra-host"}]

TypeOK ==
    /\ pre \in Closed
    /\ registry \subseteq Crates
    /\ index \subseteq Crates
    /\ uploads \in [Crates -> Nat]
    /\ faults \in 0..MaxFaults
    /\ succeeded \in BOOLEAN

\* No crate version is uploaded twice.
AtMostOnce == \A c \in Crates : uploads[c] <= 1

\* A crate already on crates.io before the release is never uploaded again.
PrePublishedUntouched == \A c \in pre : uploads[c] = 0

\* A crate is on crates.io only after every one of its dependencies.
DependenciesFirst == \A c \in registry : Deps[c] \subseteq registry

\* The index shows only what crates.io holds.
IndexFollowsRegistry == index \subseteq registry

\* A job that reports success has published every crate exactly once.
SuccessMeansComplete ==
    succeeded => /\ registry = Crates
                 /\ \A c \in Crates \ pre : uploads[c] = 1

\* With finitely many crashes and 429s, reruns end in a successful job.
EventuallyPublished == <>succeeded
=============================================================================
