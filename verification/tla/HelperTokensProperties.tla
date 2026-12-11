----------------------- MODULE HelperTokensProperties -----------------------
(***************************************************************************)
(* What the helper's confirmation tokens guarantee (#1226). Frozen         *)
(* (verification/frozen.txt): changing a property needs the owner's        *)
(* `property-change` label. HelperTokens.tla is the model; checked by TLC  *)
(* through scripts/tlc.sh with HelperTokensProperties.cfg and              *)
(* HelperTokensProperties.eviction.cfg.                                    *)
(***************************************************************************)
EXTENDS HelperTokens, TLC

\* A token is taken out of a store at most once, so it authorises at most one execution. A
\* busy or rate-limited execution took it too, so it can never be used again.
SingleUse ==
    /\ takes = Cardinality(taken)
    /\ \A m \in Methods : taken \cap Ids(store[m]) = {}
    /\ \A a, b \in acted : a.id = b.id => a = b

\* Nothing acts on a target whose bound facts changed between prepare and execution.
NoActOnChangedTarget ==
    \A a \in acted : a.gen = a.boundGen

\* A token is accepted only before it expires, TTL (60 s) after prepare.
NoExpiredToken ==
    \A a \in acted : a.at < a.created + TTL

\* No uid holds more than MaxLive (four) live tokens in a store.
AtMostFourLive ==
    \A m \in Methods, u \in Uids :
        Cardinality({b \in store[m] : b.uid = u /\ now < b.expires}) <= MaxLive

\* A launchd token never authorises terminate (nor a terminate token a launchd change).
NoCrossMethodToken ==
    \A a \in acted : a.tokenMethod = a.method

\* A token acts only for the uid that prepared it.
BoundToUid ==
    \A a \in acted : a.uid = a.tokenUid

\* TLC symmetry: uids and requests are interchangeable.
Symmetry == Permutations(Uids) \cup Permutations(Workers)
=============================================================================
