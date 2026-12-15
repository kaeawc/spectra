# Verified answers

Status: proposed. Tracks [#1230](https://github.com/tinkworks/spectra/issues/1230), part of the
verification epic [#1217](https://github.com/tinkworks/spectra/issues/1217). No code or dependency
changes with this page.

## Framing

Most of Spectra answers "what is true now": which process is running, which rule fired. A verified
answer covers a different kind of question: **"could this ever happen?"**, answered for every
possible input (every packet, every state of the facts a rule reads, every start order) rather than
for the inputs we happened to observe. This is the style of
[Zelkova](https://www.amazon.science/publications/semantic-based-automated-reasoning-for-aws-access-policies-using-smt)
(AWS policies), [Tiros](https://www.amazon.science/publications/reachability-analysis-for-aws-based-networks)
(AWS network reachability) and Cedar's
[symbolic analysis](https://github.com/cedar-policy/cedar) (`cedar-policy-symcc`).

Every verified answer has one of four outcomes and a fixed shape:

| Outcome | Meaning | Carries |
| --- | --- | --- |
| `proved` | The property holds for all inputs in the encoded fragment. | The encoding's scope (what was and was not modelled). |
| `refuted` | The property fails. | A **witness**: a concrete input that violates it (a packet, a rule-fact assignment, a start order). |
| `unsupported` | The configuration uses a construct outside the encoded fragment. | The construct, its source location, and the reason. |
| `unknown` | Solver resource limit reached. | The limit. |

**Owner decisions that bind this design** (2026-12-07, #1230):

1. The solver is pure Rust. No z3, no C++ build, no `-sys` crate. It must pass `cargo deny check`.
2. Encodings are narrow, sized for that solver.
3. A construct outside the fragment (pf rules we do not model, say) is reported `unsupported`. It is
   never approximated. A `proved` answer therefore never rests on a guess about a rule we skipped.

The third decision is the soundness rule: an answer is `proved` only when **every** input it depends
on was encoded exactly. One unsupported rule that could affect the query makes the whole answer
`unsupported`, with that rule named. A rule that provably cannot affect the query (a different
interface or address family that the query pins) may be skipped, and the answer lists what was
skipped and why.

Verified answers read what Spectra already collects, with one exception: reachability (below) needs
pf state the helper does not return today (pf enabled or disabled, anchor contents, a source for
`set skip`). Each is a new narrow, read-only helper method and is listed in the reachability section.
They add no new privilege class and no network access, but they do widen the helper's surface, so
the [threat model](threat-model.md) and [privileged helper](privileged-helper.md) pages are updated
in the PR that adds them. Whether to add them is an **owner decision** (see the reachability
section). Rule-set lint, privacy queries and service graphs need no new collection.

## The questions

Four features, one per child issue of #1217 that this page covers. Two use a solver (rule-set lint,
reachability); the privacy queries and the service-graph checks do not.

### 1. Rule-set lint ([#1231](https://github.com/tinkworks/spectra/issues/1231))

Report rules that can never fire (dead), are always pre-empted by another rule (shadowed), or
contradict one another, in `crates/rules` CEL/YAML rules and user rule files
([recommendations engine](recommendations-engine.md)).

- **Inputs already collected:** the rule files, parsed by `crates/rules` (`yaml.rs`, `cel_check.rs`,
  `cel_env.rs`), and the typed CEL environment that declares which facts a rule can read.
- **Encoding:** SAT over bit-blasted facts. Each fact the environment declares becomes a bounded
  variable: booleans one bit, enums a one-hot or binary code, integers and sizes a fixed-width
  bit-vector (width taken from the fact's declared range, default 64). A rule's `when` expression
  becomes a Boolean circuit over those bits (Tseitin transform). Then:
  - dead: `SAT(when ∧ domain)` is false;
  - shadowed: `SAT(when_b ∧ ¬when_a)` is false for a higher-priority `a` that suppresses `b`;
  - contradictory: `SAT(when_a ∧ when_b ∧ domain)` with opposing recommendations.
  `domain` is the environment's invariants (a count is non-negative, an enum has finitely many
  values).
- **Fragment:** comparison of facts against literals, `&&` `||` `!`, `in` over literal lists, bounded
  integer `+` `-` and comparison, `has()`. Anything else is `unsupported`: string operations beyond
  equality and `startsWith` against a literal, regex (`matches`), unbounded lists and
  comprehensions, floating point, time arithmetic, and user-defined functions from
  `cel_stdlib.json` that are not marked as encodable.
- **Out of scope:** whether a rule is *useful*; interaction between rules over time (`history.rs`
  rules); the Rust-coded built-in catalog (only CEL/YAML rules are linted).
- **Testing against the real tool:** the CEL evaluator in `crates/rules` is the oracle. First a
  differential test of the evaluator against a small reference model; then, for the lint, for every
  encoded rule sample random fact assignments and require that the circuit and the evaluator agree
  on whether the rule fires. Every `refuted` witness is replayed through the evaluator and must
  reproduce the claim.
- **Output:** `spectra rules lint --rules rules/*.yml [--json]`. Text: one line per finding,
  `dead  net-001  never fires: ...`. JSON adds `witness` (the fact assignment, for contradictions)
  and `shadowed_by`.

### 2. Reachability: can this app reach that host? ([#1232](https://github.com/tinkworks/spectra/issues/1232))

"Can any process signed by X reach `host:port`?", for every possible packet. Witness: a packet.

- **Inputs already collected:** the main ruleset from `helper.firewall.rules`, which runs only
  `pfctl -s rules` (`crates/helper/src/methods.rs`) and returns it as text (`raw_rules`); the
  application firewall state; and per-app declared hosts (`DeclaredHost` in `crates/mobile-core`:
  Android network security config domains and iOS ATS exception domains, with `include_subdomains`
  and `cleartext_allowed`). This feature owns a pf parser that turns the text into a typed rule list
  and fails `unsupported` on text it does not parse.
- **Inputs that are not collected today** (each would be a new narrow, read-only helper method,
  validated like the existing ones; none exists yet):
  - *pf enabled or disabled* (`pfctl -s info`, the `Status:` line). Without it a disabled pf with
    block rules loaded would yield a wrong `proved`. Mandatory: no pf state, no answer.
  - *Anchor rules* (`pfctl -s rules -a <anchor>`) and the anchor list (`pfctl -s Anchors -a <parent>`,
    recursive) so wildcard anchors can be enumerated. Stock macOS loads `anchor "com.apple/*"`;
    without enumeration every `network reach` on a default Mac is `unsupported`.
  - *`set skip on <if>`* is not part of `pfctl -s rules` output. A read-only source (for example
    `pfctl -s Interfaces -v`) has not been confirmed and must be checked on a lab host before
    implementation. Until one is confirmed, reachability cannot rule out a skipped interface and
    reports `unsupported` for queries whose packet could use an interface other than loopback.
  - **Owner decision needed:** add these helper methods (recommended; they are read-only `pfctl -s`
    calls), or ship reachability with the limitation stated plainly: on a default Mac, and wherever
    pf state is unreadable, `network reach` returns `unsupported`. Until the owner decides, this page
    plans for the methods.
- **Encoding:** pure SAT over a bit-blasted packet header: direction (1), address family (1), protocol
  (8), source and destination address (32 or 128 bits), ports (16 each), interface (index into the
  interfaces named in the rules), TCP flags and state-relevance bit. Each rule is a predicate over
  that header. pf's last-match-wins evaluation is encoded as an if-then-else chain: the verdict of
  the packet is the verdict of the last matching rule, except that `quick` ends evaluation at the
  first match. Reachability is `SAT(query_header ∧ verdict = pass)`; a model is the witness packet.
  The default verdict is pass when no rule matches, as in pf.
- **pf coverage.** The table is the contract for #1232.

  | Construct | Handling |
  | --- | --- |
  | `pass`, `block` with `in`/`out`, `on <if>`, `inet`/`inet6`, `proto`, `from`/`to` with addresses, CIDR, `any`, port numbers and ranges | Encoded. |
  | `quick` | Encoded (first match wins). |
  | Non-`quick` rules | Encoded (last match wins). |
  | Tables (`<name>` with literal addresses and CIDRs) | Encoded by expansion into an address disjunction. A table filled at runtime (`persist`, `pfctl -t ... -T add`, or a file we cannot read) is `unsupported`. |
  | Macros | Already expanded in `pfctl -sr` output, so seen as literals. |
  | pf disabled | Needs the new `pfctl -s info` input. If pf is disabled, every packet passes regardless of loaded rules; if its state is unknown, `unsupported`. |
| Anchors | Needs the new anchor inputs. Encoded when the anchor's rules were read (`pfctl -s rules -a <anchor>`) and the anchor line has no `on`/`proto`/address filter, evaluated at its position. A wildcard (`anchor "com.apple/*"`) is encoded when every child was enumerated and read. A filtered anchor, or any anchor whose rules were not read, is `unsupported`. Without the new methods all anchors are `unsupported`. |
  | `keep state`, `no state`, `flags` | Packet-level only: we model whether a packet *may be admitted*, not connection state. Rules whose verdict depends on state (`flags S/SA` with `keep state` on a reply path) make a query about a reply packet `unsupported`; queries about the initiating packet are exact. |
  | `rdr`, `nat`, `binat`, `af-to`, `route-to`, `reply-to`, `dup-to`, `divert-to` | `unsupported` (they rewrite or reroute the packet). A query is `unsupported` if any such rule can match a packet of that query. |
  | `user`/`group` match, `os`, `tag`/`tagged`, `label` conditions | `unsupported` where the condition can change the verdict (`label` alone does not). |
  | `set skip on`, `scrub`/`match`, `antispoof` | `set skip` is not in `pfctl -s rules`, so it is `unsupported` unless a read-only source is confirmed (see inputs). `antispoof` is expanded to its equivalent rules, which appear in the listing; `scrub`/`match` are `unsupported` if they affect the verdict. |
  | Hostnames in rules (resolved at load) | Already resolved to addresses in the loaded rule listing; if the listing keeps a name, `unsupported`. |
  | Application firewall (macOS ALF) | Encoded as a per-application allow/deny on the signing identity, intersected with pf. Only the documented states (off, on, block-all, per-app allow) are modelled. |
  | Declared hosts (ATS / network security config) | Encoded as an allow-list over the hostname for the cleartext and TLS verdict; wildcard subdomains per `include_subdomains`. |

  Process identity ("signed by X") is not part of the packet. It enters through the application
  firewall's per-app rule and the app's declared hosts; pf itself on macOS does not see the code
  signature, and the answer states that.
- **Out of scope:** DNS (the query is by address, or by hostname through the declared-host list),
  routing, NAT, VPN and packet-filter extensions (Network Extension content filters), anything
  upstream of the machine, and the correctness of pf itself.
- **Testing against the real tool:** differential tests on recorded rule sets as contract cases
  (`contract/cases/<kind>/<name>/`). Each case records a rule set and a list of probe packets with
  the allow/drop outcome observed on a reference host with that rule set loaded (`pfctl -sr` records the rules; macOS `pfctl` has no dry-run packet evaluation, so the verdicts come from sending real probe packets on a lab host). The replay asserts the encoding agrees on
  every probe, and that every `unsupported` case is `unsupported`. Per the repo rule, a recorded case
  is never edited to make a test pass.
- **Output:** `spectra network reach --signed-by <id> --to host:port [--json]`. `proved` text
  `no packet from <id> reaches host:port`; `refuted` prints the witness
  `out inet tcp 192.0.2.7:50000 -> 198.51.100.4:443 via en0` and the rule line that passed it. JSON:
  `{"outcome":"refuted","witness":{...},"matched_rule":{"line":12,"text":"..."},"skipped":[...]}`.

### 3. Privacy-policy queries over TCC and MDM ([#1233](https://github.com/tinkworks/spectra/issues/1233))

Exhaustive queries across every installed app, not only running ones. Examples: no app holds camera or
microphone without a declared usage string; no configuration profile grants Full Disk Access to an
unsigned or ad-hoc-signed binary. macOS only; `hostos::Unsupported` elsewhere.

- **Inputs already collected:** app inspection (`crates/macos/src/detect`: `Info.plist` usage
  strings, entitlements, code-signature kind), the TCC grants, and the privacy-preferences
  payloads from configuration profiles.
- **Encoding:** none needed for these queries. They are universally quantified checks over a finite
  relation, so a Datalog-style join or plain iteration answers them exactly:
  `violation(app) :- tcc(app, camera, allowed), not usage_string(app, camera)`. Writing them as
  rules over relations (facts: `tcc/3`, `usage_string/2`, `signing/2`, `pppc_payload/3`) keeps queries
  user-extensible, but a hand-written Rust iterator over the collected structs is enough for the
  first two queries and is the starting point. A solver is justified only if we later need
  *what-if* questions over unfixed variables ("could any profile we might push grant FDA to ...").
  Those are out of scope.
- **Out of scope:** apps not on disk (removed, other volumes), the TCC database's own integrity,
  runtime-granted grants not yet in TCC, and per-user versus system TCC reconciliation beyond what
  the collector already does.
- **Testing:** synthetic bundles (`make_bundle`) and recorded profiles as contract cases; the
  expected output lists the violating apps exactly.
- **Output:** `spectra privacy check [--json]`. Each violation names the app, the right, and the
  evidence (the TCC row, the missing key, the profile identifier). Results are exact; there is no
  `unknown`. A profile payload we cannot parse is `unsupported`, not skipped.

### 4. Service graph checks for launchd and systemd ([#1234](https://github.com/tinkworks/spectra/issues/1234))

Cycles in the dependency graph, units that can never start, and socket activation that points at
nothing. **No solver**, so this is not blocked on the dependency decision.

- **Inputs already collected:** launchd plists (`crates/macos/src/services.rs`, `startup.rs`) and,
  on Linux, unit files and `systemctl` output through `proc::Runner`, selected by `hostos::Kind`.
- **Encoding:** a directed graph. Nodes are services; edges are `Requires`/`After`/`Before`/
  `WantedBy`/`Sockets`/`BindsTo` (systemd) and `Sockets`, `KeepAlive` dependencies and `LaunchEvents`
  (launchd). Checks are Tarjan strongly-connected components (ordering cycles; the witness is the
  cycle), reachability from the boot target (a unit nothing pulls in is "never started"), and
  set membership (a socket whose `Service=` or label does not resolve). Conditions
  (`ConditionPathExists=`, `AssertPathExists=`) that are false on this host make a unit "can never
  start here" with the failing condition as the reason.
- **Out of scope:** runtime failures, timing, generators and templates not instantiated on disk,
  user units for other users.
- **Output:** `spectra services check [--json]`; every finding has a `kind` (`cycle`,
  `unreachable`, `dangling-socket`), the nodes, and for cycles the ordered path.

### 5. Shared pieces

All solver-backed features share one small crate (name proposed: `kae-spectra-verify`) holding the
bit-blaster, the circuit builder, the solver wrapper and the `Outcome`/`Witness` types. It does no I/O.
The features pass it already-collected typed inputs, so the usual seams (`Clock`, `Env`, `Runner`,
`Fs`) stay in the callers. The crate forbids `unsafe`.

## Output contract

All verified-answer commands follow one JSON envelope, serialized through `spectra_base::gojson`
like the rest of the CLI:

```json
{
  "outcome": "refuted",
  "question": "reach",
  "witness": { "...": "feature-specific concrete input" },
  "evidence": [ { "source": "pf", "line": 12, "text": "pass out quick proto tcp to any port 443" } ],
  "unsupported": [],
  "skipped": [ { "what": "block in on lo0 all", "reason": "cannot match the query's interface" } ]
}
```

Exit codes: 0 when `proved`; 1 when `refuted`; 2 for usage errors; 3 for `unsupported` or
`unknown`. Text output always leads with the outcome word and, for `refuted`, prints the witness
before the evidence. Witnesses are always checked before printing by replaying them through the
non-solver evaluator (the pf matcher, the CEL evaluator), so a solver bug cannot print a
witness that does not actually violate the property. A solver `proved` is backed by a DRAT proof
only if the chosen solver produces one and the checker is available; otherwise it is trusted. The
design requires the `refuted` replay and treats DRAT checking as optional hardening.

## Solver dependency

Needed: an incremental CPU SAT solver with assumptions (to ask many queries against one rule-set
encoding) and unsat cores or an equivalent (to say which rules made a query unsatisfiable). The
encodings above are all bit-blasted, so SAT is enough. Linear integer arithmetic, strings and
quantifiers are deliberately kept out of the fragment, and no SMT solver is required.

### Policy constraints

From `deny.toml` (read at this commit): allowed licences are Apache-2.0, BSD-2-Clause, BSD-3-Clause,
CDLA-Permissive-2.0, ISC, MIT, Unicode-3.0, Zlib; `multiple-versions = "deny"`; advisories (including
unmaintained and unsound) and yanked releases fail the build; `all-features = true` is checked.
MPL-2.0 is allowed only for named UniFFI crates. The core boundary and AGENTS.md require
`default-features = false` with only the features used, a workspace-level dependency entry, and
"standard library first; only add dependencies for clear value".

### Survey

Data from the crates.io API and each repository, read 2026-12-08.

| Option | Kind | Version, last release | Licence | Direct deps (normal) | Verdict |
| --- | --- | --- | --- | --- | --- |
| [batsat](https://docs.rs/crate/batsat) ([repo](https://github.com/c-cube/batsat)) | CDCL SAT (MiniSat port); assumptions, unsat cores, DRAT output | 0.6.0, 2025-01-20; repo commit 2026-05 | MIT | `bit-vec`; `log` optional | **Recommended solver.** Licence allowed; duplicate `bit-vec` needs an owner decision (below). |
| [varisat](https://docs.rs/crate/varisat) ([repo](https://github.com/jix/varisat)) | CDCL SAT; incremental, proofs, checker | 0.2.2, 2020-09-09; last repo commit 2022-11 | MIT/Apache-2.0 | about 12 (`anyhow`, `serde`, `partial_ref`, `vec_mut_scan`, ...) | Allowed licence, but unmaintained for years and a larger tree. Fallback only. |
| [splr](https://docs.rs/crate/splr) ([repo](https://github.com/shnarazk/splr)) | CDCL SAT, modern heuristics | 0.19.0, 2026-08-22 | **MPL-2.0** | `bitflags` | Active, but MPL-2.0 is not on the allow list. Using it needs an owner exception in `deny.toml`; not recommended. |
| [rustsat](https://docs.rs/crate/rustsat) ([repo](https://github.com/chrjabs/rustsat)) | Encodings and an interface to external solvers | 0.7.5, 2026-01-30 | MIT | many | A toolbox; its useful solvers are C/C++ bindings. Skipped. |
| [z3](https://docs.rs/crate/z3) / `z3-sys` | SMT bindings | 0.25.0, 2026-11-23 | MIT | links libz3 (C++) | Ruled out by the owner decision. |
| Pure-Rust SMT | none found | n/a | n/a | n/a | No maintained pure-Rust SMT solver with bit-vector support was found on crates.io. We do not need one; see the encodings. |
| [ascent](https://docs.rs/crate/ascent) ([repo](https://github.com/s-arash/ascent)) | Datalog macro | 0.8.1, 2026-08-29 | MIT | about 8 (optional: `rayon`, `dashmap`) | Active. Not needed now. |
| [crepe](https://docs.rs/crate/crepe) ([repo](https://github.com/ekzhang/crepe)) | Datalog macro | 0.2.0, 2025-12-14 | MIT OR Apache-2.0 | `petgraph` and proc-macro crates (`proc-macro-error` is unmaintained, an advisory risk under our `deny`) | Not needed; flagged because of the advisory. |
| [datafrog](https://docs.rs/crate/datafrog) ([repo](https://github.com/rust-lang/datafrog)) | Minimal Datalog engine | 2.0.1 | Apache-2.0/MIT | none | Smallest option if a Datalog engine is ever wanted. |
| [egg](https://docs.rs/crate/egg) | E-graphs | 0.11.0 | MIT | several | Equivalence rewriting, not satisfiability. Not applicable. |

Licence and metadata were read from crates.io; whether the full transitive tree is clean under this
repo's `cargo deny` is **not** verified by this page, because adding a dependency is out of scope for
a docs PR. The implementing PR must run `cargo deny check` and `cargo tree -p kae-spectra-verify` and
record the result; a failure there reopens this decision.

### Recommendation: `batsat`

- **Policy fit.** MIT is on the allow list, but the tree is **not** clean under
  `multiple-versions = "deny"` (`deny.toml`). batsat 0.6.0's only normal dependency is `bit-vec ^0.5.0`
  (`log` is optional and stays off), while the workspace locks `bit-vec 0.10.2`, pulled in by
  `bit-set 0.11.1`, a normal dependency of the CEL parser's `antlr4rust`. A second `bit-vec` fails
  `cargo deny check bans` unless handled; see the owner decision below.
- **Features we need.** Incremental solving under assumptions, unsat cores as a subset of the
  assumptions (which is how "these rules made the query impossible" is reported), and DRAT proof
  production for optional hardening, per the project README.
- **Pure Rust.** No C, C++, `build.rs` toolchain or cross-compile concern; the six shipped targets
  and the Android/iOS builds are unaffected. It is plain safe-API Rust, so the verify crate keeps
  `#![forbid(unsafe_code)]` (batsat's own internals are not ours to forbid).
- **Maintenance.** Lower activity than splr but a release in 2025 and repository commits in 2026,
  versus varisat's last release in 2020. The solver is a deliberately simple MiniSat port, which
  makes it easy to vendor if upstream stops.
- **Performance fit.** Our formulas are small: thousands of variables for pf rule sets and CEL
  rules. MiniSat-class speed is sufficient. Add a conflict budget so a hard query returns `unknown`
  rather than hanging.
- **Risks and mitigations.** (1) Solver bug: every `refuted` witness is replayed through a
  separate evaluator, as above. (2) Upstream abandonment: vendoring is cheap. (3) Hard instances:
  conflict budget plus `unknown`. (4) A later need for strings or arithmetic: out of scope until a
  concrete feature asks, and then it is a new design decision, not a creeping encoding.

#### Owner decision: the duplicate `bit-vec`

Routes, none chosen here:

1. **Owner-approved `skip`** in `deny.toml` for `bit-vec@0.5`, with a reason, as done for
   `fallible-iterator@0.2` and `syn@2`. Smallest change: one small crate compiled twice.
2. **Patched or vendored batsat** on `bit-vec 0.10`. The solver is a small MiniSat port, so
   vendoring is feasible, but the repo then owns its maintenance and any `bit-vec` API change
   between 0.5 and 0.10 must be checked.
3. **varisat.** Its dependency tree was checked from the crates.io listing for 0.2.2 (2026-12-08)
   and is **worse**: normal dependencies include `thiserror ^1` (workspace: 2.0.21), `rustc-hash ^1`
   (workspace: 2.1.4) and `itoa ^0.4` (workspace: 1.0.19), each a duplicate, plus `ordered-float ^2`,
   `leb128`, `partial_ref` and `vec_mut_scan`, which are not in the workspace. At least three
   duplicates versus batsat's one, and it has had no release since 2020. Not a way out.

`splr` (MPL-2.0) would additionally need a licence exception and is not a fallback. The
implementing PR must run `cargo deny check` with the chosen route and record the result.

**No dependency is added by this PR.** `Cargo.toml`, `Cargo.lock` and `deny.toml` are untouched.
The first PR to use the solver adds `batsat` to root `[workspace.dependencies]` with
`default-features = false`, refreshes `desktop/Cargo.lock`, and passes `make rust-ci`.

## Sequencing

1. [#1234](https://github.com/tinkworks/spectra/issues/1234) service graphs: no solver, can start now.
2. [#1233](https://github.com/tinkworks/spectra/issues/1233) privacy queries: no solver (relational
   checks), so it can proceed in parallel despite being blocked by #1230.
3. Add `kae-spectra-verify` with batsat and the bit-blaster, with its own property tests
   (circuit versus direct evaluation).
4. [#1231](https://github.com/tinkworks/spectra/issues/1231) rule-set lint.
5. [#1232](https://github.com/tinkworks/spectra/issues/1232) reachability, with the pf parser and the
   recorded differential cases.

## Sources

- Backes et al., [Semantic-based automated reasoning for AWS access policies using SMT](https://www.amazon.science/publications/semantic-based-automated-reasoning-for-aws-access-policies-using-smt) (Zelkova).
- Backes et al., [Reachability analysis for AWS-based networks](https://www.amazon.science/publications/reachability-analysis-for-aws-based-networks) (Tiros).
- [Cedar policy language](https://github.com/cedar-policy/cedar) and its [symbolic compiler](https://github.com/cedar-policy/cedar-spec).
- [batsat](https://github.com/c-cube/batsat), [varisat](https://github.com/jix/varisat), [splr](https://github.com/shnarazk/splr), [rustsat](https://github.com/chrjabs/rustsat), [ascent](https://github.com/s-arash/ascent), [crepe](https://github.com/ekzhang/crepe), [datafrog](https://github.com/rust-lang/datafrog), [z3.rs](https://github.com/prove-rs/z3.rs): repositories; versions, licences and dependencies from the crates.io API.
- [cargo-deny licenses check](https://embarkstudios.github.io/cargo-deny/checks/licenses/cfg.html).
- [OpenBSD pf.conf(5)](https://man.openbsd.org/pf.conf) for rule evaluation (last match, `quick`), tables and anchors.
- [systemd.unit(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html) and [launchd.plist(5)](https://keith.github.io/xcode-man-pages/launchd.plist.5.html) for the service-graph edges.
