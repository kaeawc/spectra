----------------------- MODULE DaemonLifecycleTraces -----------------------
\* Written by crates/daemon/src/lifecycle/trace_tests.rs from the steps the real server,
\* tick loop and ensure_running took; do not edit. `SPECTRA_TRACE_UPDATE=1 cargo test -p
\* kae-spectra-daemon lifecycle_traces` rewrites it; MCDaemonLifecycleTraces replays it.
RecordedTraces == [
    restart |-> <<
        [p |-> 21, e |-> "nodaemon"],
        [p |-> 21, e |-> "spawn", s |-> 1],
        [p |-> 21, e |-> "poll"],
        [p |-> 1, e |-> "start"],
        [p |-> 11, e |-> "tick"],
        [p |-> 21, e |-> "dial"],
        [p |-> 11, e |-> "checked"],
        [p |-> 11, e |-> "applied"],
        [p |-> 21, e |-> "reply"],
        [p |-> 11, e |-> "tick"],
        [p |-> 21, e |-> "shutdown"],
        [p |-> 1, e |-> "closing"],
        [p |-> 11, e |-> "cancelled"],
        [p |-> 1, e |-> "hooked"],
        [p |-> 1, e |-> "stopped"],
        [p |-> 21, e |-> "closed"],
        [p |-> 21, e |-> "nodaemon"],
        [p |-> 21, e |-> "spawn", s |-> 2],
        [p |-> 21, e |-> "poll"],
        [p |-> 2, e |-> "start"],
        [p |-> 12, e |-> "tick"],
        [p |-> 21, e |-> "dial"],
        [p |-> 12, e |-> "checked"],
        [p |-> 12, e |-> "applied"],
        [p |-> 21, e |-> "shutdown"],
        [p |-> 2, e |-> "closing"],
        [p |-> 2, e |-> "hooked"],
        [p |-> 2, e |-> "stopped"]
    >>,
    refused_then_idle |-> <<
        [p |-> 21, e |-> "nodaemon"],
        [p |-> 21, e |-> "spawn", s |-> 1],
        [p |-> 21, e |-> "poll"],
        [p |-> 22, e |-> "nodaemon"],
        [p |-> 22, e |-> "spawn", s |-> 2],
        [p |-> 22, e |-> "poll"],
        [p |-> 1, e |-> "start"],
        [p |-> 11, e |-> "tick"],
        [p |-> 2, e |-> "refused"],
        [p |-> 22, e |-> "dial"],
        [p |-> 21, e |-> "dial"],
        [p |-> 11, e |-> "checked"],
        [p |-> 11, e |-> "applied"],
        [p |-> 21, e |-> "hangup"],
        [p |-> 22, e |-> "hangup"],
        [p |-> 1, e |-> "closing"],
        [p |-> 1, e |-> "hooked"],
        [p |-> 1, e |-> "stopped"]
    >>
]
=============================================================================
