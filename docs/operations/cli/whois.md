# spectra whois

`spectra whois [--json] [--sudo] [--duration 3s] <pid>` (macOS only) attributes a
busy XPC/Mach service to the processes driving it. It samples the service, reads
the client PID from its `com.apple.NSXPCConnection.user.<service>.<pid>` (or
`.user.anonymous.<pid>`) dispatch queue names, and resolves each client to its
command line, parent chain, and launching tool (for example `xcodebuild`) with
its share of the sampled work. When the queue names carry no PID it falls back
to `lsmp` port ownership, which needs root. Root-owned services such as
`diagnosticd`, `logd`, and `mds_stores` can only be sampled with `--sudo`, which
runs `sample` and `lsmp` through `sudo -n`; run `sudo -v` first so it does not
need to prompt. `sample` and `lsmp` run from `/usr/bin`; set `SPECTRA_SAMPLE_BIN`
or `SPECTRA_LSMP_BIN` to run another binary instead (`spectra whatswrong` and the
daemon read the same variables). Under `--sudo` the overrides are ignored, so the
environment never picks what runs as root.
