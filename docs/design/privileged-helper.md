# Privileged helper

Spectra has an optional root helper for telemetry that user-mode Spectra
cannot collect. The current implementation is a separate `spectra-helper`
binary installed as a LaunchDaemon and reached over a local Unix socket.

Most of Spectra works as the user. But three categories of telemetry
require root:

1. **System TCC.db** at `/Library/Application Support/com.apple.TCC/TCC.db`
   — needs Full Disk Access for the helper.
2. **`fs_usage` and `dtrace`-class probes** — kernel tracing,
   root-only.
3. **`powermetrics`** — root-only energy attribution.

Spectra splits these out into a separately-installed LaunchDaemon helper.
The local CLI talks to it over a local Unix socket when (and only when) it
needs root data. Users who don't install the helper still get every other
capability.

## Why two processes

A single binary that auto-elevates would either be setuid (a trust
nightmare on macOS, strongly discouraged) or would prompt for sudo
on every invocation (hostile UX). The right pattern on macOS is:

- An **unprivileged** local CLI that owns user-scoped data.
- A **privileged** long-running helper that owns root-scoped data,
  installed once with a single password prompt.
- A clearly-defined IPC boundary so the unprivileged tier
  can be reviewed independently and the privileged tier stays small.

This is the pattern Tailscale, Docker Desktop, 1Password, and the
macOS system itself (`launchd`, `coreduetd`, etc.) all use.

## Installation

```bash
sudo spectra install-helper
```

What this does:

1. Copies the `spectra-helper` binary to `/Library/PrivilegedHelperTools/`.
2. Installs a launchd plist at `/Library/LaunchDaemons/dev.spectra.helper.plist`.
3. Loads the daemon (`launchctl load -w`).
4. Prompts the user to grant Full Disk Access to the helper in System
   Settings → Privacy & Security → Full Disk Access.

Source builds install unsigned helpers by default. Release builds can require
Developer ID verification before any privileged copy happens:

```bash
sudo spectra install-helper --require-signed
```

The same policy can be enforced non-interactively with
`SPECTRA_REQUIRE_SIGNED_HELPER=1`. The installer verifies that the helper is
signed by a Developer ID Application certificate and passes strict
`codesign --verify` before it creates or modifies any root-owned files.

Release builds are meant to meet that check. The release workflow's `codesign`
job runs the same checks (through `scripts/verify-darwin-signature.sh`, which
adds the hardened runtime and secure timestamp that notarization requires) on
every binary it signs, and `homebrew-verify` repeats them after `brew install`
when the release was signed. Until the owner has created the signing secrets,
releases carry only the linker's ad-hoc signature and `--require-signed`
correctly refuses them. The check does not yet pin a Team ID (#738).

`SMAppService.daemon` / `SMJobBless` packaging is still future distribution
work. The current installer remains intentionally explicit and shell-based,
but the release path now has the signature verification needed before moving
to signed registration.

```bash
sudo spectra uninstall-helper
```

Reverses the steps above. Always available; nothing about the helper
is hard to remove.

## What the helper exposes

The helper's RPC surface is intentionally narrow. It listens on
`/var/run/spectra-helper.sock` with `0660` permissions:

| Method | Purpose |
|---|---|
| `helper.tcc.system.query(bundleID)` | Query system TCC.db for granted services |
| `helper.powermetrics.sample(duration_ms?, samplers?)` | One-shot powermetrics output; `duration_ms` defaults to 500 when omitted, must be positive, and is capped at 10000 (10 seconds); `samplers` is an optional allowlisted subset of `tasks,cpu_power,gpu_power,ane_power,network,disk,interrupts,thermal` |
| `helper.firewall.rules()` | Current pf firewall rules |
| `helper.fs_usage.start(pid, mode, duration)` | Start a bounded root `fs_usage` trace for one PID |
| `helper.fs_usage.stop(handle)` | Stop a trace and return captured output |
| `helper.net_capture.start(interface, duration, filters)` | Start a bounded root `tcpdump` capture with validated filters |
| `helper.net_capture.stop(handle)` | Stop a capture and return capture path + size metadata |
| `helper.process.tree()` | Process tree including processes the user can't see (e.g. system daemons) |
| `helper.eslogger.sample(duration_ms?, max_events?)` | Observe-only: a bounded window of Endpoint Security exec, fork and exit events from `/usr/bin/eslogger exec fork exit` (macOS 13+), limited to the caller's own processes; `duration_ms` defaults to 5000 and is capped at 60000, `max_events` defaults to 1000 and is capped at 10000 |
| `helper.health()` | Liveness + version |
| `helper.launchd.system.prepare(label, action)` | Verify a third-party system launch daemon and return the plan and a single-use token; admins only |
| `helper.launchd.system.disable(token)` | `launchctl disable`, then `bootout` when loaded, for the prepared daemon |
| `helper.launchd.system.enable(token)` | `launchctl enable`, then `bootstrap` when not loaded, for the prepared daemon |
| `helper.systemd.system.prepare(unit, action)` | Linux: verify a system service or timer unit and return the plan and a single-use token; admins only ([checks](../operations/startup-items.md#system-units---scope-system)) |
| `helper.systemd.system.disable(token)` | Linux: `systemctl disable --now` for the prepared unit |
| `helper.systemd.system.enable(token)` | Linux: `systemctl enable --now` for the prepared unit |
| `helper.process.root.prepare(pid, start_time)` | **Proposed, not implemented** (step 2): verify a root-owned process of a verified third-party bundle and return a single-use token; admins only |
| `helper.process.root.terminate(token)` | **Proposed, not implemented** (step 2): send SIGTERM once to the prepared process and report whether it exited |

`helper.fs_usage.start` requires a numeric PID and an allowlisted mode
(`filesys`, `pathname`, `exec`, `diskio`, or `network`). It defaults to
`filesys`, caps trace duration at 60 seconds, and never accepts an
arbitrary command string or file path. Handles are removed when stopped
or when the bounded trace reaches its duration limit. Each trace records
the peer UID that started it; `helper.fs_usage.stop` returns output only
to that UID or to root, and rejects every other caller without stopping
the trace.

`helper.net_capture.start` requires an interface name and accepts only
structured duration, snap length, host, port, and TCP/UDP protocol
filters. The helper generates unguessable output paths under a per-caller-UID
directory in `/var/tmp/spectra-netcap`. Both directories are root-owned and
search-only for other users (mode `0711`). The helper pre-creates each pcap
root-owned at mode `0600` before starting tcpdump. Tcpdump writes packet-buffered
pcap data to stdout; the helper directs stdout to that already-open file descriptor
and changes ownership of the verified completed pcap through the same descriptor.
It never accepts a caller-supplied output path. This keeps the
method from becoming a root arbitrary-file writer.
Captures are capped at 60 seconds. `helper.net_capture.stop` returns the
generated path and file size, not packet contents.

### `helper.eslogger.sample`

Implemented for [#751](https://github.com/tinkworks/spectra/issues/751). It is
the helper's only system-wide event source, so it is built to give each
caller its own processes and nothing else.

- **Fixed argv.** The helper runs `/usr/bin/eslogger exec fork exit` by
  absolute path, with an empty environment, stdin closed and `/` as the
  working directory. The spawn seam takes no arguments at all. The request
  accepts only `duration_ms` and `max_events`, and any other field (an
  argument, a path, a filter, a uid) is refused before anything runs.
- **Caller's uid only.** The uid is the one the kernel reports for the
  socket peer (`getpeereid`, `SO_PEERCRED`); nothing in the request names
  it. An event is returned only when every process it names has that uid
  as both its real and its effective uid: the instigating process, and an
  exec's new image or a fork's child. A setuid exec, root forking a user
  process, and a user process forking someone else's are all dropped.
  The uids come from Endpoint Security's audit tokens, which the kernel
  fills in. An event whose uids cannot all be read, or whose shape the
  parser does not know, is dropped and only counted (`unparsed`), so a
  schema change fails closed.
- **Data minimization.** Each event is projected onto a compact record:
  type, time, sequence number, pid, ppid, uid, executable path, an exec's
  argv and working directory, signing id, team id, CDHash, platform-binary
  flag, a fork's child pid and an exit's status. An exec's environment is
  never copied. Nothing else from the caller's own events is redacted. The
  number of other users' events is not reported.
- **Bounds.** One window per uid, at most two windows at once across all
  callers, `duration_ms` up to 60 s and `max_events` up to 10000. The
  response stops at 3 MiB, below the 4 MiB framing cap (`stop_reason`
  `max_bytes`). A line over 256 KiB is skipped unread and counted
  (`oversize`). The reader runs ahead of the collector through a channel
  that holds at most 1024 parsed lines, and only the first 4 KiB of
  eslogger's stderr is kept.
- **The child never outlives the window.** eslogger is killed and reaped
  when the window ends, when a cap is reached, when eslogger's output
  ends, when the caller hangs up, and when the helper shuts down. While
  the method runs, the dispatcher polls the connection for a hang-up
  without reading from it (`poll` plus `recv(MSG_PEEK)`), so a request the
  client pipelined is still served afterwards. On SIGTERM or SIGINT the
  helper cancels every running window and waits up to 3 s before it exits.
  If the helper is killed outright, eslogger's next write to the closed
  pipe ends it.
- **Failure modes.** Off macOS the method reports `unsupported on host OS`.
  A missing `/usr/bin/eslogger` (macOS 12 and earlier) is reported as such.
  If eslogger exits before it produced an event, for instance because the
  helper lacks Full Disk Access (`ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED`),
  the call fails with eslogger's exit status, the start of its stderr, and
  a Full Disk Access hint. If it exits later, the events so far are
  returned with `stop_reason` `eslogger_exited` and `eslogger_error`.
- **Schema instability.** Apple documents eslogger's JSON schema as not
  stable. The parser reads only the fields listed above, reports any
  `schema_version` other than 1 in `schema_versions`, and drops what it
  cannot read.

`spectra spawns --eslogger [--duration 10s] [--json]` is the consumer. It
calls the helper directly with the user's own connection, prints the window,
and on Ctrl-C exits at once, which closes the connection and stops eslogger.

Notably absent:

- **No arbitrary file reads.** The helper never accepts an arbitrary
  path. Each method has a fixed source.
- **No arbitrary command execution.** Each method invokes exactly one
  pre-defined system command with structured arguments.
- **System configuration mutation only per the reviewed designs listed
  here.** The only system configuration the helper changes is step 1
  below: the disabled override and loaded state of one verified
  third-party system launch daemon. It does not change any other launchd
  job, preferences, privacy databases, or installed software, and it never
  deletes, moves or edits a file to do so. It does write files of its own: `net_capture`
  creates the capture directories under `/var/tmp/spectra-netcap`, then a
  root-owned `0600` pcap in the caller's subdirectory, and chowns the pcap
  to the caller when the capture completes. A method that
  changes system configuration is added only after its own design,
  threat-model update, security review and owner approval (issue #600).
  Each step is **one reviewed method family**: a reviewed pair of
  compensating operations on one kind of target, or one one-way operation
  with no undo, which ships as a single step:
    - *Step 1, implemented:*
      [helper launchd mutation](helper-launchd-mutation.md). The family is
      disable/enable of a system launch daemon:
      `helper.launchd.system.prepare`, `.disable` and `.enable` for a
      `/Library/LaunchDaemons` job owned by a verified third-party bundle.
      `disable` and `enable` count as one step because they are a reviewed
      pair of compensating operations on the same target. They are not
      exact inverses: `enable` also bootstraps a daemon that is not loaded,
      and `disable` of a daemon that is not loaded does not load it first,
      so `enable` after `disable` can leave a daemon loaded that was not
      loaded before. They share every check, the token, the denylist and
      the audit format, so the review covers both at once. Shipping
      `disable` alone would leave users no supported way to undo it except
      `sudo launchctl`. It takes a label only, re-derives and verifies every
      path itself, never deletes, needs a single-use confirmation token bound
      to the planned commands and an `admin`-group caller. `enable` also
      bootstraps an unloaded daemon. It refuses configuration-profile
      managed daemons it can detect, and it always refuses labels and team
      ids in a root-owned denylist
      (`/Library/Application Support/Spectra/helper-denylist.plist`).
    - *Step 2, proposed (awaiting owner go-ahead, no code):*
      [helper root process terminate](helper-process-terminate.md).
      `helper.process.root.prepare` and `.terminate` send SIGTERM, once,
      to one running root-owned process whose executable belongs to a
      verified third-party app in `/Applications`. This is a one-way
      operation: a signal cannot be undone, so the step has no
      compensating pair. The request carries only a pid and the observed
      start time. The helper checks identity from the kernel, validates
      the running code with `codesign --verify +<pid>`, compares the
      kernel's running CDHash (`csops`) with the file's, and binds both
      into the token. It refuses the main processes of launchd jobs (step
      1's `disable` covers those) and children of denylisted jobs. It
      reuses step 1's admin gate, token mechanism in a separate store,
      mutation mutex and denylist. No SIGKILL.

## Wire protocol

JSON-RPC 2.0 over Unix socket, framed with length-prefix headers:

```
<8-byte big-endian length><JSON-RPC payload>
```

Why not gRPC: too much code for a tiny surface. Why not raw JSON
streams: framing makes recovery from partial reads trivial.

## Authentication and authorization

- **Filesystem permissions** on `/var/run/spectra-helper.sock` gate which
  users can connect. The installer creates an `_spectra` group, adds the
  invoking user, and the helper assigns the socket to `root:_spectra`
  with `0660` permissions at startup.
- **Caller credential check** via `getpeereid(2)` on the connected
  socket is implemented and passed to method handlers.
- **Method allowlist** is hardcoded in the helper. There is no dynamic
  capability negotiation.
- **Rate limiting** is enforced per caller UID in the helper dispatcher.
  The installed helper allows 120 requests per minute per UID before
  returning a JSON-RPC rate-limit error.

## What the local CLI does without the helper

Everything currently implemented today, plus:

- Per-user TCC.db (works as the user, no helper needed).
- `lsof` / `nettop` (work without root, just don't see system-only
  processes).
- `pmset -g assertions` (works without root for user-scope assertions).
- `ps`, `sample <pid>` for processes the user owns.
- All static inspection.

The helper is strictly additive. It unlocks specific telemetry; it
doesn't gate the core experience.

## Security boundary

```
Local CLI (your user)                        Privileged helper (root)
└── reads ~/Library/...                      └── reads /Library/...
└── runs ps/lsof/jcmd as user                └── runs fs_usage/powermetrics
└── writes ~/.spectra/                       └── writes nothing user-visible
└── reaches the helper over a local socket   └── exposes RPC over local sock only
                                                └── never reachable from the network
                ↓ JSON-RPC over Unix socket ↑
                  caller-authenticated, method allowlisted
```

The helper is not reachable from the network. It accepts only authenticated
local callers over its Unix socket.

## Code layout

```
cmd/
  spectra/                # local CLI
  spectra-helper/         # privileged helper, separate main package
internal/
  helper/
    dispatcher.go         # method dispatch
    framing.go            # length-prefixed JSON-RPC framing
    peeruid_darwin.go     # getpeereid
    methods.go            # TCC, powermetrics, fs_usage, process tree
  helperclient/           # used by local callers
    client.go
    fallback.go           # graceful "no helper installed" path
```

## Audit log

The LaunchDaemon plist sends stderr to `/var/log/spectra-helper.log`.
The helper writes one JSON object per handled request to stderr, so the
LaunchDaemon log captures caller UID, method, status, duration, and error
summary without recording request parameters.
`helper.eslogger.sample` adds one line per window with the caller UID, stop
reason and the event, unparsed and oversize counts. It never records an
event, a path or an argument.

```
{"time":"2026-05-05T17:33:21Z","uid":501,"method":"helper.tcc.system.query","ok":true,"duration_ms":4}
{"time":"2026-05-05T17:33:24Z","uid":501,"method":"helper.unknown","ok":false,"duration_ms":0,"error":"method not found"}
{"time":"2026-05-05T17:33:30Z","uid":501,"method":"helper.eslogger.sample","stop_reason":"duration","events":42,"unparsed":0,"oversize":0}
```

Users running with the helper installed can audit what got asked of
it. The local CLI never writes to this log directly.
`spectra install-helper` also installs
`/etc/newsyslog.d/spectra-helper.conf`, which keeps seven compressed
rotations and rolls the helper audit log after it reaches 1 MiB.

## Code signing and notarization

Release builds should run:

```bash
SPECTRA_SIGN_IDENTITY="Developer ID Application: Example, Inc. (TEAMID)" \
SPECTRA_NOTARY_KEYCHAIN_PROFILE=spectra-notary \
make release-check
```

`scripts/release-check.sh` builds both binaries, signs them with hardened
runtime (`--options runtime --timestamp`), verifies the helper's Developer ID
chain, and submits a zip to Apple notarization when notary credentials are
present. The script also accepts direct notary credentials through
`SPECTRA_NOTARY_APPLE_ID`, `SPECTRA_NOTARY_TEAM_ID`, and
`SPECTRA_NOTARY_PASSWORD`.

Tagged releases are signed and notarized by the release workflow's `codesign`
job, not by `make release-check`, once the owner has created the signing
secrets. It signs the darwin binaries with a Developer ID identity, the
hardened runtime and a secure timestamp, and submits them to Apple's notary
service, failing unless the result is `Accepted`. Bare binaries cannot be
stapled, so Gatekeeper checks the notarization ticket online. See
[Distribution](distribution.md#prebuilt-archives).

Future `SMAppService.daemon` registration should embed the helper in a signed
app-style release artifact and register it only after checking the helper
requirement against the same Team ID. Older macOS support can use the same
signed helper identity with an `SMJobBless` fallback.

## Why not a System Extension instead

System Extensions (NetworkExtension, EndpointSecurity) provide
kernel-grade visibility — packet inspection, exec/open events at the
kernel boundary — that even the privileged helper can't reach. But:

- They require an Apple-issued specific entitlement
  (`com.apple.developer.endpoint-security.client`) granted on a
  case-by-case basis after review.
- Months-long approval process.
- Heavier user-facing approval (a kernel extension–style prompt).
- Different debugging/distribution story.

A System Extension is a v2+ option once the unprivileged + helper
tier proves the product. Until then, the helper covers ~95% of what
deep diagnostics actually need.

## See also

- [distribution.md](distribution.md) — why this two-tier split is
  required by macOS distribution rules
- [threat-model.md](threat-model.md) — what the helper protects
  against and what's still in scope
- [architecture.md](architecture.md) — where the helper sits in the
  full daemon-client picture
