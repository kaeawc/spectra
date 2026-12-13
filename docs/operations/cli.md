# CLI

`spectra` performs diagnostics on the local Mac.

```bash
spectra /Applications/Slack.app
spectra --json /Applications/Slack.app
spectra snapshot --baseline pre-incident
spectra diff baseline pre-incident live
spectra jvm
spectra network
spectra toolchain
```

The principal commands are `inspect`, `list`, `snapshot`, `diff`, `jvm`,
`network`, `power`, `storage`, `process`, `toolchain`, `rules`, `issues`, `alerts`,
`whatswrong`, and `playbook`. Run `spectra help` for the installed command list.

Each command has its own page under `operations/cli/`. To document a new
command, add `docs/operations/cli/<command>.md`, one row to the table below,
and one nav line in `mkdocs.yml`.

## Shared flags

- `--json` emits the command's machine-readable output on every command that
  documents it.
- `--no-daemon` skips the per-user daemon for commands that can use it, and
  `SPECTRA_NO_DAEMON=1` disables daemon access globally.

## Exit codes

`0` is success and `2` is a usage error. `1` is a runtime or output error,
including a host-OS-unsupported source (see below). `spectra load` also uses `3`
(hold) and `4` (backoff); each command page lists any other codes.

## Commands

| Command | Covers |
| --- | --- |
| [`spectra alerts`](cli/alerts.md) | Daemon alerts, health summary and notification stream. |
| [`spectra crash`](cli/crash.md) | Decode `.ips` crash reports (`crash inspect`). |
| [`spectra daemon`](cli/daemon.md) | Local per-user daemon lifecycle and profiling. |
| [`spectra du`](cli/du.md) | Largest directories and files under a path by allocated size. |
| [`spectra fswatch`](cli/fswatch.md) | Which processes churn files under a path. |
| [`spectra idle`](cli/idle.md) | Idle processes holding resources under directories. |
| [`spectra impact`](cli/impact.md) | Per-pid energy impact (macOS) and `procdiag` (Linux). |
| [`spectra lineage`](cli/lineage.md) | Who started a process and what it started. |
| [`spectra load`](cli/load.md) | Can this machine take another job? Admit, hold or backoff. |
| [`spectra logs`](cli/logs.md) | System log reads and `timeline` on Linux. |
| [`spectra memtrace`](cli/memtrace.md) | Track a process memory over time. |
| [`spectra network`](cli/network.md) | Who is using the network right now (`network top`). |
| [`spectra orphans`](cli/orphans.md) | Orphaned processes and their origin. |
| [`spectra owner`](cli/owner.md) | Who has a port, path or directory tree (`owner --under`). |
| [`spectra process`](cli/process.md) | Running processes, `--classify`, Linux executable paths. |
| [`spectra sample`](cli/sample.md) | Sample a process. |
| [`spectra spawns`](cli/spawns.md) | Trace process spawns. |
| [`spectra startup`](cli/startup.md) | Startup items, list and enable/disable. |
| [`spectra storage`](cli/storage.md) | Volumes, mounts and Spotlight state. |
| [`spectra thermal`](cli/thermal.md) | Thermal pressure and optional watch mode. |
| [`spectra uninstall`](cli/uninstall.md) | Plan and apply an app uninstall. |
| [`spectra whatswrong`](cli/whatswrong.md) | Ranked findings, process families and attribution. |
| [`spectra whois`](cli/whois.md) | Attribute a process to its responsible app (macOS only). |

## Platform support

Some commands read macOS-only sources. On Linux they exit `1` with an
"unsupported on host OS (linux)" error instead of returning empty results:
`spectra updates --history` and `spectra crash` readiness.
`spectra crash list|signatures|oom` need `--dir` with copied `.ips` reports
there, while `crash inspect|resource|state` parse given files on any host.

On Linux, `spectra updates` reads the package manager's log instead of
`/var/log/install.log`: dpkg's `/var/log/dpkg.log` and its rotated copies
(`install`, `upgrade`, `remove` and `purge` lines, in the host's time zone),
dnf's `/var/log/dnf.rpm.log` (its `SUBDEBUG` transaction lines) and pacman's
`/var/log/pacman.log` (its `[ALPM]` package lines). Each entry's `process` is
`dpkg`, `dnf` or `pacman`. A log the user may not read stops the command with
its path; run as root or as a member of the `adm` group.

`spectra schedule` uses a launchd agent on macOS and a systemd user timer on
Linux. There, `install` writes `spectra-snapshot.service` and
`spectra-snapshot.timer` to `$XDG_CONFIG_HOME/systemd/user` (default
`~/.config/systemd/user`), then runs `systemctl --user daemon-reload`,
`enable` and `restart` on the timer. The timer runs `spectra snapshot` once at
start and then every `--interval`; its output goes to the journal. `uninstall`
disables the timer and removes both units, `status` prints
`systemctl --user show` of the timer, and `print-plist` prints both units.

## Cross-machine access

Spectra has no `serve`, `connect`, `fan`, `hosts`, or `install-daemon`
commands. Cross-machine operations use the separately distributed Spectra
Remote project.
