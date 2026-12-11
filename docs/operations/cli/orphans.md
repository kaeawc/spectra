# spectra orphans

`spectra orphans [--root DIR]... [--min-age 1m] [--pids] [--no-daemon] [--json]` finds
leftover processes from worktrees and finished jobs: parent pid 1, a readable
working directory under a root (default: the current directory), and older than
`--min-age`. Spectra itself and its ancestors are excluded. PPID 1 is a
heuristic: it also covers per-user launchd/systemd services, tools that
daemonize on purpose, and anything started with nohup/disown. The list is
evidence, not a kill list, and a candidate with descendants may be the parent
of live work. Each candidate reports pid, user, age, RSS, CPU, cwd, command
name, full command line (truncated to 120 characters in text, complete as
`command_line` in JSON), descendant count and subtree RSS. `cwd_missing` is set
only when the directory does not exist (including a Linux `(deleted)` cwd);
`cwd_unreadable` marks any other stat failure such as a permission error or an
unmounted volume. Output is grouped by worktree like `spectra load`; group
RSS is the sum of subtree RSS ("incl. descendants"). A process whose cwd is
inside a `.../worktrees/<name>` directory that lost its `.git` is grouped under
that directory with `worktree_removed: true`. Known daemonize-by-design tools
(tmux, screen, adb, emulator, qemu-system-*, caffeinate, Gradle and Kotlin
daemons, ssh-agent, gpg-agent, dockerd, containerd, colima, lima*, syncthing)
are flagged `daemon_by_design: true`, shown in a trailing "Probably intentional
(daemonize by design)" section, and excluded from `--pids` and the exit code.
`--pids` prints a space-separated pid line of the remaining candidates for you
to review; the command never kills anything. Processes with an unreadable
working directory are skipped and counted. Exit codes: `0` none found, `3`
non-daemon orphans found, `1` runtime or output error, `2` usage error.

On Linux the parent test reads the cgroup: a child of init counts unless its
cgroup is under a `.service` unit, and a child of `systemd --user` counts when it
sits in a `.scope`. Inside a `.service` cgroup, a child of init still counts when
it is not that cgroup's earliest process (the unit's main process): that is
what a CI step's `nohup cmd &` or a tool run by a service-run agent leaves
behind.

Each candidate also carries an `origin` from the running daemon's spawn
records (see [Daemon](../daemon.md)); the command never starts the daemon.
`known: true` means the daemon saw the process with its original parent:
`parent` has that parent's pid, start time, name, `command_line`, `cwd`, whether
it is `alive`, and `exited_at` (the first probe that no longer saw it). The
recorded ancestors are classified by role from their name and argv only (dead
processes have no executable to inspect): `session` is the nearest ancestor
that is an `ai_agent`, `terminal` or `shell`, and `agent` the nearest
`ai_agent`, live or dead. Without the daemon (or with `--no-daemon` or
`SPECTRA_NO_DAEMON=1`), without a start time, without a matching record, or
when the daemon first saw the process already reparented, `known` is false and
`reason` says why. Text output adds an `origin:` line under candidates with a
known origin.
