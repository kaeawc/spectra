# spectra load

`spectra load` answers "can this machine take another job?" in one call. It
exits `0` (admit), `3` (hold: 1-minute load at or above
`--max-load-per-cpu` x CPUs, available memory below `--min-free-gb` GiB,
memory that could not be read: it fails closed, or free disk space on
`--path` below `--min-free-disk-gb` GiB or unreadable) or `4`
(backoff: memory below `--backoff-free-gb` GiB or free disk space below
`--backoff-free-disk-gb` GiB), and attributes CPU and RSS to
processes, families and git worktrees (`--root DIR`, repeatable, names a
worktree directory for the `roots` cause). `--json` emits stable snake_case
fields including `elapsed_ms` and `cpu_window_ms`. On Linux, per-process CPU
is measured over a short window (`--sample`, default `500ms`) from two
`/proc/<pid>/stat` readings, matched by pid and start time, so a busy-now
process outranks one that was only busy earlier; `--sample 0` falls back to
whole-lifetime averages. On macOS `--sample` measures host-wide CPU from
two `host_statistics(HOST_CPU_LOAD_INFO)` tick readings instead of running
`top`; `--sample 0` disables it. `host_cpu_pct` is the busy share over the
window in percent, present only when host CPU was sampled. `cpu_basis` says what the CPU figures mean:
`window` (Linux delta over `cpu_window_ms`), `recent` (macOS, where `ps`
reports a decaying recent average; `cpu_window_ms` is `0`) or `lifetime`
(Linux with `--sample 0`, or nothing could be diffed; `cpu_window_ms` is
`0`). A process that started during the window is scored on its CPU over the
window. The text output has a `cpu` line saying which basis applied.

`--path <dir>` names the directory whose volume's free space is checked and
reported; `--min-free-disk-gb <gib>` holds and `--backoff-free-disk-gb <gib>`
backs off when the volume has less free space than that (default 0, off).
Both thresholds require `--path`; with both at 0 the path is not read and no
disk fields are emitted. The disk check reads `statvfs` (`f_bavail *
f_frsize`) on Linux and macOS. Its JSON fields are `min_free_disk_gb`,
`backoff_free_disk_gb`, `disk_path` and `disk_free_bytes` (omitted when
unreadable); the text output adds a `disk` line after `memory`, and when a
disk check decides a hold or backoff (and no cgroup CPU check escalates it)
the cause is `disk`. Memory backoff still wins over disk backoff; within the
holds load comes first, then memory, then the fail-closed disk checks. The
admit reason names free disk space only when a disk threshold is set.

Inside a container, CI runner or agent VM with cgroup limits, Linux also
reports the process's cgroup slice: a `cgroup` object (CPU quota, memory
limit, used and available memory, PSI) and `effective_cpus` /
`effective_available_bytes`, the smaller of the host and cgroup figures, plus
a `cgroup` line in the text output. They are omitted when no limit applies.
The verdict and the host fields are unchanged; see
[command schemas](../../reference/command-schemas.md#spectraload).

When the per-user daemon is running, `spectra load` and `spectra idle` ask it
(`load.report` / `idle.report`) instead of measuring in their own process.
On Linux the daemon keeps a reading of every process's CPU each second while
these are being asked for (it stops after 10 idle minutes), so a call diffs
against a reading already at least the window old and returns in tens of
milliseconds instead of sleeping through `--sample` or `--window`;
`cpu_window_ms` / `window_ms` give the window actually measured, which can be
a little longer than asked. The first call after a quiet spell still waits
the window. `spectra-mcp` keeps the same tracker in-process for its `load`
and `idle` tools. `--no-daemon` (or `SPECTRA_NO_DAEMON=1`) measures locally;
a missing or older daemon falls back to local measurement silently.

The `cause` kind is `indexing`, `roots`, `ci-runner`, `disk`, `other` or `none`.
`ci-runner` names work from a self-hosted CI runner on the host: a process
with a GitHub Actions `Runner.Worker` / `Runner.Listener`, `gitlab-runner` or
`buildkite-agent` ancestor, or a cwd under an `actions-runner*/_work/`
directory. Its `runner` field names the runner and `repo` the job's
repository directory (`_work/<repo>/<repo>`) when a cwd shows it; the same
processes form one `ci-runner` family per runner. A process whose cwd is
under a `--root` stays with that root. CI is summed across every runner
install, so when `--root` is given each root's total CPU (all its worktrees
together) is compared with the CI total: the busiest root wins when its total
is at least the CI total (a root at 200% beats four CI jobs at 40% each, 160%;
it loses to four at 80% each, 320%), and CI stays the cause otherwise. A
leading lane is therefore still reported as `roots`.

`devices` counts booted iOS simulators (one per CoreSimulator device UDID) and
running Android emulator instances (one per `qemu-system-*` process that has
an `emulator` launcher ancestor, an AVD name or an `/emulator/qemu/` path, so
colima, lima, podman machine and libvirt qemu are not counted; or an `emulator`
launcher with none below it; `avd` from `-avd NAME` or `@NAME`). `booted_recently`
counts those whose earliest process started within `--boot-window` (default
`5m`, also `boot_window_seconds`); `by_root` counts devices whose process cwd
or parent chain lies under a `--root`. Simulators are started by
CoreSimulator, not by the shell that ran `simctl boot`, so they rarely carry a
root. Each `list` entry has `kind`, `id`, `pid`, `members`, `cpu_pct`,
`rss_kib`, `started_at`, `age_seconds`, `booted_recently` and `root`.

When the cause is `indexing` and `--root` is given, `spotlight` reports each
root: `excluded` (`true` for a `.noindex` suffix on the root or any ancestor
directory name, a `.metadata_never_index` marker at the root or above (newer
macOS may ignore that marker inside ordinary folders, so prefer `.noindex` or
the privacy list), or a matching entry in the volume's Spotlight privacy list; `false`
when that list was read and does not name it; `null` when there is no marker
and the list, which is root-only on current macOS, cannot be read),
`privacy_list` (`listed`, `not_listed` or `unreadable`), `volume` (the
volume's `mdutil` state as `spectra storage --spotlight` reads it), `size`
(file count and allocated bytes from a walk bounded to 3 seconds; `partial`
when it hit the bound) and a `hint` naming the action: exclude the root, or
shrink it. Nothing is written or changed. On Linux each entry carries only
`unsupported`.
