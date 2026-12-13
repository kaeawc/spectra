# Startup items

`spectra startup` answers "what launches at login or boot, who put it there,
and is it running?" with one row per item. On macOS the items are launchd
jobs and Login Items; on Linux they are systemd units ([Linux](#linux)).

```bash
spectra startup                      # same as: spectra startup list
spectra startup list --json --scope user
spectra startup disable com.example.agent
spectra startup enable com.example.agent --json
```

## Sources

Each row lists the sources that contributed to it, and the report's
`sources` array says whether each source could be read.

| Source | What it gives | Command or path |
|---|---|---|
| `launchd_plist` | label, program (`Program` or `ProgramArguments[0]`), trigger, plist owner | `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`; `/System/Library/LaunchAgents` and `LaunchDaemons` only with `--include-apple` |
| `launchctl_print_disabled` | enabled/disabled overrides (`disabled`/`enabled`, or `true`/`false` on older macOS) | `launchctl print-disabled gui/<uid>` and `launchctl print-disabled system` |
| `launchctl_print` | loaded, running, pid, last exit | `launchctl print gui/<uid>` and `launchctl print system` |
| `btm_store` | Background Task Management items: what System Settings > General > Login Items shows, read without root | the world-readable `/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v16.btm`; only store version 16 is decoded |
| `btm` | the same items, as the fallback when the store cannot be used and Spectra runs as root; otherwise reported as `needs_root` | `sfltool dumpbtm`, as root only |
| `owner` | owning app and team id | the `.app` containing the program, the plist's `AssociatedBundleIdentifiers`, an app whose bundle id equals or is a dotted prefix of the label, or BTM's parent app; team id from `codesign -dv` |

Loaded state comes from one `launchctl print <domain>` per domain: its
services table lists every loaded job with its pid. A per-label
`launchctl print gui/<uid>/<label>` would cost one call per item, and
`launchctl list` only covers the caller's own domain.

`trigger` is the strongest start condition: `keep_alive`, `login`
(`RunAtLoad` in an agent), `boot` (`RunAtLoad` in a daemon), `interval`
(`StartInterval`), `calendar` (`StartCalendarInterval`), or `on_demand`
(none of these: started by a socket, Mach port, watched path or by hand).
`triggers` lists every condition that applies. `disabled` is the launchctl
override when there is one, else the plist `Disabled` key, else BTM's
disposition (`disabled_by` says which). A malformed plist, or one without a
`Label`, is listed under `errors` and skipped.

## Scopes

- `user`: `~/Library/LaunchAgents` and per-user BTM items. The user can
  change these without root.
- `system`: `/Library/LaunchAgents` (loaded into every user's GUI domain),
  `/Library/LaunchDaemons` (the `system` domain), and BTM daemons. Changing
  these needs root.

`--scope user|system|all` filters the list (default `all`).

## Disable and enable

`spectra startup disable <label>` runs `launchctl disable gui/<uid>/<label>`
and then, if the job is loaded, `launchctl bootout gui/<uid>/<label>`, which
stops it. A bootout that finds the job already gone (`No such process`) is
treated as done; one that reports `Operation now in progress` is reported as
`pending`, since launchd may still be stopping the job.
`spectra startup enable <label>` runs `launchctl enable gui/<uid>/<label>`
and then, if the job is not loaded, `launchctl bootstrap gui/<uid> <plist>`.
Bootstrap loads the job and starts it only when the plist has `RunAtLoad`, so
enable undoes a disable for interval, calendar and on-demand jobs as well.
Both re-read the state afterwards, also when a command failed; `--json`
reports each command's argv, exit code and stderr with the item before and
after, and `mismatch` when the re-read state is not what was asked. Under
`sudo`, both act on the invoking user's (`SUDO_UID`) GUI domain.

Disable and enable always read every plist directory, `/System/Library`
included, whatever `--include-apple` says for `list`. Without `--scope
system`, Spectra changes user-scope launchd items only, and refuses (exit
`3`, no command run) with a reason:

| Reason | When | What to do |
|---|---|---|
| `apple_label` | the label starts with `com.apple.` | the exact `launchctl` command is printed for you to run if you are sure |
| `apple_plist` | a plist with that label is under `/System/Library`, for example a user copy of an Apple job in `~/Library/LaunchAgents` | the paths are printed; change it yourself if you are sure |
| `duplicate_label` | more than one plist defines the label; launchd loads one job per label, so Spectra cannot tell which one a change would act on | the paths are printed; remove or rename the extra plist |
| `system_scope` | the item is in `/Library/LaunchAgents` or `/Library/LaunchDaemons` | the exact `launchctl ...` commands are printed (with `sudo` for `/Library/LaunchDaemons` when not already root; an override in your GUI domain needs no root); a daemon in `/Library/LaunchDaemons` can be changed with `--scope system` (below) |
| `btm_only` | a BTM login item with no launchd plist (an app opened at login, or an SMAppService job inside an app bundle) | change it in System Settings > General > Login Items: `open "x-apple.systempreferences:com.apple.LoginItems-Settings.extension"` |
| `unknown_label` | no item has that label; it may be a Login Items entry when the `btm`/`btm_store` source could not be read | `spectra startup list` shows the labels; the Login Items pane is suggested |
| `unreadable_plist` | a plist that could not be parsed might define the label, so Spectra cannot rule out a duplicate | the unreadable paths are listed in the result's `unreadable_plists` field; fix or remove them |
| `unsupported_scope` | `--scope` is neither `user` nor `system` | |

Exit codes: `0` ok, `1` error (a failed `launchctl` command, or a re-read
state that does not match the change), `2` usage, `3` refused.

## System launch daemons (`--scope system`)

```bash
spectra startup disable com.example.agentd --scope system
spectra startup enable  com.example.agentd --scope system --yes --json
```

With `--scope system`, `disable` and `enable` change one third-party daemon
in `/Library/LaunchDaemons` through the [privileged
helper](../design/helper-launchd-mutation.md). Only an administrator (uid 0
or a member of `admin`) can do this. The steps are:

1. Spectra asks the helper to prepare the change. The helper takes the
   label only, and works out and verifies the plist, program, app bundle
   and team id itself. It refuses Apple jobs, daemons whose program is not
   in a signed third-party app, daemons whose program or any directory
   above it a non-root user could replace, daemons a configuration profile
   manages, and anything on the root-owned denylist
   (`/Library/Application Support/Spectra/helper-denylist.plist`).
2. Spectra prints the target (plist, program, bundle, team id, current
   state) and the exact `launchctl` commands the helper will run.
3. On a terminal it asks `Disable <label> for all users? [y/N]`. Without a
   terminal, `--yes` is required, or nothing changes (exit `3`). `--yes`
   confirms without asking.
4. The helper runs every check again, then runs the commands, and Spectra
   prints what ran (`via spectra-helper`) and the state afterwards. With
   `--json`, stdout is the helper's result object, and the plan goes to
   stderr.

`disable` runs `launchctl disable system/<label>`, then `launchctl bootout
system/<label>` if the daemon was loaded. `enable` runs `launchctl enable
system/<label>`, then `launchctl bootstrap system <plist>` if it was not
loaded. Bootstrap loads the job. It does not guarantee a process starts:
an on-demand daemon stays loaded but not running until something triggers
it, and the result shows `loaded,not running`.

The confirmation is single use and lasts 60 seconds. If anything about the
daemon changed between the plan and the confirmation, including whether it
is loaded, the result is `target_changed` and nothing runs; run the command
again to see the new plan. The helper allows 30 prepares per minute and 10
changes per 10 minutes for each user, one change at a time; past that, the
command exits `1` with "too many changes".

Without the helper installed, or when its socket refuses the connection,
the command prints the `sudo launchctl` commands as before, plus the hint
`sudo spectra install-helper`, and exits `3`. Running as root still goes
through the helper, so every change is in its audit log
(`/var/log/spectra-helper.log`).

The helper's refusal reasons are listed in the [design's failure
modes](../design/helper-launchd-mutation.md#failure-modes).

## Background Task Management limits

- Login Items are read without root from the BTM store file, decoded as an
  NSKeyedArchiver binary plist (`btm_store` source). Only store version 16
  is decoded; the newest `BackgroundItems-v<N>.btm` is used. The input is
  vetted before decoding (binary plist header, bounded object count) and the
  decode is time-bounded. If the store is missing, of another version,
  malformed, or too slow to decode, Spectra falls back to `needs_root`
  for the `btm` source and lists launchd plists only.
- `sfltool dumpbtm` asks for administrator authorization in a dialog when it
  is not run as root, and blocks until the dialog is answered. Spectra
  therefore runs it only as root, and only when the store cannot be used.
  Under `sudo`, Spectra reports the invoking user's (`SUDO_UID`) session.
- The store lists only users whose generated UUID Spectra can resolve (the
  caller's own, root, nobody); other users' records are skipped.
- Without BTM, apps that open at login through `SMAppService` and helper jobs
  whose plists live inside an app bundle are not listed; launchd plists in
  the three directories above are always listed.
- `sfltool dumpbtm` output is undocumented. Spectra keys only on the record
  headers, `#N:` item markers and `Key: value` lines, keeps launchd agents
  and daemons, login items and apps registered to open at login, and drops
  developer groups, disabled parent apps, and Quick Look, Spotlight and dock
  tile plug-ins. Items recorded for other users are skipped.
- A BTM legacy agent or daemon and its launchd plist are one row, matched by
  plist path and then by label.
- Two plists that define the same label in the same domain are two rows, each
  with `duplicate_of` naming the other plist; the table prints a
  `duplicate label` line under each.

## Linux

On Linux the items are the service and timer units systemd starts at boot or
login: those `systemctl list-unit-files --type=service,timer` reports as
`enabled`, `disabled`, `masked` or `linked` (and their `-runtime` forms).
`static`, `indirect`, `generated`, `transient` and `alias` units are started
by something else and are left out, as are templates (`name@.service`). One
`systemctl show` per manager supplies the rest. `--scope system` reads the
system manager (`systemctl`), `user` the user manager (`systemctl --user`),
`all` both; each is one entry in `sources`, and a manager that cannot be
reached (no user bus under `sudo`, say) is an `error` source, not a failure.
`--include-apple` has no effect.

| Field | From |
|---|---|
| `label` | the unit name (`Id`) |
| `kind` | `service` or `timer` |
| `plist_path` | `FragmentPath`, the unit file |
| `program`, `program_arguments` | the first `ExecStart` |
| `trigger`, `triggers` | `keep_alive` (`Restart=` other than `no`), `login` (an enabled user unit), `boot` (an enabled system unit), `interval` (a timer's `OnUnitActiveSec`/`OnUnitInactiveSec`), `calendar` (a timer's `OnCalendar`), else `on_demand` |
| `disabled`, `disabled_by` | `UnitFileState` `disabled` or `masked` |
| `run_at_load` | `UnitFileState` `enabled` |
| `loaded` | `ActiveState` `active`, `activating` or `reloading` (a waiting timer is active) |
| `running`, `pid` | `MainPID` |
| `last_exit` | a non-zero `ExecMainStatus` |

`spectra startup disable <unit>` runs `systemctl --user disable --now --
<unit>`, which removes the unit's `[Install]` links and stops it; `enable`
runs `systemctl --user enable --now -- <unit>`, which links and starts it.
Both re-read the state afterwards: `mismatch` is set when a disabled unit is
still enabled or active, or an enabled one still disabled. Without `--scope
system`, a system unit is refused (`system_scope`, exit `3`) with the `sudo
systemctl disable|enable --now -- <unit>` command to run. An unknown unit is
`unknown_label`, and a `--scope` other than `user` or `system` is
`unsupported_scope`.

### System units (`--scope system`)

```bash
spectra startup disable docker.service --scope system
spectra startup enable  apt-daily.timer --scope system --yes --json
```

With `--scope system` on Linux, the privileged helper changes one system
unit, in the same steps as a launch daemon on macOS (above): the helper
verifies the unit and returns the plan and a single-use token, Spectra prints
the unit file (with its SHA-256), the program, the state and the exact
command, asks `Disable <unit> for all users? [y/N]` on a terminal (or takes
`--yes`), and the helper checks everything again before it runs `systemctl
disable|enable --now -- <unit>` and re-reads the state. Only uid 0 or a
member of `sudo`, `wheel` or `admin` can do this. The helper refuses:

| Reason | When |
|---|---|
| `not_admin` | the caller is not root and in none of those groups |
| `denylisted` | the unit is the helper's own, systemd's (`systemd-*`), D-Bus, a login (`getty@`, `user@`), remote access (`ssh`, `sshd`), network setup, a firewall, AppArmor, SELinux relabelling or auditd |
| `unknown_label` | systemd has no such unit |
| `alias` | the name is an alias; name the unit itself |
| `masked`, `not_loaded` | the unit is masked, or not loaded |
| `no_install` | the unit file state is not `enabled` or `disabled` (`static`, `indirect`, `generated`, a `-runtime` state, ...) |
| `system_path` | the unit file is not directly in `/etc/systemd/system`, `/usr/lib/systemd/system` or `/lib/systemd/system` (or a drop-in is not under a system unit directory) |
| `unit_permissions` | the unit file or a drop-in is a link, not a regular file, not root's, or writable by group or others, or a directory above it is |
| `unreadable_unit` | the unit file could not be read |
| `program_writable` | for `enable`: the program the unit (or the service a timer triggers) starts as root is not root's, or a non-root user could replace it or a directory above it |
| `token_invalid`, `token_expired`, `target_changed` | as on macOS; the unit's run state alone is not a change |

The limits, the 60-second token and the audit log
(`/var/log/spectra-helper.log`, events `systemd.system.prepare`,
`.disable` and `.enable`) are the launchd methods'. Without the helper, or
when its socket refuses the connection (only root and the `spectra` group can
open it), the `sudo systemctl` command is printed with the hint `sudo spectra
install-helper`, and the exit is `3`.
