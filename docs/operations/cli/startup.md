# spectra startup

`spectra startup [list] [--json] [--scope user|system|all] [--include-apple]`
lists what launches at login or boot on macOS, one row per item: launchd
plists from `~/Library/LaunchAgents`, `/Library/LaunchAgents` and
`/Library/LaunchDaemons` (`/System/Library` with `--include-apple`), with
label, program, trigger (`login`, `boot`, `interval`, `calendar`,
`on_demand`, `keep_alive`), scope, plist owner, enabled/disabled from
`launchctl print-disabled`, loaded/running and pid from `launchctl print
<domain>`, and the owning app with its team id. Login Items from
Background Task Management are merged in without root from the BTM store
(`btm_store` source, store version 16 only); when the store cannot be used the
`btm` source is `needs_root` unless run as root (`sfltool dumpbtm`), and the
`sources` field says so. `spectra startup disable <label>` and
`spectra startup enable <label>` change user-scope launchd items
(`launchctl disable` + `bootout`, `launchctl enable` + `bootstrap`); Apple,
system-scope, duplicate-label and BTM-only items are refused with the command
or System Settings pane to use instead. With `--scope system [--yes]` they
change a verified third-party daemon in `/Library/LaunchDaemons` through the
privileged helper, for administrators only: Spectra prints the target and the
exact commands and asks `[y/N]` on a terminal (`--yes` is required without
one). Without the helper they print the `sudo launchctl` commands and an
install hint. On Linux the items are systemd service and timer units with an
`[Install]` section (`systemctl list-unit-files` and `show`, system and
`--user` managers); `disable` and `enable` run `systemctl --user
disable|enable --now` on a user unit and refuse a system unit with the
`sudo systemctl` command. Exit codes: `0` ok, `1` error
(including a re-read state that does not match the change), `2` usage, `3`
refused. See [Startup items](../startup-items.md).
