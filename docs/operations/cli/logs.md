# spectra logs

On Linux, `spectra logs` reads the systemd journal through `journalctl --output=json` and
prints the same entry shape as on macOS: `--process` matches `SYSLOG_IDENTIFIER`,
`--subsystem` is a systemd unit, and `--level` maps to a journal priority (`Fault` is `crit`
and above, `Error` is `err`, anything else `info`). Each entry's level comes from `PRIORITY`
(0-2 `Fault`, 3 `Error`, 4-5 `Default`, 6 `Info`, 7 `Debug`) and its timestamp is UTC.
`--predicate` is an NSPredicate and is refused there. Without read access to the system
journal (root, or the `systemd-journal` or `adm` group), journalctl shows only your own
entries. A missing `journalctl` or an unreadable journal exits `1` with journalctl's error.
`spectra timeline` on Linux shows process starts and journal errors; install history is
macOS-only.
