# spectra owner

`spectra owner [--json] <target>` answers "who has this?" for a port (`:8080`,
`tcp:8080`, `udp:53`), a file path, or a pid. Ports list the processes listening
on or connected from that local port; paths list processes holding the file open
(with fd mode), as their cwd, or as their executable; a pid shows its user,
executable and start time. Every owner includes its parent chain up to pid 1.
macOS uses `lsof`, Linux uses `ss` and `/proc`. Without root only your own
processes are visible, and the output says the result may be incomplete. Exit
codes: 0 owner found, 1 error, 2 usage, 3 no owner found.

`spectra owner --under [--json] [--timeout 30s] DIR [DIR...]` lists every
visible process whose working directory is DIR or below it, with pid, command,
cwd, start time and parent chain. Directories and cwds are compared as given
and symlink-resolved. Spectra itself and its own children are left out.
On macOS, lsof's escaped names (`\xc3\xbc`, `\t`, `\\`) are decoded and a cwd
that differs only in case is matched by file identity. `incomplete: true`
means another user's process could not be read. `--timeout` bounds the run
(default 30s); reaching it exits `1`, never "none found". Flags may follow the
directories. Exit codes: `0` found, `3` none found and every process was read,
`4` none visible but some processes could not be read, `1` error (including a
failed `lsof` or an empty process table), `2` usage. See
[Working-directory owners](../owner-under.md).
