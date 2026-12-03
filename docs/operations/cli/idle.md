# spectra idle

`spectra idle [--root DIR]... [--pids N,N] [--min-age 10m] [--max-cpu 1]
[--window 5s] [--timeout 1m] [--json]` lists long-idle holders: processes
under a root or named by pid that are older than `--min-age` and that, with
all their descendants, used under `--max-cpu` percent of one CPU (summed) over
the `--window` sample. Each has its parent chain, descendants and cheap wait
evidence (Linux `wchan`; open files named like locks). Nothing is killed.
Exit codes: `0` none found, `3` idle holders found, `1` error (including CPU
that could not be measured over a window and a `--root` that is not a
directory), `2` usage. See [Idle holders](../idle-holders.md).
