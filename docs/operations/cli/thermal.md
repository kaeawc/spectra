# spectra thermal

`spectra thermal [--json] [--watch 30s [--interval 2s]]` reports a `nominal`,
`warm` or `throttled` verdict plus the single reading that decided it: macOS
parses `pmset -g therm` (CPU speed/scheduler limits and warning levels), Linux
reads `/sys` thermal zones (placeholder trips and disabled zones ignored),
Processor/powerclamp cooling devices, a fan at its maximum state, and
`thermal_throttle` counters. A cpufreq cap is only a note unless a zone is also
warm; idle fans and firmware cooling offsets are notes too. `--watch` reports the worst verdict seen and any counter increase.
Exit codes: 0 nominal, 3 warm, 4 throttled, 1 error, 2 usage.
