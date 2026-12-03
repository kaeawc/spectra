# spectra whatswrong

access globally.

`whatswrong` also sums CPU per process family and reports multi-process
simulator/emulator families at 100% CPU or more (browser, build and Xcode
families need a higher bar) as "`<family>` uses N% of machine CPU", ranked above
single-process findings. Each names the family (for iOS simulators, the device
UDID), its process count, the age of its oldest member, and its heaviest
members; `--json` adds a `families` array. See
[Running processes](../../inspection/running-processes.md#process-families).

`spectra whatswrong` adds the same attribution, such as `OSLogService (17874)
busy, driven by CtrlProxyUITests-Runner (17649), launched by xcodebuild (17491)`,
when the busiest process is over 80% CPU.
