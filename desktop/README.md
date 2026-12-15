# spectra-desktop

<img src="assets/brand/spectra-icon.svg" alt="Spectra" width="128">

A diagnosis-first desktop app for every process on this machine, built with
[Rune](https://github.com/anomalyco/rune). It opens on what's wrong, worst first; each finding
expands into its evidence and a fix. Next to that is a list of everything running, grouped the
way people think of it: an app with all its helpers is one row, twelve `zsh` are one row, and
each opens onto its processes.

**Install.** Each [Spectra release](https://github.com/tinkworks/spectra/releases) has the app as
`spectra-desktop_<tag>_darwin_arm64.tar.gz` (Apple silicon) and `..._darwin_amd64.tar.gz` (Intel),
listed in the release's `SHA256SUMS` and attested like the CLI archives. Each holds `Spectra.app`,
signed with Spectra's Developer ID and notarized (as the CLI binaries are, when the release was
cut with the signing secrets), so it opens without clearing the quarantine flag:

```bash
tar xzf spectra-desktop_v*_darwin_arm64.tar.gz
open spectra-desktop_v*_darwin_arm64/Spectra.app
```

It isn't on crates.io (Rune comes from git); build it from source with `cargo build --release`
in this repository's `desktop/` directory. Its version equals the Spectra workspace version (`scripts/release-desktop-version.sh` checks
it), and the release workflow builds, signs and notarizes it with the CLI's archives when a `v*`
tag is pushed (`docs/operations/releasing.md` at the repository root).

It reads two feeds from the [Spectra](https://github.com/tinkworks/spectra) CLI, each on its own
thread, so nothing needs setting up:

- The process list about every 2 s (what `spectra process -json --classify` prints): every
  process with its role (app, helper, AI agent, terminal, shell, developer tool, system), its
  runtime (Electron, JVM, Node, Bun, Go, Rust, Python, native and more), the app it belongs to
  and its code signature. Without the daemon it is read in-process through the command layer
  (`spectra_cli::process::collect_classified`), with one classifier kept for the app's lifetime: only the
  first reading classifies every executable cold (`codesign` on each), later ones only the new
  ones.
- JVMs in depth: heap, GC, classes and threads (what `spectra jvm -json` prints), from the
  daemon's `jvm.list` when it answers it, else read in-process through the command layer
  (`spectra_cli::jvm::collect`). A reading is slow (about 17 s, and about as many CPU-seconds with a
  dozen JVMs), so it rests 30 s between readings, 2 s while a JVM's page is open, and doesn't run
  at all while the process list shows no JVM.

The window asks for each reading after the last one landed and rested. While the window is
hidden, minimised or covered, nothing is read: the feeds, the Machine readings, an open page's
live charts and Logs' Follow, the Activity and Network pages, the Overview's "Right now" look and
the Storage page's Time Machine read and the Compare page's list all rest (except Activity's "Keep recording"; a folder being
measured may finish), and coming back reads at once.

**Spectra's daemon.** Where the daemon (`~/.spectra/daemon.sock`, started with
`spectra daemon start` if its socket is missing) already holds a reading, the app asks it on one
long-lived connection instead of starting a `spectra` process. One table in `src/daemon.rs`
decides, from the methods `daemon.status` lists: the process list from `process.list` (asked
every 2 s while the window shows, from the daemon's shared snapshot; taken fresh after a Quit or
Kill), JVMs from `jvm.list`, the load average from the host sample
`alerts.subscribe` pushes (else `watch.current`), and the Machine page's memory, thermal, power
and network readings from `memory.current`, `thermal.current`, `power.current` and
`network.current`. A daemon without a method, or none at all,
leaves that call to the command layer in-process (the CLI, for the pages still on it). A daemon that has the method but fails a call (on a busy
Mac its own collection can time out) gives a failed reading: the page keeps its last numbers,
says so, and asks the daemon again next time; no `spectra` process is started for it. The
connection is made on a thread of its own: a call never waits on another's reconnect, and waits
at most half its deadline for one before the CLI runs it.

Set `SPECTRA_BIN` if `spectra` isn't on `PATH`. A Spectra too old for `--classify` gets a notice
saying so; the JVM views keep working.

A process reading that fails, or lists nothing, keeps the last good list on screen, and a plain
line says so: "Updated 12 s ago · last reading failed: …". The same line appears, without the
failure, once the numbers are more than three refreshes old. A reading still running after 30 s
(the first, cold classification takes about 20 s) is stopped, its `codesign` runs with it, and
counts as failed; a JVM reading gets 90 s.

What it shows:

- **Overview**: process count, CPU in use, the kinds of process holding the most memory, then
  every finding. Process findings: CPU above 80% of a core in each of the last 31 readings
  (over a minute), memory up at least 20% and 50 MB across at least 60 readings (about two
  minutes) without falling more than 2% between two of them, an invalid code signature, and
  one summary of unsigned and ad hoc signed processes. A process younger than five minutes
  (from its start time) gets no CPU or memory finding: starting up is busy and grows. JVM
  findings: heap pressure, old-generation growth, slow full GCs, metaspace pressure, no heap
  dump on OOM.
  - **Right now**, at the top: why this Mac may be slow at this moment, from the daemon's
    cached `whatswrong.current` look when it answers it, else the command layer's `whatswrong`
    in-process (`spectra_cli::whatswrong::collect`); never a `spectra` process. Up to three causes, worst first, each with its evidence in plain
    words and a link to the page that shows more: a process's page, an app's page when a busy
    group (a browser, an editor and what it runs) belongs to an app, or the Machine page for
    memory pressure, swap and heat. A group's busiest process is not listed again on its own. A
    cause that says what a finding already says shows once, up here, with that finding's fix,
    and the finding leaves the list below. When nothing stands out it says so in one line. It
    asks Spectra when the Overview opens and then at most every 30 s while the Overview is on
    screen, off the UI thread with a 20 s deadline; another page,
    or quitting, stops a look in flight. The line above it says how old the answer is ("Checked
    12 s ago"), and a failed look keeps the last answer and says why.
- **Machine**, right under Overview: the whole machine, live. CPU in use (every process summed)
  and the 1-minute load, charted over the last six minutes, with the core count. Memory pressure
  as a colored gauge (green, amber, red), what's used, app memory, wired, file-backed and
  compressed memory with the compressor's ratio, swap used, and swap-ins, swap-outs and
  compressions since the last reading; free-for-new-work, compressed, compressions and swap are
  charted. Thermal state and CPU speed limit, battery and power source. Disks with used and
  free bars (only volumes people keep files on: no read-only system or simulator images, no
  memory-backed file systems). Network: default route, DNS, VPN, connections and how many ports
  are listening, with a link to the Network page for what is listening and who is moving bytes. Top
  consumers: the five busiest processes by CPU and the five largest by memory, each opening
  its page. On Linux, a part Spectra doesn't read (memory pressure, the battery) is left out
  rather than shown blank.
  - Readings: `spectra memory --json`, `spectra thermal --json` and `spectra load --json` every
    5 s; `spectra power --json` and `spectra network --json` every 30 s, and
    `spectra storage --json` about every five minutes, on two threads of their own, each with a deadline (20 s and 60 s). `thermal` exits 3 when
    warm and 4 when throttled, and `load` 3 or 4 when the machine is busy: those are readings,
    not failures. `spectra storage` also sizes `~/Library`, which can take many minutes, so it
    runs with an empty home (`/var/empty`) and only the volumes come back; one that still runs out
    of time isn't asked again for five minutes. A failed reading keeps the last good one, and
    the part says "Updated 40 s ago · last reading failed: …"; one that never landed says why.
  - Findings on the Overview, each opening the Machine page: memory pressure at warning or
    critical, swap in use and up at least 64 MB over the last minute, the CPU thermally
    throttled, and volumes over 90% full (critical from 97%). A pressure finding clears after three
    normal readings in a row, a volume finding once it is under 88%, and a part whose reading
    failed or is three rounds old has no finding.
- **Activity**, right under Machine: processes starting and exiting, live, including the
  short-lived ones the 2 s process list never sees. For when something keeps spawning and dying.
  Newest first: time, Started or Exited, the process and its parent (each opens its page while the
  process list has it), how long an exited one lived, and its command line when the process list
  saw it (else the chain of parents that started it). Click a row for the whole command line,
  every parent up to launchd, and how sure the lifetime is. Filter by name, pid or parent;
  "Short-lived only" keeps processes that lived under 2 s. Above it, the last minute: starts,
  exits, and the five parents that started the most ("bash · 1110 started 214 processes"), each
  opening that process's page, with "Show only these" to filter the table to its children.
  - Recording: the command layer's `spawns` (what `spectra spawns --interval 250ms --duration
    10s` reports), called in-process in rounds on a thread of its own, each with a 30 s deadline, with a 1 s rest between rounds, **only while the page is
    open** (a process page opened over it counts as leaving). "Keep recording" (off at start)
    keeps it going on every other page, checking once a second because looking
    every 250 ms costs close to half a core; it uses some CPU. Leaving the page or quitting stops
    the round in flight. A process that starts and ends between two checks (250 ms on the page,
    1 s in the background) can be missed, as can one in the rest between rounds; the page says
    so under its header. Lifetimes are approximate because start times have 1 s resolution. The
    latest 5000 events are kept.
  - Spectra Desktop's own readings (what it starts to look at the machine) are hidden from the
    table (what it starts directly, its own polls among them, the trace leaves out altogether), the last-minute summary and the storm finding; "Show Spectra Desktop's own readings"
    (off) brings them back. "Short-lived only" matches a start to its exit by pid and start
    time, so a reused pid doesn't borrow another process's lifetime. A pid links to its process
    page only when the process list has that pid under the same name.
  - A failed round says why and the next starts 10 s later. A system that can't trace processes
    gets a plain notice and is asked again a minute later.
  - A finding on the Overview when one parent starts more than 100 processes in a minute (a
    spawn storm), opening Activity filtered to that parent. The finding appears only while
    recording is on (the page open, or Keep recording): with both off nothing is watching, so
    there is nothing to find.
- **Timeline**, under Activity: what changed before it got slow. The command layer's `timeline`
  (processes that started in the window and are still running, error lines from the system log,
  installs) merged with its `updates --history` (installs and updates, Apple or third party), both
  called in-process (`spectra_cli::timeline::collect`, `spectra_cli::updates::collect_history`), newest
  first, over the last hour, 6 h, 24 h or 7 days. Each row says how long ago and the clock time,
  a glyph for its kind and one sentence; error lines one process wrote less than a minute apart
  read as one burst ("examplesyncd logged 9 errors in 1 min: …").
  - A start opens its process page while that pid still runs under the same name; errors open
    the one running process with that name (or its app); an install opens the running app of the
    same name. Filter by kind: Everything, Starts, Errors, Installs.
  - Read when the page opens, when you pick a window and on Refresh; never on a timer, and a
    reading on its way stops when you leave. Both commands go through the same seam as every
    other call, with a deadline (90 s for the timeline) and a cap on output.
  - When the load is past one per core now and the Machine page's six minutes of load history
    saw it climb, a note says when, and rows from the five minutes before are marked "Around
    when things got slow". Without a climb it saw, nothing is marked.
  - If the install history can't be read, the timeline's own installs stand and the page says
    so. Spectra keeps the first 5,000 error lines of a window; at that cap the page says later
    errors may be missing.
- **Crashes**, under Timeline: what has been crashing on this Mac, and why, from the reports
  macOS keeps, read in-process through the command layer. Repeated crashes first (its crash
  signatures, what `spectra crash signatures` reports: one process, one exception, one top
  frame), most often then most recent, each with the process, what happened in plain words
  ("killed", "bad memory access", "stopped on a check", "aborted itself"), how many times and
  when last seen. Then each recent crash or hang report (`spectra crash list`), and the
  processes ended for using too much memory (`spectra crash oom`).
  - Pick a row and press Open report: the command layer's crash inspect decodes that one report and the
    page shows, under the row, the exception, the reason it ended and the crashed thread's top
    frames. It runs only on that press.
  - A frame in an open-source system library (libdispatch, xnu's libsystem_kernel, libpthread,
    libobjc, CoreFoundation's open part, the Swift runtime and a few more) has View source:
    it searches that library's public repository for the symbol in your browser. Reports carry
    no file or line, so nothing guesses one. Every other frame has Show code (below). An opened crash from
    the last week also offers See what changed then: the Timeline over the shortest window that
    holds it, with the rows from just before it marked.
  - Show code opens the frame's code in a panel, made here by the developer tools on this Mac
    (not Spectra), only on that press: pseudo-C from a decompiler when one is installed (Ghidra's
    analyzeHeadless, radare2 with r2ghidra or r2dec, RetDec) and the image is a file on disk;
    otherwise lldb's disassembly, which also reads Apple's frameworks out of the shared cache by
    loading the crashed process (or a stock app) with what it links; otherwise llvm-objdump or
    otool. The frame's `+ N` is highlighted, and Copy takes every line. The same panel opens from
    the flame graph's heaviest functions (looked up in the sampled process's executable and what
    it links) and from a JVM thread dump's frames (CFR, Procyon, Fernflower or jadx when the
    class is found on the JVM's classpath, else `javap -c -p -l` from the JVM's own JDK, with
    the frame's line marked in the bytecode). JavaScript and Python frames, once a page lists
    them, show their source file at the line (pretty-printed when minified), or a `.pyc`'s
    bytecode. Tools are found on PATH, through `xcrun -f` and in their usual install folders;
    nothing is installed. Each view has 30 s and 2 MB in all, writes only to a temp folder it
    removes, and closing the panel or leaving the page stops it. When nothing can show the code,
    the panel says why.
  - A row whose process is running now says so, from the process list the app already has: pid,
    how long it has been up, CPU, memory, and whether it started after its last crash. On a
    picked row, Open process opens its page and Sample now opens it and starts its Sample tool,
    the flame graph's.
  - On top, a strip of crashes over the last week (further back if a report is older), one bar
    per three hours. Hover a bar for its time and count; press one or drag across several to
    keep the lists to that window, and Clear to see everything again.
  - Read when the page opens with nothing read yet or a reading 10 minutes old, and on Refresh;
    never on a timer, and leaving the page stops a reading on its way. If the recent reports or
    the memory kills can't be read, the rest still shows and that section says why.
- **Network**, under Activity: which processes are moving bytes right now, and what is
  listening. A line of the network's state on top: interface and gateway, VPN, proxy and DNS.
  "Using the network": the processes that moved the most over the last 5 s, most first, each with
  bytes in and out and the average rate, and up to three remote endpoints ("new" marks one that
  started moving bytes during the window). "Listening": every listening port with its protocol,
  bound address and process, those open on all interfaces (`*`, `0.0.0.0`, `::`) first and
  flagged, since other devices on your network may reach them. A process opens its page only
  when the process list has that pid under the same name (allowing for the names Spectra cuts
  short), so a reused pid opens nothing.
  - Measuring: the command layer's `network top` (what `spectra network top --duration 5s
    --interval 1s --top 15` reports), called in-process on a thread of its own with a 25 s
    deadline, then a 5 s rest (a window keeps about one
    core busy), **only while the page is open**; leaving it (or opening a process page over it)
    or quitting stops the window in flight. A failed window keeps the last ranking, says why and
    tries again 15 s later; a system that can't measure traffic per process gets a plain notice
    and the listening ports still show.
  - The state line and the listening ports come from the Machine page's own `spectra network
    --json` reading every 30 s, so the page runs nothing extra for them.
- **Startup**, under Machine: everything that launches at login or boot, and the background
  services launchd runs, so you can see what runs without you asking. Grouped by the app it
  belongs to (an app's login item, agents, daemons and helpers together), then items no app
  owns, then other background services. Each row: name, kind (login item, launch agent, launch
  daemon, background service), when it starts (at login, at boot, kept alive, on an interval, on
  a schedule, on demand), whether it runs and its pid (opening the process's page when the list
  has it), Disabled, and the program's path. Search by name, label, app, path or pid; "Running
  now" keeps what runs; "Not from Apple" (on at first) hides Apple's items, and turning it off
  reads them too. Over 200 rows, the rest are counted and the search narrows them.
  - Read when the page opens and on Refresh: the command layer's `startup` for every scope
    (with Apple's items once they're shown) and `services` for every domain (what `spectra
    startup list --json --scope all` and `spectra services --json --domain all` report), called
    in-process; the services come from the daemon's `services.list` when it answers it. Off the
    UI thread with a 60 s deadline. A failed read says why with Try again, and a failed
    refresh keeps the list from before. Sources Spectra couldn't read and unreadable plists are
    named; a failed services read leaves the startup items and says so.
  - Disable and Enable, for your own launch agents only (`~/Library/LaunchAgents`, not Apple's,
    not a label two plists share): only on a press, behind a confirmation that names the item
    and its label and says what changes. Disabling stops it starting at login or on its own until
    you enable it, and Spectra also unloads it, so if it's loaded it's unloaded and if it's
    running it stops. Enabling says it will start at your next login, and that it starts now only
    when it isn't loaded. Cancel has focus, Esc cancels, and one press sends one user-scope
    change through the command layer's `startup_change` (what `spectra startup disable|enable
    --scope user -- <label>` does), in-process. Buttons stay off until the re-read shows the
    result. Quitting never stops a change: it waits up to 30 s for one on its way, so it isn't
    cut off half done. A system-scope change needs the privileged helper and is never offered.
    The outcome is Spectra's own: done, refused (and why), or didn't take, and the list is read
    again. System items say "Needs an administrator; Spectra Desktop doesn't run sudo"; login
    items say to use System Settings › General › Login Items.
- **Storage**, under Startup: where disk space went. Read-only: nothing on it deletes, moves or
  writes anything.
  - Free space on each disk you keep files on, from the Machine page's own disk reading (never
    read twice), with a bar and a warning when a disk is low: under 20 GB free, or as full as the
    Machine page's full-disk finding. The Machine page has the full used/free figures.
  - The biggest folders in ~/Library, only on a press of Measure ~/Library: the command layer's
    `du` one level deep, top 15 (what `spectra du --depth 1 --top 15 -- <path>` reports), called
    in-process. Sizing walks every file and took over five
    minutes for a full ~/Library on a busy Mac, so it never runs on its own; the page says how
    long it has been going and Stop ends it. Each folder has Look inside, which sizes that folder
    the same way and lists its folders (each with Look inside again) and its biggest files; Back
    walks out. Look inside your home folder starts from `~`. One measurement runs at a time, with
    a 15 min deadline; a timeout suggests a smaller folder. Each result is kept, with how long
    ago it was measured, until Measure again; a failed re-measure keeps the sizes from before.
    Folders macOS wouldn't let Spectra open are counted and said.
  - Time Machine's local snapshots (the command layer's `timemachine`, in-process, read each
    time the page opens):
    when each was taken and its disk, and a backup being written now. Spectra doesn't report a
    snapshot's size, and the page says so.
  - Leaving the page or quitting stops a measurement or read on its way.
- **Toolchains**, after Compare: the developer tooling installed on this Mac, from the command
  layer's `toolchain` (what `spectra toolchain` reports), called in-process. Java installs come first, then Node, Python, Go, Ruby, Rust and
  build tools, then Homebrew formulae, casks and taps (closed to start with, since they are
  long). Each group is collapsible with its count in the header, and the search narrows rows by
  name, version or source. The page flags things worth a look: several JDKs of one major
  version, a JAVA_HOME pointing at a folder that is gone, and deprecated Homebrew formulae. It
  reads once when first opened and on Refresh, never on a timer; a failure says why and Refresh
  tries again.
- **Other Macs**, after Toolchains: processes and JVMs on your other Macs, read-only, through
  [Spectra Remote](https://github.com/kaeawc/spectra-proxy). Each Mac runs its agent
  (`spectra-remote-agent serve-tsnet`) on your tailnet, and this Mac asks it with the controller,
  `spectra-remote call --target <host:port> --operation <op>`, which joins the tailnet as its own
  node and checks the protocol and each result's schema. The agent decides who may ask (Tailscale
  ACLs and its own allowlist), audits each request and answers from its Spectra daemon. The app has
  no transport of its own and asks for nothing that changes the other Mac: `health`, `process.list`
  and `jvm.list` only.
  - The list: add a Mac by its tailnet name (`work-mac`, `work-mac:7878`, an address; port 7878
    unless given), optionally with a name to show; Remove takes it off the list and changes nothing
    on that Mac. It is kept in `~/.spectra/desktop-hosts.json`. Each Mac shows whether it answered,
    its Spectra and agent versions and what its agent offers; while this page is open each is
    checked every 30 s.
  - A Mac's page (each listed under Other Macs in the sidebar): its processes grouped as on this
    Mac (an app with its helpers, same-named processes together, each group opening onto its
    processes), busiest first, with a search, and its JVMs with heap, threads and GC. Read-only: no
    Quit, tools, logs or process pages on another Mac. Processes are read every 10 s and JVMs every
    60 s while the page is open; Refresh asks again now.
  - One controller call at a time (each brings up a tailnet node, which takes seconds, and two would
    share one node's state), off the UI thread with a deadline (45 s for health, 60 s for processes,
    120 s for JVMs) and an output cap. Leaving the page, hiding the window or quitting stops the call
    on its way. A failed reading keeps the last list and says why; a Mac that can't be reached says
    so with what to check; an agent without `process.list` (or started without `--allow-processes`, which it needs to offer process and JVM lists) says it can't list processes yet; a Mac
    without `spectra-remote` gets a notice saying how to install it. Set `SPECTRA_REMOTE_BIN` if
    `spectra-remote` isn't on `PATH`.
- **The menu bar** (macOS): an icon, three bars of a chart, that macOS tints for light and dark
  menu bars; it takes a dot while something needs a look (the same count as the Overview's
  title). A click opens a small panel under it: how many things to look at, CPU and memory
  pressure over the last four minutes, the worst finding or "Right now" line, the three busiest
  processes with their CPU and memory, the fullest disk's free space and the thermal state, and
  Open Spectra Desktop. Each row opens the window on its page (a process's page, the Machine
  page, the Overview, or where the finding points). Esc, a click elsewhere or a second click on
  the icon closes it. A secondary click opens a short menu: Open Spectra Desktop and Quit.
  - The panel and the icon show what the window already read and start no reading of their own.
    The window's readings rest while it is hidden or minimized, so the panel then shows the last
    ones and says how old they are.
  - Quitting from the menu quits the app as ⌘Q does. Closing the window still quits it; there is
    no menu-bar-only mode yet.
- **Compare**, under Storage: what's different from when it was fine. It lists the snapshots and
  baselines Spectra has stored (`snapshot list`, read when the page opens, newest first), and
  you pick an earlier one with From, optionally a later one with To (Now by default), then press
  Compare: `snapshot diff <earlier> <later|live>`. Against Now, Spectra
  inspects every app first, which can take a minute; the page says how long it has been going and
  Stop ends it. The differences come back in plain words, grouped by area, each group with its
  counts and its first eight lines (Show all for the rest): apps added, removed, updated or with
  a changed signature; Java installs; Homebrew packages; active language versions; listening
  ports; VPN; resources in use (terminal sessions, open files, processes); the Mac itself (macOS
  version, memory); PATH; kernel settings; and software installs. Areas with no change are left
  out. Spectra's diff does not include login items or background services, and the page says
  so; the Startup page shows those as they are now.
  - Take a snapshot now and Take a baseline run `snapshot create` (as a baseline for the second)
    only on a press, and the page says where it went: Spectra's own store,
    `~/.spectra/spectra.db`, as the id it stored it under. Spectra keeps the newest 100 snapshots and
    never prunes a baseline. Spectra's snapshot code asks for no sudo; if it is refused for lack of access the
    page says so, and the app still never runs sudo. A snapshot is left to finish if you leave the
    page, since stopping it half-way could leave a partly written one.
  - No daemon method exists for these, so all three are the command layer's `snapshot`, called
    in-process (`spectra_cli::snapshot::collect`) on a thread of its own with a deadline (30 s for
    the list, 5 min for a diff or snapshot). While the window is hidden nothing is read.
- **Memory and alerts**, under Machine: two sections, read when the page opens and every 30 s
  while it is on screen and the window is visible (nothing while hidden or on another page).
  - *Memory jumps*, from the command layer's `anomalies`, in-process
    (`spectra_cli::anomalies::collect`; Spectra has no daemon method for it): processes whose memory is above their rolling baseline, each as "now X,
    usually Y" with a plain phrase (above, well above, far above its usual) and a link to its
    process page. Spectra compares the latest reading with a baseline, so this finds sudden
    jumps, not slow creep, and the page never calls a row "growing". Processes that have ended,
    drops, and rises under 1 MB are left out. With no stored history yet Spectra answers with an
    error; the page says it hasn't stored enough history, which is neither an error nor "nothing
    is jumping".
  - *Alerts*, from the daemon's `alerts.list` (through the seam, like every Spectra call), newest
    first, active, acknowledged or cleared, with Spectra's detail in plain words. When the daemon
    isn't available the page says so. An active alert has an Acknowledge button: it calls
    `alerts.ack` only when pressed, never retries it through the CLI, and says that it worked or
    why it didn't. Acknowledging doesn't clear the alert.
- **All processes**, then by kind and by runtime in the sidebar, with live counts. Sort by CPU,
  memory or name; search by name, pid, bundle id or path. The table only builds the rows on
  screen, so the full list stays quick. Rows group an app with its helpers, and processes of one
  name running one executable; two `java` from different JDKs stay apart, each with the folder
  that tells them apart beside its name. Clicking a row or arrowing onto it only moves the
  cursor. Return or a double click opens a process's page or an app's page; on any other group
  (twelve `zsh`) it opens or closes the group. The triangle always only opens or closes it.
- **Tree view**: Grouped | Tree over the list switches to who started whom, and the choice stays
  while the app runs. launchd's children (and any process whose parent isn't in the list) are
  the roots, so an app, a terminal or a daemon each heads its own branch; launchd is a row of its
  own. Each row shows its own CPU and memory, and "CPU + children" and "Memory + children" what
  its whole branch uses. CPU and Memory sort by each process's own figure; CPU + children and
  Memory + children sort siblings by their branch's totals, so a quiet shell running a busy
  build rises with it.
  Branches open with the triangle or Right, and close with Left (which then steps to the
  parent); what's open stays open from reading to reading while those processes run. A search
  keeps the matches and every process above them, opened down to each match. Return or a double
  click opens the process's page. Only the rows on screen are built, as in the grouped list.
- **An app's page**: all its processes together (CPU, memory and threads over the last few
  minutes, summed), its network and energy while the page is open, its processes (each opens its
  page), and its bundle from the command layer's `inspect` (what `spectra --json <App.app>`
  reports), in-process, read once each time the page opens: what
  it's built with, version, frameworks, architectures, size, signature (team, hardened runtime,
  sandbox, App Store receipt), Gatekeeper, permissions granted, entitlements, helpers, login items
  and the data it keeps. A failed read says why and offers Try again.
- **Signatures**: a check only for a signature Spectra validated (Apple's, today). A Developer
  ID that Spectra only read from `codesign -dv` shows as "Developer ID · not verified" with a
  dash, and its page says the team is "as displayed, not verified" and quotes Spectra's
  evidence. A group shows its least trusted member's signature. Linux has no signatures, so the
  column hides.
- **A process's page**: its parent (one click away), user, start time, executable, role,
  runtime, app and bundle id, signature with team and hardened runtime, what it started, CPU and
  memory over the last few minutes, its command line one flag per line, and why Spectra
  classified it as it did. A JVM's page adds its heap tiles, timeline and arguments, and "Pin
  baseline" compares its numbers against a moment you choose. Esc, Cmd-[ or the back button
  return to the page before, so following a parent link and going back lands on the child. A
  page closes if its pid comes back as another process.
- **Live charts** on a process or app page: CPU, memory and threads from the regular readings,
  and, only while the page is open, network in and out from the command layer's `network top`
  for the pid over 2 s (an app's main process with what it started) and energy impact from its
  `impact` (an app's processes summed), both called in-process. One round at a time, off the UI
  thread, each call with a deadline (15 s and 10 s), then a 2 s rest. A series that fails says why and
  isn't asked for again until the page is opened again; leaving the page stops its round.
- **Tools** on a process page, run only when you press Run, one at a time, each with a deadline,
  Cancel (the capture's commands are killed and its waits end; the row says "Cancelled" once they
  have), and a result or the reason it failed. Leaving the page stops what it was running. Every
  tool is a command-layer call in-process on the pid the page picked; the commands named below
  are what each one reports.
  - CPU: Sample stacks (`spectra sample -json <pid>`): the main thread's verdict, a flame graph
    of where the time went, the heaviest functions and the busiest stacks with their share.
    The flame graph is drawn in the window from the sample's stacks: the whole process on top,
    each row a frame deeper, each frame as wide as its share. Hover a frame for its full name,
    share and self time; press it to zoom in, and Back or Whole process to zoom out. Frames too
    narrow to see merge into "…", and the samples in stacks Spectra didn't list are one block.
    Frames with no symbol name show as `???` or an address and are counted; they can't be
    resolved here, because the sample doesn't say which binary they're in.
    Hang check (`spectra hang --json <pid>`): idle, busy, or blocked on a lock or I/O, and where.
  - Memory: Memory map (`spectra vmmap --json`): footprint, peak, dirty and swapped, and region
    types by dirty size. Dirty regions (`spectra vmregions --json`): anonymous and file-backed
    dirty memory and the single regions holding most. Memory trend (the command layer's `memtrace`
    over 20 s, in-process): growing, steady, shrinking or sawtooth, with its readings charted.
  - Relations: Lineage (the command layer's `lineage`, in-process): what started it from launchd
    down, and its tree of descendants; each listed process opens its page. Owner (its `owner`,
    in-process): its user, executable, start and parent chain.
  - Runtime (`spectra runtime --json`): what it runs on, why, and Spectra's next steps.
  - Spindump and Mach ports (`lsmp`) need root and are shown off with the reason; Spectra Desktop
    never runs sudo. Tools that read another user's threads or memory (sample, hang, vmmap,
    vmregions) are off on their processes, with the reason.
  - JVM, first on a JVM's page and nowhere else. They attach to the JVM, so they're off on
    another user's JVMs, with the reason.
    - Thread dump (`spectra jvm thread-dump --json <pid>`): threads by state (runnable, blocked,
      waiting, timed waiting); a deadlock comes first, in red, naming its threads and who waits
      for which lock held by whom. Threads with the same stack are one row with a count; press it
      for the frames. Filter by name and by state.
    - Heap histogram (`spectra jvm heap-histogram --json <pid>`): classes by bytes and by
      objects, and Spectra's leak suspects. The page keeps the last histogram; the next one shows
      how much each class grew or shrank since.
    - GC stats (`spectra jvm gc-stats --json <pid>`): young and full collections with count,
      total and average pause, and how full eden, survivors, old, metaspace and class space are.
    - Native memory (`spectra jvm nmt --json <pid>` and `spectra jvm vm-memory --json <pid>`):
      categories by committed memory, and the heap as the JVM describes it. When native memory
      tracking is off it says so, with Spectra's reason and the flag to restart with.
    - Explain (`spectra jvm explain --json <pid>`): Spectra's findings, worst first, each with
      its evidence and what to do.
    - Heap dump (`spectra jvm heap-dump --out <file> <pid>`), only on press: written to
      `~/Downloads/<name>-<pid>-<UTC time>.hprof` (the temp folder when there is no Downloads),
      and the page shows where. Then Leak suspects (`spectra jvm heap-hprof --json
      --leak-suspects <file>`) and Dominators (`spectra jvm dominators --json <file>`), each on
      press.
    - Flight recording: Start recording starts a recording named `spectra-desktop` (what
      `spectra jvm jfr start --name spectra-desktop <pid>` does); Stop and analyze dumps it to
      `~/Downloads/<name>-<pid>-<UTC time>.jfr`, stops it and summarises the file (`jfr dump`,
      `jfr stop`, `jfr summary --json`), and shows what happened most. Stop runs even when the
      dump fails. Leaving the page, or quitting the app, stops the recording and keeps nothing.
- **Logs** on a process page and an app page (its main process): recent entries it wrote to the
  unified log, from the command layer's `logs` for the process's name over the window at the
  level and up, at most 2000 entries (what `spectra logs --json --process <name> --last <window>
  [--level <min>] --top 2000` reports): the daemon's `logs.query` when it answers it, else
  in-process, only when you press Show logs. Pick how far back (5 min, 15 min, 1 h) and the lowest
  level (All, Error, Fault); picking again reads again. Rows show the time, the level, the
  subsystem and category (else the library that logged it) and the message, newest first;
  errors (amber) and faults (red, marked with a cross) stand out. A filter narrows them by
  message, subsystem or level.
  - It runs apart from the tools, with a 30 s deadline, an 8 MB output cap and Cancel. The page
    keeps the newest 500 entries. Spectra keeps the earliest 2,000 of a window; when a window
    holds more, the page says so and suggests a shorter window or Error.
  - The log knows processes by name. When several running processes share the page's name (five
    `zsh`), the page says so and keeps only its own pid's entries, counting the rest.
  - It says plainly when there are no entries, and when the query ran out of time.
  - Follow reads the last minute every 5 s while the page is open and adds what's newer at the
    top. Leaving the page or quitting stops it; it never reads in the background. A round that
    fails turns Follow off and says why.
- **Quit and Force quit**: in a process page's header, and over the list for the row under the
  cursor. An app's row acts on the app's main process ("Quit Slack"); a row of several
  processes that isn't one app (twelve `zsh`) has no action, so open it and pick one. ⌥⌘Q opens
  the Quit confirmation for the open page or the cursor's row. Quit asks the process to exit
  (SIGTERM); Force quit, red and marked with a cross, ends it at once (SIGKILL).
  - Nothing is sent without a confirmation that names the process and its pid and says what
    will happen, with an extra warning for a part of macOS. Cancel has focus; Esc, the close
    button or a click outside cancel. No key press sends on its own, and one confirmation sends
    at most one signal however often its button is pressed.
  - Just before sending, `ps` is asked who has the pid now (start time, in UTC, and command);
    unless that is the same second and program the reading showed, nothing is sent and the
    page says so: "That process has already ended."
  - Off, with the reason beside them: the kernel and launchd, Spectra Desktop and the readings
    it starts, another user's processes ("Owned by root; Spectra Desktop can't stop it"; there
    is no sudo), and a process whose start time Spectra didn't give.
  - Afterwards it says what happened, and no more: "Asked Slack to quit", then "Slack quit"
    once a reading no longer lists it (the feed reads again at once). Still listed 5 s later,
    it says so and offers Force quit. A failed `kill` says why. The page of a process that
    ended this way stays, says so and offers Back.
  - A finding about an invalid signature points to Force quit on the process's page.

It reads, and signals only a process the person confirmed (and a Spectra run of its own that
runs past its deadline or is cancelled).

```sh
cargo run                                              # the window
cargo run -- --snap out.png --scene sample --theme dark  # headless render with sample data
cargo run -- --list-scenes  # sample, all, apps, group, process, signed, detail, stale, old,
                            # quit, quit-list, quit-confirm, force-confirm, quit-root,
                            # quit-still, quit-ended, app, app-loading, tools, tools-root,
                            # tool-sample, tool-hang, tool-vmmap, tool-vmregions,
                            # tool-memtrace, tool-lineage, tool-owner, tool-runtime, tool-failed,
                            # jvm-tools, tool-threads, tool-threads-deadlock, tool-histogram,
                            # tool-gc, tool-nmt, tool-nmt-off, tool-explain, tool-heapdump,
                            # tool-jfr, tool-jfr-summary,
                            # logs, logs-empty, logs-timeout,
                            # system, system-pressure, system-failed, system-linux,
                            # activity, activity-storm, activity-unsupported, startup,
                            # startup-confirm, startup-failed, tree, tree-search,
                            # storage, storage-measuring, storage-inside, storage-failed,
                            # compare, compare-list, compare-diffing, compare-empty,
                            # compare-failed, compare-no-list, toolchains, toolchains-filtered,
                            # toolchains-empty, toolchains-failed, toolchains-reading
                            # timeline, timeline-empty, timeline-failed, timeline-reading
                            # crashes, crashes-empty, crashes-report
                            # crashes-live, crashes-scrub, crashes-report-links
                            # hosts, hosts-empty, hosts-missing, host, host-group,
                            # host-unsupported, host-unreachable
cargo run -- --snap out.png --scene tool-sample --size 1100x3000  # tall, to show the tools
cargo run -- --snap out.png --window menubar --scene menubar-alert  # the menu bar panel
                            # (--window menubar --list-scenes: menubar, menubar-alert,
                            # menubar-reading)
cargo test                                             # unit and headless UI tests
SPECTRA_BIN=/path/to/spectra cargo test -- --ignored --nocapture  # reads both live feeds, and
                            # runs every tool on a `sleep` the test starts and then stops
SPECTRA_REMOTE_TARGET=work-mac:7878 cargo test -- --ignored remote_live --nocapture
                            # asks a real agent for its health, processes and JVMs
```

- `src/procs.rs`: the process feed (daemon first, else in-process with the kept classifier), the
  `ProcRow` figures the UI reads off the command layer's typed rows, and parsing a daemon's or
  remote host's rows; `src/run.rs`: running Spectra with a deadline and an output cap.
- `src/groups.rs`: filtering, grouping and sorting the process list.
- `src/proc_findings.rs`: the rules that turn a process's readings into findings.
- `src/data.rs` and `src/findings.rs`: the JVM feed (daemon first, else in-process, behind a
  `Source` trait) on the command layer's typed JVMs, and its rules.
- `src/signal.rs`: Quit and Force quit: what may be signalled, the `ps` identity check, and
  `/bin/kill`, behind a `Signals` trait that tests replace with a recorder. Sample scenes use
  one that sends nothing, since their pids are made up.
- `src/inspect.rs`: what an open page runs (tools, live rounds, the bundle read): one job per
  thread, numbered so an answer lands only on the page it was for, behind a `Host` trait (each
  tool's typed steps, lineage, owner, the memory trend, the live readings, the bundle and the
  Logs query, all in-process) that tests replace with a fake; its `Spectra` trait runs the CLI
  for the pages still on it. `src/tools.rs`, `src/live.rs` and `src/bundle.rs`: those calls and
  their typed reports; `src/jvm_tools.rs`: the figures a JVM's tools' typed reports give
  (histogram growth, thread groups), with fixtures captured from a real JVM in
  `tests/fixtures/jvm`.
- `src/logs.rs`: a page's Logs: the query it asks the command layer (or the daemon) for, the
  typed entries (a fixture captured from Finder in `tests/fixtures/logs`), the level and name
  filters, and Follow;
  `src/sample_logs.rs`: its sample data.
- `src/system.rs`: the machine-wide readings, their threads, parsing and history;
  `src/system_findings.rs`: the rules that turn them into findings; `src/sample_system.rs`:
  their sample data.
- `src/startup.rs`: the Startup page's reads and its one change, in-process, grouping and
  filters, behind a `Source` trait that tests replace with a fake that records what it was asked
  and changes nothing; `src/sample_startup.rs`: its sample data, typed reports read from
  fixtures captured on a Mac in `tests/fixtures/startup`.
- `src/storage.rs`: the Storage page's in-process `du` (behind a `Sizer` trait) and Time
  Machine read (behind a `TimeMachineSource` trait), the low-space rule and the measurement
  cache; tests replace both with a fake; `src/sample_storage.rs`: its sample data, typed walks
  and Time Machine readings, and the disks from `tests/fixtures/storage`.
- `src/compare.rs`: the Compare page's in-process snapshot list, diff and snapshot (behind a
  `Snapshots` trait that tests replace with a fake answering typed reports), and the diff put
  into grouped plain words; `src/sample_compare.rs`: its sample data, the captured JSON in
  `tests/fixtures/compare` read into the command layer's types.
- `src/toolchains.rs`: the Toolchains page's in-process read (behind a `Source` trait), its
  sections, search and flags; `src/sample_toolchains.rs`: its typed sample data.
- `src/growth.rs`: the Memory and alerts page's in-process memory check (behind an `Anomalies`
  trait), its alert reads and its one write (acknowledge) through the daemon seam (behind the
  `Spectra` trait), the rows and the 30 s schedule; tests replace both with fakes;
  `src/sample_growth.rs`: its sample data (invented), with the shapes in `tests/fixtures/growth`.
- `src/spawns.rs`: the Activity page's in-process recording rounds (behind a `Trace` trait), the
  event buffer, the
  last-minute summary and the spawn-storm rule; `src/sample_activity.rs`: its sample data.
- `src/timeline.rs`: the Timeline page's in-process `timeline` and `updates --history` reads
  (behind a `Timelines` trait that tests replace with a fake), bursts, the merge and the
  load-climb marker; `src/sample_timeline.rs`: its sample data, from invented fixtures in
  `tests/fixtures/timeline` read into the command layer's types.
- `src/crashes.rs`: the Crashes page's in-process reads (behind a `Source` trait that tests
  replace with a fake), the rows made from the command layer's typed reports, the sort and the
  plain words for exceptions; `src/sample_crashes.rs`: its sample data, from invented fixtures in
  `tests/fixtures/crashes`.
- `src/crash_source.rs`: which system libraries a frame can link to and the search it opens;
  `src/crash_live.rs`: matching crashed processes to running ones, Sample now and the way to the
  Timeline; `src/crash_strip.rs`: the strip's bars and the window it keeps the lists to.
- `src/remote.rs`: Other Macs: the hosts list and its file, the `spectra-remote call` seam
  behind a `Remote` trait that tests replace with a fake, reading the agent's answers with this
  Mac's own process and JVM parsers, and the one-call-at-a-time schedule;
  `src/sample_hosts.rs`: its sample data, from invented fixtures in `tests/fixtures/remote`.
- `src/tree.rs`: the Tree view: building the parent/child tree, branch totals, search and
  flattening it into rows; `src/sample_tree.rs`: its sample data.
- `src/menubar.rs`: the menu bar item: the panel's snapshot of the window's state, when to send
  it and the icon, where the panel goes under the icon, and the tray and panel wiring (macOS);
  `src/sample_menubar.rs`: its sample data; `src/ui/menubar.rs`: the panel's view.
- `src/app.rs`: state and each process's recent history; `src/main.rs`: the polling threads.
- `src/sample.rs` and `src/sample_jvm.rs`: sample data for the headless scenes and tests.
- `src/ui/`: the view, one module per page.
- `src/mark/`: Spectra's mark, drawn from one description into every icon, favicon, menu bar
  template and the wordmark in `assets/brand/` (`scripts/brand.sh`); `scripts/desktop-app.sh`
  bundles the window as `Spectra.app` with the icon. See [docs/brand.md](docs/brand.md).

Rune is pre-release and pinned to a `dev` rev in `Cargo.toml`; the `[patch.crates-io]` revs must
match it.
