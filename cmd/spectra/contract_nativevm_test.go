package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
)

// The vmmap, vmregions, lsmp and malloc-history recorders. Every tool answer
// is synthetic: a placeholder app (Sketcher, pid 4012) under the contract
// home /Users/user. Replayed by crates/cli/tests/contract.rs.

// ctVmmapCombined replays a command's tool through the recorder the way its
// default runner runs it: exec.Command(...).CombinedOutput() (stdout, then
// stderr) with the error wrapped as fmt.Errorf("<label>: %w", err).
func ctVmmapCombined(rec proc.Runner, label string) func(context.Context, string, ...string) ([]byte, error) {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		res, err := rec.Run(ctx, proc.Cmd{Name: name, Args: args})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		out := append(append([]byte{}, res.Stdout...), res.Stderr...)
		if res.ExitCode != 0 {
			text := fmt.Sprintf("exit status %d", res.ExitCode)
			if res.ExitCode < 0 {
				text = "signal: killed"
			}
			return out, fmt.Errorf("%s: %s", label, text)
		}
		return out, nil
	}
}

// ctVmmapScenario is one recorded run: the arguments and, when the command
// reaches its tool, the one call it makes and the answer.
type ctVmmapScenario struct {
	name string
	os   hostos.Kind
	args []string
	call []string
	resp proc.Response
}

// ctVmmapRecord records each scenario under kind with seams installed.
func ctVmmapRecord(t *testing.T, kind string, scenarios []ctVmmapScenario, seams func(rec proc.Runner) func()) {
	t.Helper()
	for _, s := range scenarios {
		fake := proc.NewFake()
		if len(s.call) > 0 {
			fake.OnExact(s.call[0], s.call[1:], s.resp)
		}
		osKind := s.os
		if osKind == hostos.Unknown {
			osKind = hostos.Darwin
		}
		sc := contractMacCase{name: s.name, os: osKind, args: s.args}
		contractMacRun(t, kind, sc, newCtTree("/"), fake, func(rec proc.Runner, _ time.Time, _ ctFS) func() { return seams(rec) })
	}
}

// ctVmmapSpawnErr is a tool that could not start, as os/exec reports it for
// an absolute path.
func ctVmmapSpawnErr(bin string) proc.Response {
	return proc.Response{Result: proc.Result{ExitCode: -1}, Err: fmt.Errorf("fork/exec %s: no such file or directory", bin)}
}

// ctVmmapFlagScenarios are the usage and flag errors every command shares,
// plus the Linux refusal.
func ctVmmapFlagScenarios(cmd string) []ctVmmapScenario {
	return []ctVmmapScenario{
		{name: "flag-help", args: []string{cmd, "-h"}},
		{name: "flag-unknown", args: []string{cmd, "--bogus", "4012"}},
		{name: "no-pid", args: []string{cmd}},
		{name: "two-pids", args: []string{cmd, "1", "2"}},
		{name: "pid-not-a-number", args: []string{cmd, "notapid"}},
		{name: "pid-zero", args: []string{cmd, "0"}},
		{name: "pid-negative", args: []string{cmd, "--", "-5"}},
		{name: "pid-overflow", args: []string{cmd, "99999999999999999999"}},
		{name: "linux-json", os: hostos.Linux, args: []string{cmd, "--json", "4012"}},
		{name: "linux-text", os: hostos.Linux, args: []string{cmd, "4012"}},
	}
}

const ctVmmapSummary = `Process:         Sketcher [4012]
Path:            /Applications/Sketcher.app/Contents/MacOS/Sketcher
Physical footprint:         48.2M
Physical footprint (peak):  61.0M

                                VIRTUAL RESIDENT    DIRTY  SWAPPED VOLATILE   NONVOL    EMPTY   REGION
REGION TYPE                        SIZE     SIZE     SIZE     SIZE     SIZE     SIZE     SIZE    COUNT (non-coalesced)
===========                     ======= ========    =====  ======= ========   ======    =====  =======
Activity Tracing                   256K      32K      32K       0K       0K      32K       0K        1
CoreAnimation                     4096K    1024K    1024K     512K       0K       0K       0K       12
IOSurface                         16.0M    8192K       0K       0K       0K       0K       0K        3
MALLOC guard page                   96K       0K       0K       0K       0K       0K       0K        6
MALLOC_SMALL                      74.3M    28.7M    27.5M     1.2M       0K       0K       0K        9         see MALLOC ZONE table below
MALLOC_TINY                       4096K    1536K    1536K       0K       0K       0K       0K        4         see MALLOC ZONE table below
Memory Tag 22                     64.0M      16K      16K       0K       0K       0K       0K        2
Memory Tag 255 (reserved)          320K       0K       0K       0K       0K       0K       0K        1
Stack                             8176K     112K     112K       0K       0K       0K       0K        5
__CTF                               824      824        0       0K       0K       0K       0K        1
__DATA                            1520K     904K     412K      48K       0K       0K       0K       60
__TEXT                           512.0M   190.4M       0K       0K       0K       0K       0K      120
dyld private memory                160K       56       56       0K       0K       0K       0K        2
unused but dirty shlib __DATA      112K     112K     112K       0K       0K       0K       0K       32
Région graphique très très longue au-delà    2048K    1024K    1024K       0K       0K       0K       0K        1
===========                     ======= ========    =====  ======= ========   ======    =====  =======
TOTAL                              1.1G   230.9M    31.8M     1.7M       0K      32K       0K      259
TOTAL, minus reserved VM space     1.0G   230.9M    31.8M     1.7M       0K      32K       0K      259

                                 VIRTUAL   RESIDENT      DIRTY    SWAPPED ALLOCATION      BYTES DIRTY+SWAP          REGION
MALLOC ZONE                         SIZE       SIZE       SIZE       SIZE      COUNT  ALLOCATED  FRAG SIZE  % FRAG   COUNT
===========                      =======  =========  =========  =========  =========  =========  =========  ======  ======
DefaultMallocZone_0x100000000      78.4M      30.2M      29.0M       1.2M     201345      24.1M       6.1M     21%      13
`

// TestContractVmmapCases records `spectra vmmap` over recorded `vmmap
// --summary` answers, JSON and text: ranking and --top, numeric and
// annotated type names, an empty table, odd size tokens, a stderr warning,
// permission failures (with and without a non-zero exit), tool failures,
// usage and flag errors and the Linux refusal.
func TestContractVmmapCases(t *testing.T) {
	const bin = "/usr/bin/vmmap"
	call := []string{bin, "--summary", "4012"}
	ok := ctOK(ctVmmapSummary)
	noTable := ctOK("Process:         Sketcher [4012]\nPhysical footprint:         1665K\n\nREGION TYPE    SIZE\n===========    ====\n")
	oddSizes := ctOK("Physical footprint:  1.5e1K\nPhysical footprint (peak):  -2K\n" +
		"REGION TYPE SIZE SIZE SIZE SIZE\n=== === === === ===\nOdd 1e400 12.5 3B 0x10\nOdd 7 12.5 3B 0\nTOTAL 1K 1K 1K 1K\n")
	denied := ctExit(1, "", "vmmap[9001]: [fatal] unable to access process 4012: Not permitted (os/kern) failure (5)\n")
	scenarios := []ctVmmapScenario{
		{name: "text", args: []string{"vmmap", "4012"}, call: call, resp: ok},
		{name: "json", args: []string{"vmmap", "--json", "4012"}, call: call, resp: ok},
		{name: "text-top-all", args: []string{"vmmap", "--top", "0", "4012"}, call: call, resp: ok},
		{name: "json-top-all", args: []string{"vmmap", "-top=0", "-json", "4012"}, call: call, resp: ok},
		{name: "json-top-2", args: []string{"vmmap", "--json", "--top", "2", "4012"}, call: call, resp: ok},
		{name: "text-top-hex", args: []string{"vmmap", "--top", "0x10", "+4012"}, call: call, resp: ok},
		{name: "text-no-table", args: []string{"vmmap", "4012"}, call: call, resp: noTable},
		{name: "json-no-table", args: []string{"vmmap", "--json", "4012"}, call: call, resp: noTable},
		{name: "text-odd-sizes", args: []string{"vmmap", "4012"}, call: call, resp: oddSizes},
		{name: "json-odd-sizes", args: []string{"vmmap", "--json", "4012"}, call: call, resp: oddSizes},
		{name: "json-empty-output", args: []string{"vmmap", "--json", "4012"}, call: call, resp: ctOK("")},
		{name: "stderr-warning", args: []string{"vmmap", "--json", "4012"}, call: call,
			resp: ctExit(0, ctVmmapSummary, "vmmap[9001]: warning: malloc zone enumeration was partial\n")},
		{name: "permission-exit", args: []string{"vmmap", "4012"}, call: call, resp: denied},
		{name: "permission-json", args: []string{"vmmap", "--json", "4012"}, call: call, resp: denied},
		{name: "permission-exit0", args: []string{"vmmap", "4012"}, call: call, resp: ctOK("Only root can examine this process\n")},
		{name: "resource-must-be", args: []string{"vmmap", "4012"}, call: call, resp: ctExit(1, "The target resource must be signed with get-task-allow\n", "")},
		{name: "exit-error", args: []string{"vmmap", "4012"}, call: call, resp: ctExit(1, "", "vmmap: no process with pid 4012\n")},
		{name: "killed", args: []string{"vmmap", "4012"}, call: call, resp: ctExit(-1, "", "")},
		{name: "spawn-error", args: []string{"vmmap", "4012"}, call: call, resp: ctVmmapSpawnErr(bin)},
		{name: "top-negative", args: []string{"vmmap", "--top", "-1", "4012"}},
		{name: "top-not-a-number", args: []string{"vmmap", "--top", "many", "4012"}},
	}
	scenarios = append(scenarios, ctVmmapFlagScenarios("vmmap")...)
	ctVmmapRecord(t, "vmmap", scenarios, func(rec proc.Runner) func() {
		orig := vmmapRun
		vmmapRun = ctVmmapCombined(rec, "vmmap --summary")
		return func() { vmmapRun = orig }
	})
}

const ctVmregionsOut = "Process:         Sketcher [4012]\n" +
	"Path:            /Applications/Sketcher.app/Contents/MacOS/Sketcher\n" +
	"\n" +
	"==== Non-writable regions for process 4012\n" +
	"REGION TYPE                    START - END         [ VSIZE  RSDNT  DIRTY   SWAP] PRT/MAX SHRMOD PURGE    REGION DETAIL\n" +
	"__TEXT                      102300000-102388000    [  544K   528K     0K     0K] r-x/r-x SM=COW          /Applications/Sketcher.app/Contents/MacOS/Sketcher\n" +
	"__LINKEDIT                  102388000-1023a0000    [   96K    64K     0K     0K] r--/r-- SM=COW          /Applications/Sketcher.app/Contents/MacOS/Sketcher\n" +
	"shared memory               1023b8000-1023c0000    [   32K    32K    32K     0K] r--/r-- SM=SHM\n" +
	"mapped file                 1023c0000-102bc0000    [  8.0M   2.1M     0K     0K] r--/rwx SM=ALI          /Users/user/Library/Caches/Sketcher/Very Long Cache Name With Ünïcödé Characters.db\n" +
	"mapped file                 102bc0000-102bd0000    [   64K    64K    16K     0K] r--/r-- SM=PRV          /Users/user/Library/Caches/Sketcher/blob-\xff.bin\n" +
	"\n" +
	"==== Writable regions for process 4012\n" +
	"REGION TYPE                    START - END         [ VSIZE  RSDNT  DIRTY   SWAP] PRT/MAX SHRMOD PURGE    REGION DETAIL\n" +
	"MALLOC_TINY                 300000000-300100000    [ 1024K   256K   200K     0K] rw-/rwx SM=PRV          DefaultMallocZone_0x100000000\n" +
	"MALLOC_SMALL                308000000-308800000    [ 8192K  4096K  3584K   512K] rw-/rwx SM=PRV          DefaultMallocZone_0x100000000\n" +
	"JS JIT generated code       400000000-400100000    [ 1024K   512K   512K     0K] rwx/rwx SM=PRV\n" +
	"JIT region                  500000000-500100000    [ 1024K   512K   512K     0K] rwx/rwx SM=PRV          jit\tpool\x1b[31m <b>&amp;</b>\n" +
	"__DATA                      600000000-600010000    [   64K    64K    40K     0K] rw-/rw- SM=COW          /usr/lib/libexample.dylib\n" +
	"Stack                       16b000000-16b800000    [ 8192K   112K   112K     0K] rw-/rwx SM=PRV          thread 0\n" +
	"__DATA_CONST                1023a0000-1023b0000    [   64K    64K    40K     0K] rw-/rw- SM=COW          /usr/lib/libexample.dylib\n" +
	"\n" +
	"==== Legend\n" +
	"SM=sharing mode:\n" +
	"\tCOW=copy_on_write PRV=private NUL=empty ALI=aliased\n" +
	"\tSHM=shared ZER=zero_filled S/A=shared_alias\n"

// TestContractVmregionsCases records `spectra vmregions` over recorded full
// `vmmap` answers, JSON and text: sharing, backing and protection totals, RWX
// regions, ranking ties, --top, sanitized and non-UTF-8 details, no regions,
// permission and tool failures, usage and flag errors and the Linux refusal.
func TestContractVmregionsCases(t *testing.T) {
	const bin = "/usr/bin/vmmap"
	call := []string{bin, "4012"}
	ok := ctOK(ctVmregionsOut)
	denied := ctExit(1, "", "vmmap[9001]: [fatal] unable to access process 4012: Not permitted\n")
	scenarios := []ctVmmapScenario{
		{name: "text", args: []string{"vmregions", "4012"}, call: call, resp: ok},
		{name: "json", args: []string{"vmregions", "--json", "4012"}, call: call, resp: ok},
		{name: "text-top-all", args: []string{"vmregions", "--top", "0", "4012"}, call: call, resp: ok},
		{name: "json-top-all", args: []string{"vmregions", "--top=0", "--json", "4012"}, call: call, resp: ok},
		{name: "json-top-1", args: []string{"vmregions", "--json", "--top", "1", "4012"}, call: call, resp: ok},
		{name: "text-no-regions", args: []string{"vmregions", "4012"}, call: call, resp: ctOK("Process:         Sketcher [4012]\n")},
		{name: "json-no-regions", args: []string{"vmregions", "--json", "4012"}, call: call, resp: ctOK("")},
		{name: "stderr-warning", args: []string{"vmregions", "4012"}, call: call,
			resp: ctExit(0, ctVmregionsOut, "vmmap[9001]: warning: some regions were not readable\n")},
		{name: "permission-exit", args: []string{"vmregions", "4012"}, call: call, resp: denied},
		{name: "permission-json", args: []string{"vmregions", "--json", "4012"}, call: call, resp: denied},
		{name: "permission-exit0", args: []string{"vmregions", "4012"}, call: call, resp: ctOK("ONLY ROOT may examine this process\n")},
		{name: "exit-error", args: []string{"vmregions", "4012"}, call: call, resp: ctExit(2, "", "vmmap: no process with pid 4012\n")},
		{name: "killed", args: []string{"vmregions", "4012"}, call: call, resp: ctExit(-1, "", "")},
		{name: "spawn-error", args: []string{"vmregions", "4012"}, call: call, resp: ctVmmapSpawnErr(bin)},
		{name: "top-negative", args: []string{"vmregions", "--top", "-1", "4012"}},
	}
	scenarios = append(scenarios, ctVmmapFlagScenarios("vmregions")...)
	ctVmmapRecord(t, "vmregions", scenarios, func(rec proc.Runner) func() {
		orig := vmregionsRun
		vmregionsRun = ctVmmapCombined(rec, "vmmap")
		return func() { vmregionsRun = orig }
	})
}

const ctLsmpOut = `Process (4012) : Sketcher
  name      ipc-object    rights     flags   boost  reqs  recv  send sonce oref  qlimit  msgcount  context            identifier  type
---------   ----------  ----------  -------- -----  ---- ----- ----- ----- ----  ------  --------  ------------------ ----------- ------------
0x00000103  0x9a1b2c3d  recv        --------     0  ---      1               N        5         0  0x0000000000000000                (4012) Sketcher
0x00000207  0x9a1b2c4e  send        --------        ---            2                                                0x00000000  TASK-CONTROL SELF (4012) Sketcher
0x0000030b  0x9a1b2c5f  send        --------        ---            1                                                0x00000000  THREAD-CONTROL (4012) Sketcher
0x0000040f  0x9a1b2c60  send-once   --------        ---                  1                                          0x00000000  (99) launchd
0x00000513  0x9a1b2c71  port-set    --------        ---      2
  +     recv        --------     0  ---      1               N        5         0  0x0000000000000000                (4012) Sketcher
-           0x9a1b2c82  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x00000617  0x9a1b2c93  dead-name   --------        ---            1
0x0000071B  0x9a1b2ca4  send        --------        ---            1                                                0x00000000  (88) Helper
0x0000081f
total     9
`

// TestContractLsmpCases records `spectra lsmp` over recorded `lsmp -p`
// answers, JSON and text: the rights counts, --sudo, the leak note, an
// empty table, permission and tool failures, usage and flag errors and the
// Linux refusal.
func TestContractLsmpCases(t *testing.T) {
	const bin = "/usr/bin/lsmp"
	call := []string{bin, "-p", "4012"}
	sudoCall := []string{"/usr/bin/sudo", bin, "-p", "4012"}
	ok := ctOK(ctLsmpOut)
	leak := ctOK("  name  ipc-object  rights\n" + strings.Repeat("0x1  0x2  send\n", 10001))
	denied := ctExit(0, "", "warning: should run as root for best output.\ntask_for_pid() failed: (os/kern) failure\n")
	scenarios := []ctVmmapScenario{
		{name: "text", args: []string{"lsmp", "4012"}, call: call, resp: ok},
		{name: "json", args: []string{"lsmp", "--json", "4012"}, call: call, resp: ok},
		{name: "sudo-text", args: []string{"lsmp", "--sudo", "4012"}, call: sudoCall, resp: ok},
		{name: "sudo-json", args: []string{"lsmp", "-sudo", "-json", "4012"}, call: sudoCall, resp: ok},
		{name: "leak-json", args: []string{"lsmp", "--json", "4012"}, call: call, resp: leak},
		{name: "empty-table", args: []string{"lsmp", "4012"}, call: call, resp: ctOK("  name  ipc-object  rights\n")},
		{name: "empty-table-json", args: []string{"lsmp", "--json", "4012"}, call: call, resp: ctOK("")},
		{name: "permission", args: []string{"lsmp", "4012"}, call: call, resp: denied},
		{name: "permission-json", args: []string{"lsmp", "--json", "4012"}, call: call, resp: denied},
		{name: "permission-exit", args: []string{"lsmp", "4012"}, call: call, resp: ctExit(1, "", "TASK_FOR_PID() FAILED\n")},
		{name: "sudo-exit-error", args: []string{"lsmp", "--sudo", "4012"}, call: sudoCall, resp: ctExit(1, "", "sudo: a password is required\n")},
		{name: "exit-error", args: []string{"lsmp", "4012"}, call: call, resp: ctExit(3, ctLsmpOut, "")},
		{name: "killed", args: []string{"lsmp", "4012"}, call: call, resp: ctExit(-1, "", "")},
		{name: "spawn-error", args: []string{"lsmp", "4012"}, call: call, resp: ctVmmapSpawnErr(bin)},
		{name: "sudo-spawn-error", args: []string{"lsmp", "--sudo", "4012"}, call: sudoCall, resp: ctVmmapSpawnErr("/usr/bin/sudo")},
	}
	scenarios = append(scenarios, ctVmmapFlagScenarios("lsmp")...)
	ctVmmapRecord(t, "lsmp", scenarios, func(rec proc.Runner) func() {
		orig := lsmpRun
		lsmpRun = ctVmmapCombined(rec, "lsmp -p")
		return func() { lsmpRun = orig }
	})
}

const ctMallocHistoryAllBySize = "malloc_history Report Version:  2.0\n" +
	"Process:         Sketcher [4012]\n" +
	"Path:            /Applications/Sketcher.app/Contents/MacOS/Sketcher\n" +
	"\n" +
	"Malloc stack logging: recording malloc and VM allocation stacks using lite mode\n" +
	"\n" +
	"16 calls for 262144 bytes: thread_7fff8 | start | main | -[Canvas render] | operator new(unsigned long) | malloc\n" +
	"8 calls for 131072 bytes: thread_7fff8 | start | main | Loader::load() | malloc\n" +
	"1 call for 131072 bytes: thread_7fff9 | start | worker | strdup\n" +
	"2 calls for 4096 bytes: thread_7fff8 | start | helper | ma\x1blloc\tzone <b>&amp;</b> | calloc\n" +
	"3 calls for 512 bytes: thread_7fffa | start | décodeur_d'images_très_long_avec_un_nom_qui_dépasse_soixante_quatre_caractères\n" +
	"1 call for 64 bytes:  |  | \n" +
	"4 calls for 2048 bytes: thread_7fffb | start | bad-\xfe-frame\n" +
	"   5   calls   for   99999999999999999999   bytes:   thread_7fffc | huge\n" +
	"Binary Images:\n" +
	"       0x100000000 -        0x100ffffff +Sketcher (1.0) <11111111-2222-3333-4444-555555555555> /Applications/Sketcher.app/Contents/MacOS/Sketcher\n"

const ctMallocHistoryAddress = "Process:         Sketcher [4012]\n" +
	"\n" +
	"ALLOC 0x600000abcdef-0x600000abce00 [size=17]: thread_1 | start | main | leak | malloc\n" +
	"FREE  0x600000abcdef: thread_1 | start | teardown | free\n" +
	"ALLOC 0x600000abcdef-0x600000abce20 [size=32]: thread_2 | start | worker\x07 | realloc\n" +
	"ALLOCATED nothing here: a | b\n" +
	"FREE 0x600000abcdef:   \n"

// TestContractMallocHistoryCases records `spectra malloc-history` over
// recorded `malloc_history` answers, JSON and text: the heaviest sites
// (ranking ties, --top, sanitized, long, empty and non-UTF-8 frames), one
// address's backtraces, --sudo, the MallocStackLogging precondition, tool
// failures, address, usage and flag errors and the Linux refusal.
func TestContractMallocHistoryCases(t *testing.T) {
	const bin = "/usr/bin/malloc_history"
	call := []string{bin, "4012", "-allBySize"}
	addr := "0x600000abcdef"
	addrCall := []string{bin, "4012", addr}
	sudoCall := []string{"/usr/bin/sudo", bin, "4012", "-allBySize"}
	sites, traces := ctOK(ctMallocHistoryAllBySize), ctOK(ctMallocHistoryAddress)
	disabled := ctExit(1, "", "malloc_history[9001]: process 4012 is not being recorded: Malloc stack logging was not enabled\n")
	noStackLogs := ctExit(249, "", "The target process has no stack logs.  Run it with the MallocStackLogging environment variable set to get stack logs.\n")
	scenarios := []ctVmmapScenario{
		{name: "text", args: []string{"malloc-history", "4012"}, call: call, resp: sites},
		{name: "json", args: []string{"malloc-history", "--json", "4012"}, call: call, resp: sites},
		{name: "text-top-all", args: []string{"malloc-history", "--top", "0", "4012"}, call: call, resp: sites},
		{name: "json-top-all", args: []string{"malloc-history", "-top=0", "-json", "4012"}, call: call, resp: sites},
		{name: "json-top-2", args: []string{"malloc-history", "--json", "--top", "2", "4012"}, call: call, resp: sites},
		{name: "sudo-text", args: []string{"malloc-history", "--sudo", "4012"}, call: sudoCall, resp: sites},
		{name: "no-sites-text", args: []string{"malloc-history", "4012"}, call: call, resp: ctOK("Process:         Sketcher [4012]\n")},
		{name: "no-sites-json", args: []string{"malloc-history", "--json", "4012"}, call: call, resp: ctOK("")},
		{name: "address-text", args: []string{"malloc-history", "--address", addr, "4012"}, call: addrCall, resp: traces},
		{name: "address-json", args: []string{"malloc-history", "--json", "--address", addr, "4012"}, call: addrCall, resp: traces},
		{name: "address-upper-prefix", args: []string{"malloc-history", "--address=0XABC", "4012"}, call: []string{bin, "4012", "0XABC"}, resp: traces},
		{name: "address-sudo", args: []string{"malloc-history", "--sudo", "--address", addr, "--json", "4012"},
			call: []string{"/usr/bin/sudo", bin, "4012", addr}, resp: traces},
		{name: "address-none-text", args: []string{"malloc-history", "--address", addr, "4012"}, call: addrCall, resp: ctOK("no events\n")},
		{name: "address-none-json", args: []string{"malloc-history", "--address", addr, "--json", "4012"}, call: addrCall, resp: ctOK("")},
		{name: "logging-disabled", args: []string{"malloc-history", "4012"}, call: call, resp: disabled},
		{name: "logging-disabled-json", args: []string{"malloc-history", "--json", "4012"}, call: call, resp: disabled},
		{name: "logging-disabled-exit0", args: []string{"malloc-history", "--address", addr, "4012"}, call: addrCall,
			resp: ctOK("STACK LOGGING is NOT RECORDING for this process\n")},
		// What malloc_history on macOS 26 prints for a target without
		// MallocStackLogging: it never says "stack logging", so
		// StackLoggingDisabled matches the "no stack logs" text on its own.
		{name: "no-stack-logs-macos26", args: []string{"malloc-history", "4012"}, call: call, resp: noStackLogs},
		{name: "no-stack-logs-macos26-json", args: []string{"malloc-history", "--json", "4012"}, call: call, resp: noStackLogs},
		{name: "exit-error", args: []string{"malloc-history", "4012"}, call: call, resp: ctExit(1, "", "malloc_history: no process with pid 4012\n")},
		{name: "killed", args: []string{"malloc-history", "4012"}, call: call, resp: ctExit(-1, "", "")},
		{name: "spawn-error", args: []string{"malloc-history", "4012"}, call: call, resp: ctVmmapSpawnErr(bin)},
		{name: "sudo-exit-error", args: []string{"malloc-history", "--sudo", "4012"}, call: sudoCall, resp: ctExit(1, "", "sudo: a password is required\n")},
		{name: "address-not-hex", args: []string{"malloc-history", "--address", "nothex", "4012"}},
		{name: "address-too-long", args: []string{"malloc-history", "--address", "0x10000000000000000", "4012"}},
		{name: "address-signed", args: []string{"malloc-history", "--address", "+1", "4012"}},
		{name: "top-negative", args: []string{"malloc-history", "--top", "-1", "4012"}},
	}
	scenarios = append(scenarios, ctVmmapFlagScenarios("malloc-history")...)
	ctVmmapRecord(t, "malloc-history", scenarios, func(rec proc.Runner) func() {
		orig := mallocHistoryRun
		mallocHistoryRun = ctVmmapCombined(rec, "malloc_history")
		return func() { mallocHistoryRun = orig }
	})
}
