package jvm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/proc"
)

// ctCollectRunner is DefaultRunner's contract over a recorder: stdout, and
// exec.Cmd.Output's error text for a failed start or a non-zero exit.
func ctCollectRunner(r proc.Runner) CmdRunner {
	return func(name string, args ...string) ([]byte, error) {
		res, err := r.Run(context.Background(), proc.Cmd{Name: name, Args: args})
		switch {
		case err != nil:
			return nil, err
		case res.ExitCode < 0:
			return res.Stdout, errors.New("signal: killed")
		case res.ExitCode != 0:
			return res.Stdout, fmt.Errorf("exit status %d", res.ExitCode)
		}
		return res.Stdout, nil
	}
}

func ctCollectOut(stdout string) proc.Response {
	return proc.Response{Result: proc.Result{Stdout: []byte(stdout)}}
}

func ctCollectExit(code int, stdout string) proc.Response {
	return proc.Response{Result: proc.Result{ExitCode: code, Stdout: []byte(stdout)}}
}

// ctCollectNMT is `jcmd <pid> VM.native_memory summary` on a JDK 21 server.
const ctCollectNMT = `%d:

Native Memory Tracking:

(Omitting categories weighting less than 1KB)

Total: reserved=4846176KB, committed=%dKB
       malloc: 38432KB #61204
       mmap:   reserved=4807744KB, committed=%dKB

-                 Java Heap (reserved=2097152KB, committed=262144KB)
                            (mmap: reserved=2097152KB, committed=262144KB)

-                     Class (reserved=1048913KB, committed=1617KB)
                            (classes #2044)
                            (  instance classes #1888, array classes #156)
                            (malloc=337KB #4950)
                            (mmap: reserved=1048576KB, committed=1280KB)

-                    Thread (reserved=%dKB, committed=%dKB)
                            (thread #38)
                            (stack: reserved=39936KB, committed=%dKB)

-                      Code (reserved=247770KB, committed=8326KB)

-                        GC (reserved=139366KB, committed=77978KB)

-                  Internal (reserved=1026KB, committed=1026KB)
`

func ctCollectNMTSummary(pid, threadKiB int) string {
	return fmt.Sprintf(ctCollectNMT, pid, 380000+threadKiB, 341568+threadKiB, threadKiB+300, threadKiB, threadKiB)
}

// ctCollectJVM answers the calls collecting one JVM makes: system properties,
// command line, thread dump, jstat; nmt is the answer to
// `jcmd <pid> VM.native_memory summary` when the case should reach it.
func ctCollectJVM(fake *proc.Fake, pid, vmArgs string, nmt *proc.Response) {
	fake.OnExact("jcmd", []string{pid, "VM.version"}, ctCollectOut(pid+":\nJDK 21.0.6\n"))
	fake.OnExact("jcmd", []string{pid, "VM.system_properties"}, ctCollectOut(pid+":\njava.home=/opt/jdk-21\njava.vendor=Eclipse Adoptium\njava.version=21.0.6\n"))
	fake.OnExact("jcmd", []string{pid, "VM.command_line"}, ctCollectOut(pid+":\nVM Arguments:\njvm_args: "+vmArgs+"\njava_command: com.example.Main\n"))
	fake.OnExact("jcmd", []string{pid, "Thread.print"}, ctCollectOut(pid+":\n\"main\" #1 prio=5 os_prio=0 tid=0x1 nid=0x1 runnable\n   java.lang.Thread.State: RUNNABLE\n\n\"worker\" #2 prio=5 os_prio=0 tid=0x2 nid=0x2 waiting\n   java.lang.Thread.State: WAITING\n"))
	fake.OnExact("jstat", []string{"-gc", pid}, ctCollectOut(`    S0C         S1C         S0U         S1U          EC           EU           OC           OU          MC         MU       CCSC      CCSU     YGC     YGCT     FGC    FGCT     CGC    CGCT       GCT
        0.0         0.0         0.0         0.0      49152.0      12288.0     212992.0      30544.5    56256.0    55523.7    7104.0    6748.9     11     0.042     0     0.000     4     0.003     0.045
`))
	fake.OnExact("jstat", []string{"-class", pid}, ctCollectOut("Loaded  Bytes  Unloaded  Bytes     Time\n  9876 18765.4       12    20.1       2.31\n"))
	if nmt != nil {
		fake.OnExact("jcmd", []string{pid, "VM.native_memory", "summary"}, *nmt)
	}
}

// TestContractCollectCases records jvm.CollectAllStatus over scripted jps,
// jcmd, jstat and ps answers, with and without SampleNMT. The history samplers
// (`spectra rules`, MCP live rules, the daemon's JVM history) opt in; it
// probes `jcmd VM.native_memory summary` only on JVMs started with
// -XX:NativeMemoryTracking=summary|detail. Replayed by
// crates/cli/tests/contract_jvm_collect.rs.
func TestContractCollectCases(t *testing.T) {
	for _, tc := range []struct {
		name      string
		sampleNMT bool
	}{
		{"nmt-sampled", true},
		{"nmt-not-requested", false},
	} {
		c := contracttest.New(t, "jvm-collect", tc.name)
		fake := proc.NewFake()
		fake.OnExact("jps", []string{"-l"}, ctCollectOut("4101 com.example.Main\n4102 com.example.Main\n4103 com.example.Main\n4104 com.example.Main\n4105 com.example.Main\n"))
		fake.OnExact("ps", []string{"-o", "pid=,lstart=", "-p", "4101,4102,4103,4104,4105"}, ctCollectOut(
			"4101 Thu Nov 26 09:00:00 2026\n4102 Thu Nov 26 09:01:00 2026\n4103 Thu Nov 26 09:02:00 2026\n4104 Thu Nov 26 09:03:00 2026\n4105 Thu Nov 26 09:04:00 2026\n"))
		ok := ctCollectOut(ctCollectNMTSummary(4101, 40000))
		off := ctCollectOut("4103:\nNative memory tracking is not enabled\n")
		boom := ctCollectExit(1, "4104:\ncom.sun.tools.attach.AttachNotSupportedException: Unable to open socket file\n")
		ctCollectJVM(fake, "4101", "-Xmx2g -XX:NativeMemoryTracking=summary", &ok)
		ctCollectJVM(fake, "4102", "-Xmx2g", nil)
		ctCollectJVM(fake, "4103", "-XX:NativeMemoryTracking=detail", &off)
		ctCollectJVM(fake, "4104", "-XX:NativeMemoryTracking=summary", &boom)
		ctCollectJVM(fake, "4105", "-XX:NativeMemoryTracking=summary -XX:NativeMemoryTracking=off", nil)
		rec := &contracttest.Recorder{Inner: fake}
		infos, available := CollectAllStatus(context.Background(), CollectOptions{
			CmdRunner:   ctCollectRunner(rec),
			SampleNMT:   tc.sampleNMT,
			NMTTimeout:  time.Minute,
			StaticCache: NewStaticCache(),
			PathExists:  func(string) bool { return true },
			ReadLink:    func(string) (string, error) { return "", errors.New("no /proc here") },
		})
		if !available {
			t.Fatal("jps was not available")
		}
		c.Input(t, map[string]any{"sample_nmt": tc.sampleNMT})
		b, err := json.MarshalIndent(infos, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		c.Expect(t, append(b, '\n'), 0)
		rec.SaveSorted(t, c)
		if got := strings.Count(string(b), "nmt_committed_kib"); tc.sampleNMT && got != 1 || !tc.sampleNMT && got != 0 {
			t.Fatalf("%s: %d JVMs carry NMT samples", tc.name, got)
		}
	}
}
