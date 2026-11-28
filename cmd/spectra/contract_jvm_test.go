package main

import (
	"archive/zip"
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/jvm"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
	"github.com/kaeawc/spectra/internal/runtimeattach"
	"github.com/kaeawc/spectra/internal/toolchain"
)

// ctJVMRunner is jvm.DefaultRunner's contract over a recorder: stdout, and
// exec.Cmd.Output's error text for a failed start or a non-zero exit.
func ctJVMRunner(r proc.Runner) jvm.CmdRunner {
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

func ctJVMOut(stdout string) proc.Response {
	return proc.Response{Result: proc.Result{Stdout: []byte(stdout)}}
}

func ctJVMExit(code int, stdout string) proc.Response {
	return proc.Response{Result: proc.Result{ExitCode: code, Stdout: []byte(stdout)}}
}

func ctJVMNotFound(name string) proc.Response {
	return proc.Response{Result: proc.Result{ExitCode: -1}, Err: fmt.Errorf("exec: %q: executable file not found in $PATH", name)}
}

func ctJVMKey(name string, args ...string) string { return contractToolchainKey(name, args) }

// ctJVMJar is a jar holding entries (empty bodies) and, when manifest is
// non-empty, a META-INF/MANIFEST.MF, as archive/zip writes them.
func ctJVMJar(t *testing.T, manifest string, entries ...string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	if manifest != "" {
		w, err := zw.Create("META-INF/MANIFEST.MF")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(manifest)); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range entries {
		if _, err := zw.Create(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// ctJVMHost is one recorded machine for `spectra jvm`.
type ctJVMHost struct {
	os      hostos.Kind
	env     map[string]string
	files   map[string]string // under root/, without the leading slash
	links   map[string]string
	answers map[string]proc.Response
	argv    map[string][]string // kern.procargs2 per decimal pid (macOS)
}

const ctJVMTemurin = "/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home"

const ctJVMServerProps = `4012:
#Thu Nov 26 10:00:00 UTC 2026
java.home=` + ctJVMTemurin + `
java.vendor=Eclipse Adoptium
java.version=21.0.6
java.runtime.version=21.0.6+7-LTS
os.arch=aarch64
os.name=Mac OS X
os.version=15.1
user.home=/Users/user
user.dir=/Users/user/srv
java.io.tmpdir=/var/folders/xx/T/
java.class.path=app.jar\:lib/*\:classes
line.separator=\n
sun.java.command=com.example.Server --port 8080
`

const ctJVMServerCmdline = `4012:
VM Arguments:
jvm_args: -Xmx2g -XX:+UseG1GC -Dspectra.fixture=true
VM Flags: -XX:InitialHeapSize=268435456 -XX:MaxHeapSize=2147483648 -XX:+UseG1GC
java_command: com.example.Server --port 8080
java_class_path (initial): app.jar:lib/*:classes
Launcher Type: SUN_STANDARD
`

const ctJVMServerDump = `4012:
2026-11-26 10:00:00
Full thread dump OpenJDK 64-Bit Server VM (21.0.6+7-LTS mixed mode, sharing):

Threads class SMR info:
_java_thread_list=0x0000600000c04000, length=6, elements={
0x000000012a80e400, 0x000000012a811000
}

"main" #1 [8195] prio=5 os_prio=31 cpu=812.33ms elapsed=3600.12s tid=0x000000012a80e400 nid=8195 waiting on condition  [0x000000016fdfe000]
   java.lang.Thread.State: TIMED_WAITING (sleeping)
	at java.lang.Thread.sleep0(java.base@21.0.6/Native Method)
	at java.lang.Thread.sleep(java.base@21.0.6/Thread.java:509)
	at com.example.Server.main(Server.java:42)

"Reference Handler" #9 [26115] daemon prio=10 os_prio=31 cpu=0.21ms elapsed=3600.10s tid=0x000000012a811000 nid=26115 waiting on condition  [0x0000000170ef6000]
   java.lang.Thread.State: RUNNABLE
	at java.lang.ref.Reference.waitForReferencePendingList(java.base@21.0.6/Native Method)

"pool-1-thread-1" #31 [41987] prio=5 os_prio=31 cpu=15.02ms elapsed=3599.80s tid=0x000000012b008200 nid=41987 waiting on condition  [0x0000000171c1a000]
   java.lang.Thread.State: WAITING (parking)
	at jdk.internal.misc.Unsafe.park(java.base@21.0.6/Native Method)
	- parking to wait for  <0x00000007ffd00a10> (a java.util.concurrent.locks.AbstractQueuedSynchronizer$ConditionObject)
	at org.dep.Pool.take(Pool.java:77)
	at com.example.Worker.run(Worker.java:19)

"worker-a" #32 [42243] prio=5 os_prio=31 cpu=3.10ms elapsed=3599.70s tid=0x000000012b009000 nid=42243 waiting for monitor entry  [0x0000000171e26000]
   java.lang.Thread.State: BLOCKED (on object monitor)
	at com.example.Worker.transfer(Worker.java:55)
	- waiting to lock <0x00000007ffe00001> (a java.lang.Object)
	- locked <0x00000007ffe00002> (a java.lang.Object)
	at com.example.Worker$$Lambda/0x0000000801043a00.run(Unknown Source)

"worker-b" #33 [42499] prio=5 os_prio=31 cpu=3.30ms elapsed=3599.70s tid=0x000000012b009800 nid=42499 waiting for monitor entry  [0x0000000172032000]
   java.lang.Thread.State: BLOCKED (on object monitor)
	at com.example.Worker.transfer(Worker.java:55)
	- waiting to lock <0x00000007ffe00002> (a java.lang.Object) owned by "worker-a" Id=32
	- locked <0x00000007ffe00001> (a java.lang.Object)

"vt-runner" #40 virtual prio=5 os_prio=31 cpu=0.02ms elapsed=12.00s tid=0x000000012b00a000 nid=43011 runnable  [0x0000000000000000]
   java.lang.Thread.State: RUNNABLE
	at java.lang.VirtualThread.run(java.base@21.0.6/VirtualThread.java:309)

"GC Thread#0" os_prio=31 cpu=4.11ms elapsed=3600.12s tid=0x000000012a608a90 nid=12547 runnable

JNI global refs: 15, weak refs: 0


Found one Java-level deadlock:
=============================
"worker-a":
  waiting to lock monitor 0x0000600003208000 (object 0x00000007ffe00001, a java.lang.Object),
  which is held by "worker-b"

"worker-b":
  waiting to lock monitor 0x0000600003208070 (object 0x00000007ffe00002, a java.lang.Object),
  which is held by "worker-a"

Java stack information for the threads listed above:
===================================================
"worker-a":
	at com.example.Worker.transfer(Worker.java:55)
	- waiting to lock <0x00000007ffe00001> (a java.lang.Object)

Found 1 deadlock.

`

const ctJVMGC = `    S0C         S1C         S0U         S1U          EC           EU           OC           OU          MC         MU       CCSC      CCSU     YGC     YGCT     FGC    FGCT     CGC    CGCT       GCT
        0.0         0.0         0.0         0.0      49152.0      12288.0     212992.0      30544.5    56256.0    55523.7    7104.0    6748.9     11     0.042     0     0.000     4     0.003     0.045
`

const ctJVMClass = `Loaded  Bytes  Unloaded  Bytes     Time
  9876 18765.4       12    20.1       2.31
`

const ctJVMGradleProps = `4013:
java.home=/opt/homebrew/Cellar/openjdk@17/17.0.10/libexec/openjdk.jdk/Contents/Home
java.vendor=Homebrew
java.version=17.0.10
`

func ctJVMRelease(version, vendor string) string {
	return contractToolchainRelease(version, version+"+7-LTS", vendor)
}

func ctJVMDarwin(t *testing.T) ctJVMHost {
	gradleDump := "4013:\n\"Daemon worker\" #21 prio=5 os_prio=31 tid=0x1 nid=0x5303 runnable\n   java.lang.Thread.State: RUNNABLE\n\tat org.gradle.internal.Worker.run(Worker.java:1)\n"
	return ctJVMHost{
		os:  hostos.Darwin,
		env: map[string]string{"HOME": "/Users/user", "PATH": "/usr/bin:/bin", "JAVA_HOME": ctJVMTemurin},
		files: map[string]string{
			strings.TrimPrefix(ctJVMTemurin, "/") + "/release":  ctJVMRelease("21.0.6", "Eclipse Adoptium"),
			strings.TrimPrefix(ctJVMTemurin, "/") + "/bin/java": "#!/bin/sh\n",
			"Users/user/srv/app.jar":                            ctJVMJar(t, "", "com/example/Server.class", "com/example/Server$Handler.class"),
			"Users/user/srv/lib/dep.jar":                        ctJVMJar(t, "", "org/dep/Pool.class"),
			"Users/user/srv/lib/README.txt":                     "not a jar\n",
			"Users/user/srv/classes/com/example/Worker.class":   "\xca\xfe\xba\xbe",
		},
		answers: map[string]proc.Response{
			ctJVMKey("jps", "-l"): ctJVMOut("4012 com.example.Server\n4013 org.gradle.launcher.daemon.bootstrap.GradleDaemon\n4014\n4015 jdk.jcmd/sun.tools.jps.Jps\n"),
			ctJVMKey("ps", "-o", "pid=,lstart=", "-p", "4012,4013,4014"): ctJVMExit(1, "4012 Thu Nov 26 09:00:00 2026\n 4013 Thu Nov 26  8:15:02 2026\n"),
			ctJVMKey("ps", "-o", "pid=,lstart=", "-p", "4012"):           ctJVMOut("4012 Thu Nov 26 09:00:00 2026\n"),
			ctJVMKey("ps", "-o", "pid=,lstart=", "-p", "4014"):           ctJVMExit(1, ""),
			ctJVMKey("jcmd", "4012", "VM.version"):                       ctJVMOut("4012:\nOpenJDK 64-Bit Server VM version 21.0.6+7-LTS\nJDK 21.0.6\n"),
			ctJVMKey("jcmd", "4012", "VM.system_properties"):             ctJVMOut(ctJVMServerProps),
			ctJVMKey("jcmd", "4012", "VM.command_line"):                  ctJVMOut(ctJVMServerCmdline),
			ctJVMKey("jcmd", "4012", "Thread.print"):                     ctJVMOut(ctJVMServerDump),
			ctJVMKey("jstat", "-gc", "4012"):                             ctJVMOut(ctJVMGC),
			ctJVMKey("jstat", "-class", "4012"):                          ctJVMOut(ctJVMClass),
			ctJVMKey("jcmd", "4013", "VM.version"):                       ctJVMOut("4013:\nJDK 17.0.10\n"),
			ctJVMKey("jcmd", "4013", "VM.system_properties"):             ctJVMOut(ctJVMGradleProps),
			ctJVMKey("jcmd", "4013", "VM.command_line"):                  ctJVMExit(1, "4013:\ncom.sun.tools.attach.AttachNotSupportedException: Unable to open socket file\n"),
			ctJVMKey("jcmd", "4013", "Thread.print"):                     ctJVMOut(gradleDump),
			ctJVMKey("jstat", "-gc", "4013"):                             ctJVMExit(1, "4013 not found\n"),
			ctJVMKey("jstat", "-class", "4013"):                          ctJVMOut("Loaded Bytes\n1 2 3\n"),
			ctJVMKey("jcmd", "4014", "VM.version"):                       ctJVMOut("4014:\n"),
			ctJVMKey("jcmd", "4014", "VM.system_properties"):             ctJVMOut("4014:\nignored.key=1\n"),
			ctJVMKey("jcmd", "4014", "VM.command_line"):                  ctJVMOut("4014:\nVM Arguments:\njava_command: <unknown>\n"),
			ctJVMKey("jcmd", "4014", "Thread.print"):                     ctJVMExit(1, ""),
			ctJVMKey("jstat", "-gc", "4014"):                             ctJVMOut("S0C\n"),
			ctJVMKey("jstat", "-class", "4014"):                          ctJVMNotFound("jstat"),
			ctJVMKey("jcmd", "999", "VM.version"):                        ctJVMExit(1, "999:\nNo such process\n"),
			ctJVMKey("jcmd", "999", "Thread.print"):                      ctJVMExit(1, "999:\nNo such process\n"),
			ctJVMKey("jcmd", "4100", "Thread.print"):                     ctJVMOut("4100:\nno thread entries here\n"),
			ctJVMKey("lsof", "-a", "-p", "4012", "-d", "cwd", "-Fn"):     ctJVMOut("p4012\nfcwd\nn/Users/user/srv\n"),
		},
		argv: map[string][]string{
			"4012": {ctJVMTemurin + "/bin/java", "-Xmx2g", "-cp", "app.jar:lib/*:classes", "com.example.Server", "--port", "8080"},
			"4013": {"/opt/homebrew/opt/openjdk@17/bin/java", "@/Users/user/.gradle/daemon.args"},
		},
	}
}

const ctJVMLinuxJDK = "/usr/lib/jvm/java-21-openjdk-amd64"

func ctJVMLinux(t *testing.T) ctJVMHost {
	props := func(pid, home, version string) string {
		return pid + ":\njava.home=" + home + "\njava.vendor=Ubuntu\njava.version=" + version + "\nos.name=Linux\nuser.dir=/opt/app\n"
	}
	dump := "777:\n\"main\" #1 prio=5 os_prio=0 cpu=1.00ms elapsed=9.00s tid=0x1 nid=0x309 runnable\n   java.lang.Thread.State: RUNNABLE\n\tat org.example.App.main(App.java:3)\n\tat org.dep.Lib.call(Lib.java:9)\n"
	return ctJVMHost{
		os:  hostos.Linux,
		env: map[string]string{"HOME": "/home/user", "PATH": "/usr/bin"},
		files: map[string]string{
			strings.TrimPrefix(ctJVMLinuxJDK, "/") + "/release":  ctJVMRelease("21.0.5", "Ubuntu"),
			strings.TrimPrefix(ctJVMLinuxJDK, "/") + "/bin/java": "#!/bin/sh\n",
			"opt/app/app.jar":     ctJVMJar(t, "Manifest-Version: 1.0\r\nMain-Class: org.example.App\r\nClass-Path: lib/dep.jar file:/opt/shared/x.jar http://example.com/y.jar\r\n\r\n", "BOOT-INF/classes/org/example/App.class"),
			"opt/app/lib/dep.jar": ctJVMJar(t, "", "org/dep/Lib.class"),
			"proc/777/cmdline":    "java\x00-jar\x00app.jar\x00--serve\x00",
			"proc/778/cmdline":    ctJVMLinuxJDK + "/bin/java\x00-cp\x00/opt/kotlin/kotlin-daemon.jar\x00org.jetbrains.kotlin.daemon.KotlinCompileDaemon\x00",
		},
		links: map[string]string{
			"proc/777/exe": ctJVMLinuxJDK + "/bin/java (deleted)",
			"proc/777/cwd": "/opt/app",
			"proc/778/exe": "/opt/kotlin-jdk/bin/java",
		},
		answers: map[string]proc.Response{
			ctJVMKey("jps", "-l"): ctJVMOut("777 app.jar\n778 org.jetbrains.kotlin.daemon.KotlinCompileDaemon\n"),
			ctJVMKey("ps", "-o", "pid=,lstart=", "-p", "777,778"): ctJVMOut("  777 Thu Nov 26 09:30:00 2026\n  778 Thu Nov 26 09:31:00 2026\n"),
			ctJVMKey("ps", "-o", "pid=,lstart=", "-p", "777"):     ctJVMOut("  777 Thu Nov 26 09:30:00 2026\n"),
			ctJVMKey("jcmd", "777", "VM.version"):                 ctJVMOut("777:\nJDK 21.0.5\n"),
			ctJVMKey("jcmd", "777", "VM.system_properties"):       ctJVMOut(props("777", ctJVMLinuxJDK, "21.0.5")),
			ctJVMKey("jcmd", "777", "VM.command_line"):            ctJVMOut("777:\nVM Arguments:\njvm_args: -Xmx512m\njava_command: app.jar --serve\n"),
			ctJVMKey("jcmd", "777", "Thread.print"):               ctJVMOut(dump),
			ctJVMKey("jstat", "-gc", "777"):                       ctJVMOut(ctJVMGC),
			ctJVMKey("jstat", "-class", "777"):                    ctJVMOut(ctJVMClass),
			ctJVMKey("jcmd", "778", "VM.system_properties"):       ctJVMOut(props("778", "/opt/kotlin-jdk", "17.0.13")),
			ctJVMKey("jcmd", "778", "VM.command_line"):            ctJVMOut("778:\nVM Arguments:\njava_command: org.jetbrains.kotlin.daemon.KotlinCompileDaemon\n"),
			ctJVMKey("jcmd", "778", "Thread.print"):               ctJVMOut("778:\n"),
		},
	}
}

// ctJVMCodeFS is jvm.CodeSourceFS over a case's root/ tree.
type ctJVMCodeFS struct{ root string }

func (f ctJVMCodeFS) host(name string) string { return filepath.Join(f.root, filepath.FromSlash(name)) }

func (f ctJVMCodeFS) Stat(name string) (os.FileInfo, error) { return os.Stat(f.host(name)) }

func (f ctJVMCodeFS) ReadDir(name string) ([]os.DirEntry, error) { return os.ReadDir(f.host(name)) }

func (f ctJVMCodeFS) Open(name string) (jvm.ReadAtCloser, error) {
	return os.Open(f.host(name)) // #nosec G304 -- fixture under contract/cases
}

// ctJVMRecord runs `spectra <args>` against h and writes case kind/name.
func ctJVMRecord(t *testing.T, kind, name string, h ctJVMHost, args []string) {
	t.Helper()
	c := contracttest.New(t, kind, name)
	root := filepath.Join(c.Dir, "root")
	if len(h.files) > 0 {
		root = caseRoot(t, c, h.files)
	}
	contractProcLinks(t, root, h.links)
	fake := proc.NewFake()
	for k, r := range h.answers {
		parts := strings.Split(k, "\x00")
		fake.OnExact(parts[0], parts[1:], r)
	}
	rec := &contracttest.Recorder{Inner: fake}
	run := ctJVMRunner(rec)
	now := contractProcTime(t)
	rooted := func(p string) string { return filepath.Join(root, filepath.FromSlash(p)) }
	readlink := func(p string) (string, error) { return os.Readlink(rooted(p)) }
	if h.os != hostos.Linux {
		readlink = func(string) (string, error) { return "", errors.New("no /proc on macOS") }
	}

	origOpts, origEnv, origFinder := jvmOptions, defaultJVMReadEnv, jvmCodeSourceFinder
	origCache, origArtifacts, origLocal := cacheStores, artifactRecorder, time.Local
	defer func() {
		jvmOptions, defaultJVMReadEnv, jvmCodeSourceFinder = origOpts, origEnv, origFinder
		cacheStores, artifactRecorder, time.Local = origCache, origArtifacts, origLocal
	}()
	cacheStores, artifactRecorder = nil, nil
	time.Local = time.FixedZone("TEST", contractProcTZ)
	jvmOptions = func(ctx context.Context) jvm.CollectOptions {
		jdks := toolchain.CollectJDKs(ctx, toolchain.CollectOptions{
			OS: h.os, Arch: "arm64", FS: contractToolchainFS{root: root},
			EnvLookup: func(k string) (string, bool) { v, ok := h.env[k]; return v, ok },
		})
		return jvm.CollectOptions{
			JDKs: jdks, CmdRunner: run, StaticCache: jvm.NewStaticCache(),
			PathExists: func(p string) bool { _, err := os.Stat(rooted(p)); return err == nil },
			ReadLink:   readlink,
		}
	}
	defaultJVMReadEnv = func() jvmReadEnv {
		// time.Now is in time.Local, the fixed test zone here.
		return jvmReadEnv{stdout: os.Stdout, stderr: os.Stderr, run: run, now: func() time.Time { return now.In(time.Local) }}
	}
	jvmCodeSourceFinder = func() jvm.CodeSourceFinder {
		argv := func(pid int) ([]string, error) {
			if h.os == hostos.Linux {
				data, err := os.ReadFile(rooted("/proc/" + strconv.Itoa(pid) + "/cmdline")) // #nosec G304 -- fixture under contract/cases
				if err != nil {
					return nil, err
				}
				return contractProcSplitCmdline(data), nil
			}
			if a, ok := h.argv[strconv.Itoa(pid)]; ok {
				return a, nil
			}
			return nil, fmt.Errorf("kern.procargs2 pid %d: no such process", pid)
		}
		cmdRunner := process.CommandRunnerFunc(func(_ context.Context, name string, args ...string) ([]byte, error) { return run(name, args...) })
		return jvm.CodeSourceFinder{
			Argv:     argv,
			Cwd:      process.CwdReader{OS: h.os, Runner: cmdRunner, Readlink: readlink}.Cwd,
			Resolver: &jvm.CodeSourceResolver{FS: ctJVMCodeFS{root: root}, Limits: jvm.DefaultCodeSourceLimits, Now: func() time.Time { return now }},
		}
	}
	restore := hostos.SetForTest(h.os)
	defer restore()
	input := map[string]any{"args": args, "os": h.os.String(), "env": h.env, "now": contractProcNow, "tz_offset": contractProcTZ}
	if len(h.argv) > 0 {
		input["argv"] = h.argv
	}
	c.Input(t, input)
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
	rec.SaveSorted(t, c)
}

// TestContractJVMCases records `spectra jvm` (the JVM list and one pid, JSON
// and text) on recorded jps, jcmd, jstat and ps answers over macOS and Linux
// JDK trees: attributed, vanished and deleted JDKs, failing tools, no JVMs, no
// jps, and its flag errors. Replayed by crates/cli/tests/contract.rs.
func TestContractJVMCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	none := func(h ctJVMHost) ctJVMHost {
		h.answers = map[string]proc.Response{ctJVMKey("jps", "-l"): ctJVMOut("4015 jdk.jcmd/sun.tools.jps.Jps\n")}
		return h
	}
	noJPS := func(h ctJVMHost) ctJVMHost {
		h.answers = map[string]proc.Response{ctJVMKey("jps", "-l"): ctJVMNotFound("jps")}
		return h
	}
	for _, mode := range []string{"json", "text"} {
		flag := []string{}
		if mode == "json" {
			flag = []string{"--json"}
		}
		for name, tc := range map[string]struct {
			h    ctJVMHost
			args []string
		}{
			"darwin":          {ctJVMDarwin(t), nil},
			"darwin-pid":      {ctJVMDarwin(t), []string{"4012"}},
			"darwin-pid-bare": {ctJVMDarwin(t), []string{"4014"}},
			"darwin-pid-gone": {ctJVMDarwin(t), []string{"999"}},
			"darwin-none":     {none(ctJVMDarwin(t)), nil},
			"darwin-no-jps":   {noJPS(ctJVMDarwin(t)), nil},
			"linux":           {ctJVMLinux(t), nil},
			"linux-pid":       {ctJVMLinux(t), []string{"777"}},
		} {
			args := append(append([]string{"jvm"}, flag...), tc.args...)
			ctJVMRecord(t, "jvm", mode+"-"+name, tc.h, args)
		}
	}
	for name, args := range map[string][]string{
		"flag-help":       {"-h"},
		"flag-unknown":    {"--nope"},
		"flag-bad-pid":    {"abc"},
		"flag-json-value": {"--json=maybe"},
		"flag-after-pid":  {"4012", "--json"},
	} {
		ctJVMRecord(t, "jvm", name, ctJVMDarwin(t), append([]string{"jvm"}, args...))
	}
}

// TestContractJVMThreadDumpCases records `spectra jvm thread-dump` raw, as a
// summary and as JSON with the frames' code sources (macOS argv and lsof cwd,
// Linux /proc), a dump without threads, a failing jcmd, and its flag errors.
func TestContractJVMThreadDumpCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	for name, tc := range map[string]struct {
		h    ctJVMHost
		args []string
	}{
		"raw-darwin":           {ctJVMDarwin(t), []string{"4012"}},
		"summary-darwin":       {ctJVMDarwin(t), []string{"--summary", "4012"}},
		"json-darwin":          {ctJVMDarwin(t), []string{"--json", "4012"}},
		"json-summary-darwin":  {ctJVMDarwin(t), []string{"--json", "--summary", "4012"}},
		"json-darwin-argfile":  {ctJVMDarwin(t), []string{"--json", "4013"}},
		"summary-darwin-plain": {ctJVMDarwin(t), []string{"--summary", "4013"}},
		"json-darwin-no-argv":  {ctJVMDarwin(t), []string{"--json", "4100"}},
		"summary-no-threads":   {ctJVMDarwin(t), []string{"--summary", "4100"}},
		"raw-darwin-gone":      {ctJVMDarwin(t), []string{"999"}},
		"json-darwin-gone":     {ctJVMDarwin(t), []string{"--json", "999"}},
		"json-linux":           {ctJVMLinux(t), []string{"--json", "777"}},
		"summary-linux":        {ctJVMLinux(t), []string{"--summary", "777"}},
		"flag-help":            {ctJVMDarwin(t), []string{"-h"}},
		"flag-unknown":         {ctJVMDarwin(t), []string{"--nope", "4012"}},
		"flag-no-pid":          {ctJVMDarwin(t), nil},
		"flag-two-pids":        {ctJVMDarwin(t), []string{"4012", "4013"}},
		"flag-bad-pid":         {ctJVMDarwin(t), []string{"x12"}},
	} {
		ctJVMRecord(t, "jvm-thread-dump", name, tc.h, append([]string{"jvm", "thread-dump"}, tc.args...))
	}
}

// ctRuntimeGoBinary is a minimal Mach-O whose __go_buildinfo section holds a
// Go 1.18+ inline build-info blob, so debug/buildinfo reads it.
func ctRuntimeGoBinary() string {
	var blob bytes.Buffer
	blob.WriteString("\xff Go buildinf:")
	blob.Write([]byte{8, 2})
	blob.Write(make([]byte, 16))
	vers := "go1.26.6"
	blob.Write(binary.AppendUvarint(nil, uint64(len(vers))))
	blob.WriteString(vers)
	blob.Write(binary.AppendUvarint(nil, 0))
	blob.Write(make([]byte, 16)) // the reader needs the empty module string's address in the section
	return contractProcMachO(contractProcSect{"__DATA", "__go_buildinfo", blob.String()})
}

const (
	ctRuntimeTmp    = "/var/folders/xx/T/"
	ctRuntimeGoSvc  = "/usr/local/bin/gosvc"
	ctRuntimeDotApp = "/opt/app/App"
)

// ctRuntimeRecord runs `spectra <args>` over env's process table, with the
// Go build-info and .NET socket probes reading root/.
func ctRuntimeRecord(t *testing.T, env *contractProcEnv, c contracttest.Case, args []string) {
	t.Helper()
	root := filepath.Join(c.Dir, "root")
	tmp := ctRuntimeTmp
	if env.os == hostos.Linux {
		tmp = "/tmp"
	}
	origLookup, origProbes, origLocal := runtimeProcLookup, runtimeProbes, time.Local
	defer func() { runtimeProcLookup, runtimeProbes, time.Local = origLookup, origProbes, origLocal }()
	time.Local = time.FixedZone("TEST", contractProcTZ)
	runtimeProcLookup = func(pid int) (runtimeattach.Process, bool) {
		for _, p := range process.CollectAll(context.Background(), env.opts) {
			if p.PID == pid {
				return runtimeattach.Process{PID: p.PID, Command: p.Command, ExecutablePath: p.ExecutablePath, CommandLine: p.FullCommandLine}, true
			}
		}
		return runtimeattach.Process{}, false
	}
	runtimeProbes = func() runtimeattach.Probes {
		return runtimeattach.Probes{
			GoBinary: func(path string) bool {
				if path == "" {
					return false
				}
				_, err := buildinfo.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
				return err == nil
			},
			DotnetSocket: func(pid int) bool {
				matches, _ := filepath.Glob(filepath.Join(root, tmp, fmt.Sprintf("dotnet-diagnostic-%d-*-socket", pid)))
				return len(matches) > 0
			},
		}
	}
	restore := hostos.SetForTest(env.os)
	defer restore()
	envVars := map[string]string{"HOME": "/Users/user"}
	if env.os == hostos.Darwin {
		envVars["TMPDIR"] = ctRuntimeTmp
	}
	env.input["args"] = args
	env.input["env"] = envVars
	c.Input(t, env.input)
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
	env.rec.Save(t, c)
}

func ctRuntimeDarwin(t *testing.T, c contracttest.Case) *contractProcEnv {
	t.Helper()
	caseRoot(t, c, map[string]string{
		strings.TrimPrefix(ctRuntimeGoSvc, "/"):                                     ctRuntimeGoBinary(),
		strings.TrimPrefix(ctRuntimeTmp, "/") + "dotnet-diagnostic-790-1234-socket": "",
		strings.TrimPrefix(ctRuntimeDotApp, "/"):                                    contractProcMachO(contractProcSect{"__TEXT", "__text", "native"}),
	})
	rows := append(contractProcDarwinRows(),
		contractProcRow{760, 700, 2.0, 30000, 409000000, 501, "user", time.Hour, "/usr/bin/python3 /Users/user/tool.py", ""},
		contractProcRow{770, 700, 1.0, 60000, 409100000, 501, "user", time.Hour, "/usr/local/share/dotnet/dotnet App.dll", ""},
		contractProcRow{780, 1, 0.5, 20000, 408000000, 501, "user", 2 * time.Hour, ctRuntimeGoSvc + " serve", ""},
		contractProcRow{790, 1, 0.5, 21000, 408100000, 501, "user", 2 * time.Hour, ctRuntimeDotApp + " --listen", ""},
	)
	details := contractProcDarwinDetails()
	details["710"] = contractProcDetail{ThreadCount: 40, BSDName: "java", ExecutablePath: "/usr/bin/java"}
	details["780"] = contractProcDetail{ThreadCount: 9, BSDName: "gosvc", ExecutablePath: ctRuntimeGoSvc}
	details["790"] = contractProcDetail{ThreadCount: 7, BSDName: "App", ExecutablePath: ctRuntimeDotApp}
	return contractProcDarwinEnv(t, rows, details)
}

// TestContractRuntimeCases records `spectra runtime` (JSON and text) on the
// macOS and Linux process tables: JVM, Node, Electron, Python, .NET (by
// executable and by diagnostic socket), Go (by build info) and native
// processes, the attach verb, a missing pid, and its flag errors.
func TestContractRuntimeCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	darwin := map[string]string{
		"jvm": "710", "node": "730", "electron": "401", "python": "760", "dotnet": "770",
		"go": "780", "dotnet-socket": "790", "native": "700", "no-exe": "500",
	}
	for name, pid := range darwin {
		for _, mode := range []string{"json", "text"} {
			args := []string{"runtime", pid}
			if mode == "json" {
				args = []string{"runtime", "--json", pid}
			}
			c := contracttest.New(t, "runtime", mode+"-darwin-"+name)
			ctRuntimeRecord(t, ctRuntimeDarwin(t, c), c, args)
		}
	}
	for name, args := range map[string][]string{
		"text-darwin-attach":  {"attach", "710"},
		"json-darwin-attach":  {"attach", "--json", "780"},
		"text-darwin-missing": {"4242"},
		"flag-none":           {},
		"flag-bad-pid":        {"notapid"},
		"flag-zero":           {"0"},
		"flag-negative":       {"--", "-5"},
		"flag-two-pids":       {"1", "2"},
		"flag-help":           {"-h"},
		"flag-unknown":        {"--nope", "1"},
		"flag-attach-only":    {"attach"},
	} {
		c := contracttest.New(t, "runtime", name)
		ctRuntimeRecord(t, ctRuntimeDarwin(t, c), c, append([]string{"runtime"}, args...))
	}
	for name, args := range map[string][]string{
		"json-linux-python": {"--json", "101"},
		"text-linux-python": {"101"},
		"json-linux-node":   {"--json", "102"},
		"text-linux-bash":   {"100"},
	} {
		c := contracttest.New(t, "runtime", name)
		ctRuntimeRecord(t, contractProcLinuxEnv(t, c), c, append([]string{"runtime"}, args...))
	}
}
