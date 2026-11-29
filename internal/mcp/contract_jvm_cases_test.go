package mcp

import (
	"context"
	"fmt"
	"strings"

	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/jvm"
	"github.com/kaeawc/spectra/internal/proc"
)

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

const ctJVMHistogram = `4012:
 num     #instances         #bytes  class name (module)
-------------------------------------------------------
   1:         51234        5123400  [B (java.base@21.0.6)
   2:         40211        1286752  java.lang.String (java.base@21.0.6)
   3:          9876         790080  java.lang.Class (java.base@21.0.6)
   4:          4200         134400  java.lang.ref.SoftReference (java.base@21.0.6)
   5:           312          9984  com.example.Cache$Entry <init>
Total         105833        7344616
`

const ctJVMNMT = `
Native Memory Tracking:

(Omitting categories weighting less than 1KB)

Total: reserved=1476395KB, committed=172179KB
       malloc: 21047KB #127651
       mmap:   reserved=1455348KB, committed=151132KB

-                 Java Heap (reserved=262144KB, committed=40960KB)
                            (mmap: reserved=262144KB, committed=40960KB)

-                     Class (reserved=1048659KB, committed=11091KB)
                            (classes #9876)

-                    Thread (reserved=25692KB, committed=1180KB)
                            (thread #25)

-                      Code (reserved=247833KB, committed=12345KB)

-                        GC (reserved=60123KB, committed=60123KB)

-                  Internal (reserved=780KB, committed=780KB)
`

func ctJVMRelease(version, vendor string) string {
	return "JAVA_VERSION=\"" + version + "\"\nJAVA_RUNTIME_VERSION=\"" + version + "+7-LTS\"\nIMPLEMENTOR=\"" + vendor + "\"\n"
}

// ctJVMDarwinFiles is the JDK the macOS fixtures run on.
func ctJVMDarwinFiles() map[string]string {
	return map[string]string{
		strings.TrimPrefix(ctJVMTemurin, "/") + "/release":  ctJVMRelease("21.0.6", "Eclipse Adoptium"),
		strings.TrimPrefix(ctJVMTemurin, "/") + "/bin/java": "#!/bin/sh\n",
	}
}

func ctJVMDarwinEnv() map[string]string {
	return map[string]string{"HOME": "/Users/user", "PATH": "/usr/bin:/bin", "JAVA_HOME": ctJVMTemurin}
}

// ctJVMDarwin is one Mac: a server JVM at 4012, a Gradle daemon at 4013
// whose jcmd command line fails, a bare JVM at 4014, and a vanished 999.
func ctJVMDarwin() ctJVMHost {
	vmMemory := ctJVMVMMemory(ctJVMExit(1, "4012:\nNative memory tracking is not enabled\n"), ctJVMOut("4012:\n"))
	answers := map[string]proc.Response{
		ctJVMKey("jps", "-l"): ctJVMOut("4012 com.example.Server\n4013 org.gradle.launcher.daemon.bootstrap.GradleDaemon\n4014\n4015 jdk.jcmd/sun.tools.jps.Jps\n"),
		ctJVMKey("ps", "-o", "pid=,lstart=", "-p", "4012,4013,4014"): ctJVMExit(1, "4012 Thu Nov 26 09:00:00 2026\n 4013 Thu Nov 26  8:15:02 2026\n"),
		ctJVMKey("ps", "-o", "pid=,lstart=", "-p", "4012"):           ctJVMOut("4012 Thu Nov 26 09:00:00 2026\n"),
		ctJVMKey("ps", "-o", "pid=,lstart=", "-p", "4014"):           ctJVMExit(1, ""),
		ctJVMKey("jcmd", "4012", "VM.version"):                       ctJVMOut("4012:\nOpenJDK 64-Bit Server VM version 21.0.6+7-LTS\nJDK 21.0.6\n"),
		ctJVMKey("jcmd", "4012", "VM.system_properties"):             ctJVMOut(ctJVMServerProps),
		ctJVMKey("jcmd", "4012", "VM.command_line"):                  ctJVMOut(ctJVMServerCmdline),
		ctJVMKey("jcmd", "4012", "Thread.print"):                     ctJVMOut(ctJVMServerDump),
		ctJVMKey("jcmd", "4012", "GC.class_histogram"):               ctJVMOut(ctJVMHistogram),
		ctJVMKey("jstat", "-gc", "4012"):                             ctJVMOut(ctJVMGC),
		ctJVMKey("jstat", "-class", "4012"):                          ctJVMOut(ctJVMClass),
		ctJVMKey("ps", "-o", "pid=,lstart=", "-p", "4013"):           ctJVMOut("4013 Thu Nov 26  8:15:02 2026\n"),
		ctJVMKey("jcmd", "4013", "VM.version"):                       ctJVMOut("4013:\nJDK 17.0.10\n"),
		ctJVMKey("jcmd", "4013", "VM.system_properties"):             ctJVMOut(ctJVMGradleProps),
		ctJVMKey("jcmd", "4013", "VM.command_line"):                  ctJVMExit(1, "4013:\ncom.sun.tools.attach.AttachNotSupportedException: Unable to open socket file\n"),
		ctJVMKey("jcmd", "4013", "Thread.print"):                     ctJVMOut("4013:\n\"Daemon worker\" #21 prio=5 os_prio=31 tid=0x1 nid=0x5303 runnable\n   java.lang.Thread.State: RUNNABLE\n\tat org.gradle.internal.Worker.run(Worker.java:1)\n"),
		ctJVMKey("jstat", "-gc", "4013"):                             ctJVMExit(1, "4013 not found\n"),
		ctJVMKey("jstat", "-class", "4013"):                          ctJVMOut("Loaded Bytes\n1 2 3\n"),
		ctJVMKey("jcmd", "4014", "VM.version"):                       ctJVMOut("4014:\n"),
		ctJVMKey("jcmd", "4014", "VM.system_properties"):             ctJVMOut("4014:\nignored.key=1\n"),
		ctJVMKey("jcmd", "4014", "VM.command_line"):                  ctJVMOut("4014:\nVM Arguments:\njava_command: <unknown>\n"),
		ctJVMKey("jcmd", "4014", "Thread.print"):                     ctJVMExit(1, ""),
		ctJVMKey("jcmd", "4014", "GC.class_histogram"):               ctJVMExit(1, ""),
		ctJVMKey("jstat", "-gc", "4014"):                             ctJVMOut("S0C\n"),
		ctJVMKey("jstat", "-class", "4014"):                          ctJVMNotFound("jstat"),
		ctJVMKey("jcmd", "4015", "Thread.print"):                     ctJVMNotFound("jcmd"),
		ctJVMKey("jstat", "-gc", "4015"):                             ctJVMNotFound("jstat"),
		ctJVMKey("jcmd", "999", "VM.version"):                        ctJVMExit(1, "999:\nNo such process\n"),
		ctJVMKey("jcmd", "999", "Thread.print"):                      ctJVMExit(1, "999:\nNo such process\n"),
		ctJVMKey("jcmd", "999", "GC.class_histogram"):                ctJVMExit(1, "999:\nNo such process\n"),
	}
	for k, v := range vmMemory {
		answers[k] = v
	}
	for _, section := range [][]string{{"GC.heap_info"}, {"VM.metaspace"}, {"VM.native_memory", "summary"}, {"VM.classloader_stats"}, {"Compiler.codecache"}, {"Compiler.CodeHeap_Analytics"}} {
		answers[ctJVMKey("jcmd", append([]string{"4013"}, section...)...)] = ctJVMExit(1, "4013:\ncom.sun.tools.attach.AttachNotSupportedException: Unable to open socket file\n")
	}
	return ctJVMHost{os: hostos.Darwin, env: ctJVMDarwinEnv(), files: ctJVMDarwinFiles(), answers: answers}
}

const ctJVMLinuxJDK = "/usr/lib/jvm/java-21-openjdk-amd64"

// ctJVMLinux is one Linux box: an app jar at 777 and a Kotlin daemon at 778.
func ctJVMLinux() ctJVMHost {
	props := func(pid, home, version string) string {
		return pid + ":\njava.home=" + home + "\njava.vendor=Ubuntu\njava.version=" + version + "\nos.name=Linux\nuser.dir=/opt/app\n"
	}
	return ctJVMHost{
		os:  hostos.Linux,
		env: map[string]string{"HOME": "/home/user", "PATH": "/usr/bin"},
		files: map[string]string{
			strings.TrimPrefix(ctJVMLinuxJDK, "/") + "/release":  ctJVMRelease("21.0.5", "Ubuntu"),
			strings.TrimPrefix(ctJVMLinuxJDK, "/") + "/bin/java": "#!/bin/sh\n",
		},
		answers: map[string]proc.Response{
			ctJVMKey("jps", "-l"): ctJVMOut("777 app.jar\n778 org.jetbrains.kotlin.daemon.KotlinCompileDaemon\n"),
			ctJVMKey("ps", "-o", "pid=,lstart=", "-p", "777,778"): ctJVMOut("  777 Thu Nov 26 09:30:00 2026\n  778 Thu Nov 26 09:31:00 2026\n"),
			ctJVMKey("ps", "-o", "pid=,lstart=", "-p", "777"):     ctJVMOut("  777 Thu Nov 26 09:30:00 2026\n"),
			ctJVMKey("jcmd", "777", "VM.version"):                 ctJVMOut("777:\nJDK 21.0.5\n"),
			ctJVMKey("jcmd", "777", "VM.system_properties"):       ctJVMOut(props("777", ctJVMLinuxJDK, "21.0.5")),
			ctJVMKey("jcmd", "777", "VM.command_line"):            ctJVMOut("777:\nVM Arguments:\njvm_args: -Xmx512m\njava_command: app.jar --serve\n"),
			ctJVMKey("jcmd", "777", "Thread.print"):               ctJVMOut("777:\n\"main\" #1 prio=5 os_prio=0 cpu=1.00ms elapsed=9.00s tid=0x1 nid=0x309 runnable\n   java.lang.Thread.State: RUNNABLE\n\tat org.example.App.main(App.java:3)\n"),
			ctJVMKey("jstat", "-gc", "777"):                       ctJVMOut(ctJVMGC),
			ctJVMKey("jstat", "-class", "777"):                    ctJVMOut(ctJVMClass),
			ctJVMKey("ps", "-o", "pid=,lstart=", "-p", "778"):     ctJVMOut("  778 Thu Nov 26 09:31:00 2026\n"),
			ctJVMKey("jcmd", "778", "VM.version"):                 ctJVMOut("778:\nJDK 17.0.13\n"),
			ctJVMKey("jstat", "-gc", "778"):                       ctJVMExit(1, "778 not found\n"),
			ctJVMKey("jstat", "-class", "778"):                    ctJVMExit(1, "778 not found\n"),
			ctJVMKey("jcmd", "778", "VM.system_properties"):       ctJVMOut(props("778", "/opt/kotlin-jdk", "17.0.13")),
			ctJVMKey("jcmd", "778", "VM.command_line"):            ctJVMOut("778:\nVM Arguments:\njava_command: org.jetbrains.kotlin.daemon.KotlinCompileDaemon\n"),
			ctJVMKey("jcmd", "778", "Thread.print"):               ctJVMOut("778:\n"),
		},
	}
}

// ctJVMVMMemory is the diagnostic sections of 4012.
func ctJVMVMMemory(nmt, codeHeap proc.Response) map[string]proc.Response {
	return map[string]proc.Response{
		ctJVMKey("jcmd", "4012", "GC.heap_info"):                ctJVMOut("4012:\n garbage-first heap   total 262144K, used 30544K [0x0000000780000000, 0x0000000800000000)\n  region size 1024K, 12 young (12288K), 0 survivors (0K)\n Metaspace       used 55523K, committed 56256K, reserved 1114112K\n\n"),
		ctJVMKey("jcmd", "4012", "VM.metaspace"):                ctJVMOut("4012:\n\nTotal Usage - 812 loaders, 9876 classes:\n       Both:   54.22 MB capacity,    54.94 MB ( >99%) committed,    54.22 MB ( 99%) used\n"),
		ctJVMKey("jcmd", "4012", "VM.native_memory", "summary"): nmt,
		ctJVMKey("jcmd", "4012", "VM.classloader_stats"):        ctJVMOut("4012:\nClassLoader         Parent              CLD*               Classes   ChunkSz   BlockSz  Type\nTotal = 812                                                9876  58720256  57671680  \n"),
		ctJVMKey("jcmd", "4012", "Compiler.codecache"):          ctJVMOut("4012:\nCodeCache: size=245760Kb, used=12000Kb, max_used=13000Kb, free=233760Kb\n total_blobs=1000, nmethods=800, adapters=100, full_count=0\n"),
		ctJVMKey("jcmd", "4012", "Compiler.CodeHeap_Analytics"): codeHeap,
	}
}

func ctJVMMerge(h ctJVMHost, over map[string]proc.Response) ctJVMHost {
	merged := map[string]proc.Response{}
	for k, v := range h.answers {
		merged[k] = v
	}
	for k, v := range over {
		merged[k] = v
	}
	h.answers = merged
	return h
}

func ctJVMGCRow(ou, mu string, fgc int, gct string) proc.Response {
	return ctJVMOut(fmt.Sprintf("S0C S1C S0U S1U EC EU OC OU MC MU CCSC CCSU YGC YGCT FGC FGCT GCT\n0.0 0.0 0.0 0.0 49152.0 12288.0 212992.0 %s 56256.0 %s 7104.0 6748.9 11 0.042 %d 0.500 %s\n", ou, mu, fgc, gct))
}

func init() {
	ctJVMAddRead()
	ctJVMAddDiagnostics()
	ctJVMAddAgent()
	ctJVMAddArtifacts()
	ctJVMAddValidation()
}

// ctJVMAddRead covers list, inspect, thread_dump and heap_histogram.
func ctJVMAddRead() {
	ctJVMAdd("list-darwin", ctJVMDarwin(), ctJVMCalls(
		`{}`,
		`{"operation":"list"}`,
		`{"operation":"list","include_raw":true}`,
		`{"operation":"inspect","pid":4012}`,
		`{"operation":"inspect","pid":4012,"include_raw":true}`,
		`{"operation":"inspect","pid":4013,"include_raw":true}`,
		`{"Operation":"inspect","PID":4014,"include_raw":true,"unknown":[1,2]}`,
		`{"operation":"inspect","pid":999}`,
		`{"operation":"inspect"}`,
		`{"operation":"inspect","pid":null}`,
	)...)
	ctJVMAdd("list-linux", ctJVMLinux(), ctJVMCalls(
		`{"operation":"list","include_raw":true}`,
		`{"operation":"inspect","pid":777,"include_raw":true}`,
		`{"operation":"inspect","pid":778}`,
	)...)
	none := ctJVMDarwin()
	none.answers = map[string]proc.Response{ctJVMKey("jps", "-l"): ctJVMOut("4015 jdk.jcmd/sun.tools.jps.Jps\n")}
	ctJVMAdd("list-none", none, ctJVMCalls(`{"operation":"list"}`, `{"operation":"list","include_raw":true}`)...)
	noJPS := ctJVMDarwin()
	noJPS.answers = map[string]proc.Response{ctJVMKey("jps", "-l"): ctJVMNotFound("jps")}
	ctJVMAdd("list-no-jps", noJPS, ctJVMCalls(`{"operation":"list","include_raw":true}`)...)
	ctJVMAdd("thread-dump", ctJVMDarwin(), ctJVMCalls(
		`{"operation":"thread_dump","pid":4012}`,
		`{"operation":"thread_dump","pid":4013,"include_raw":true}`,
		`{"operation":"thread_dump","pid":4014}`,
		`{"operation":"thread_dump","pid":4015}`,
		`{"operation":"thread_dump","pid":999}`,
		`{"operation":"thread_dump"}`,
		`{"operation":"heap_histogram","pid":4012}`,
		`{"operation":"heap_histogram","pid":4014}`,
		`{"operation":"heap_histogram","pid":999}`,
		`{"operation":"heap_histogram"}`,
	)...)
}

// ctJVMAddDiagnostics covers gc_stats, vm_memory and explain.
func ctJVMAddDiagnostics() {
	nmtOn := ctJVMMerge(ctJVMDarwin(), ctJVMVMMemory(ctJVMOut("4012:\n"+ctJVMNMT), ctJVMOut("4012:\nCodeHeap committed size 4096K\n\n\n")))
	ctJVMAdd("gc-stats", ctJVMDarwin(), ctJVMCalls(
		`{"operation":"gc_stats","pid":4012}`,
		`{"operation":"gc_stats","pid":4013}`,
		`{"operation":"gc_stats","pid":4014}`,
		`{"operation":"gc_stats","pid":4015}`,
		`{"operation":"gc_stats"}`,
	)...)
	ctJVMAdd("vm-memory", ctJVMDarwin(), ctJVMCalls(
		`{"operation":"vm_memory","pid":4012}`,
		`{"operation":"vm_memory","pid":4013}`,
		`{"operation":"vm_memory"}`,
	)...)
	ctJVMAdd("vm-memory-nmt-on", nmtOn, ctJVMCalls(`{"operation":"vm_memory","pid":4012}`)...)

	explain := ctJVMExplainHost()
	ctJVMAdd("explain", explain, ctJVMCalls(
		`{"operation":"explain","pid":4012}`,
		`{"operation":"explain","pid":4012,"samples":1,"interval_millis":5}`,
		`{"operation":"explain","pid":999}`,
		`{"operation":"explain"}`,
	)...)
	trend := ctJVMExplainHost()
	trend.seq = map[string][]proc.Response{ctJVMKey("jstat", "-gc", "4012"): {
		ctJVMGCRow("1000.0", "50000.0", 2, "1.0"), ctJVMGCRow("1000.0", "50000.0", 2, "1.0"),
		ctJVMExit(1, "4012 not found\n"), ctJVMGCRow("25000.0", "52000.0", 4, "2.25"),
	}}
	ctJVMAdd("explain-trend", trend, ctJVMCalls(`{"operation":"explain","pid":4012,"samples":4,"interval_millis":1}`)...)
}

// ctJVMExplainHost is 4012 for explain: inspectable, with each diagnostic
// section, the class histogram and jstat answers; ps fails so no static
// facts are cached across cases.
func ctJVMExplainHost() ctJVMHost {
	a := ctJVMVMMemory(ctJVMOut("4012:\nNative memory tracking is not enabled\n"), ctJVMOut(""))
	delete(a, ctJVMKey("jcmd", "4012", "Compiler.CodeHeap_Analytics"))
	for k, v := range map[string]proc.Response{
		ctJVMKey("jcmd", "4012", "VM.version"):             ctJVMOut("4012:\nOpenJDK 64-Bit Server VM version 21.0.6+7-LTS\nJDK 21.0.6\n"),
		ctJVMKey("ps", "-o", "pid=,lstart=", "-p", "4012"): ctJVMExit(1, ""),
		ctJVMKey("jcmd", "4012", "VM.system_properties"):   ctJVMOut(ctJVMServerProps),
		ctJVMKey("jcmd", "4012", "VM.command_line"):        ctJVMOut("4012:\nVM Arguments:\njvm_args: -Xmx2g -XX:+UseSerialGC -XX:+HeapDumpOnOutOfMemoryError -XX:SoftRefLRUPolicyMSPerMB=250\njava_command: com.example.Server --port 8080\n"),
		ctJVMKey("jcmd", "4012", "Thread.print"):           ctJVMOut(ctJVMServerDump),
		ctJVMKey("jcmd", "4012", "GC.class_histogram"):     ctJVMOut(ctJVMHistogram),
		ctJVMKey("jstat", "-gc", "4012"):                   ctJVMOut("S0C S1C S0U S1U EC EU OC OU MC MU CCSC CCSU YGC YGCT FGC FGCT GCT\n0.0 0.0 0.0 0.0 49152.0 12288.0 212992.0 200000.5 56256.0 55523.7 7104.0 6748.9 11 0.042 6 1.500 1.542\n"),
		ctJVMKey("jstat", "-class", "4012"):                ctJVMOut(ctJVMClass),
		ctJVMKey("jcmd", "999", "VM.version"):              ctJVMExit(1, "999:\nNo such process\n"),
	} {
		a[k] = v
	}
	return ctJVMHost{os: hostos.Darwin, env: ctJVMDarwinEnv(), files: ctJVMDarwinFiles(), answers: a}
}

const (
	ctJVMAgentProps = "4012:\njava.home=" + ctJVMTemurin + "\nspectra.agent.port=41234\nspectra.agent.token=t0ken-fixture\n"
	ctJVMUnixProps  = "4016:\nspectra.agent.socket=/var/folders/xx/T/spectra-agent-4016.sock\nspectra.agent.token=t0ken-fixture\n"
	ctJVMAgentBase  = "http://127.0.0.1:41234"
)

const ctJVMMBeans = `{"mbeans":[
{"name":"java.lang:type=Memory","class":"sun.management.MemoryImpl","attributes":[{"name":"Verbose","type":"boolean","readable":true,"writable":true},{"name":"HeapMemoryUsage","type":"javax.management.openmbean.CompositeData","readable":true,"writable":false}],"operations":[{"name":"gc","return_type":"void","impact":1}]},
{"name":"com.example:type=Cache,name=sessions","class":"com.example.CacheMBean","attributes":[{"name":"Size","type":"int","readable":true,"writable":false}],"operations":[{"name":"clear","return_type":"void","impact":1},{"name":"find","return_type":"java.lang.String","impact":0,"parameters":[{"name":"key","type":"java.lang.String"}]}]},
{"name":"java.lang:type=Threading","class":"sun.management.ThreadImpl","attributes":[{"name":"ThreadCount","type":"int","readable":true,"writable":false}]},
{"name":"JMImplementation:type=MBeanServerDelegate"}
]}`

const ctJVMProbes = `{"runtime":{"available_processors":10,"free_memory":201326592,"total_memory":268435456,"max_memory":2147483648},"threads":{"live":25},
"counters":[{"name":"heap","mbean":"java.lang:type=Memory","attribute":"HeapMemoryUsage","type":"javax.management.openmbean.CompositeDataSupport","value":{"used":67108864,"max":2147483648}},
{"name":"threads","mbean":"java.lang:type=Threading","attribute":"ThreadCount","type":"java.lang.Integer","value":25},
{"name":"a-very-long-counter-name","mbean":"x:type=Y","attribute":"Z","error":"javax.management.InstanceNotFoundException: x:type=Y"}],
"workflows":[{"name":"memory","counters":[{"name":"heap","mbean":"java.lang:type=Memory","attribute":"HeapMemoryUsage","value":0.25},{"name":"old","mbean":"java.lang:type=MemoryPool,name=G1 Old Gen","attribute":"Usage","error":"not found"}]},{"name":"empty"}]}`

func ctJVMAgentQuery(name, attr string) string {
	return "GET " + ctJVMAgentBase + "/mbean-attribute?name=" + name + "&attribute=" + attr
}

// ctJVMAgentHost is 4012 with the agent attached over HTTP, 4016 over its
// Unix socket, 4013 without it, 4014 gone, 4017 refusing connections, and
// 4018 attached by the second status read (after an auto-attach).
func ctJVMAgentHost(agent map[string]ctJVMAgentAnswer) ctJVMHost {
	java := func(pid string) string {
		return ctJVMKey("java", "--add-modules", "jdk.attach", "-cp", "agent/spectra-agent.jar", "com.spectra.agent.AttachMain", pid, "agent/spectra-agent.jar")
	}
	h := ctJVMHost{
		os:  hostos.Darwin,
		env: map[string]string{"HOME": "/Users/user", "PATH": "/usr/bin:/bin"},
		answers: map[string]proc.Response{
			ctJVMKey("jcmd", "4012", "VM.system_properties"): ctJVMOut(ctJVMAgentProps),
			ctJVMKey("jcmd", "4013", "VM.system_properties"): ctJVMOut("4013:\njava.home=" + ctJVMTemurin + "\n"),
			ctJVMKey("jcmd", "4014", "VM.system_properties"): ctJVMExit(1, "4014:\nNo such process\n"),
			ctJVMKey("jcmd", "4016", "VM.system_properties"): ctJVMOut(ctJVMUnixProps),
			ctJVMKey("jcmd", "4017", "VM.system_properties"): ctJVMOut("4017:\nspectra.agent.port=41299\nspectra.agent.token=t0ken-fixture\n"),
			ctJVMKey("jcmd", "4019", "VM.system_properties"): ctJVMOut("4019:\njava.home=" + ctJVMTemurin + "\n"),
			ctJVMKey("jcmd", "4020", "VM.system_properties"): ctJVMOut("4020:\nspectra.agent.port=0\nspectra.agent.token=t\n"),
			java("4012"): ctJVMOut(""),
			java("4013"): ctJVMExit(1, ""),
			java("4014"): ctJVMExit(1, ""),
			java("4015"): ctJVMNotFound("java"),
			java("4019"): ctJVMOut(""),
			java("4020"): ctJVMOut(""),
		},
		seq: map[string][]proc.Response{ctJVMKey("jcmd", "4018", "VM.system_properties"): {
			ctJVMOut("4018:\njava.home=" + ctJVMTemurin + "\n"),
			ctJVMOut("4018:\nspectra.agent.port=41234\nspectra.agent.token=t0ken-fixture\n"),
		}},
		files: map[string]string{"agent/spectra-agent.jar": "PK\x05\x06 fixture jar", "lib/agent.jar": "PK fixture"},
		chdir: true,
		agent: agent,
	}
	h.answers[java("4018")] = ctJVMOut("")
	h.answers[ctJVMKey("java", "--add-modules", "jdk.attach", "-cp", "lib/agent.jar", "com.spectra.agent.AttachMain", "4019", "lib/agent.jar")] = ctJVMOut("")
	return h
}

// ctJVMAddAgent covers attach, mbeans, mbean_read, mbean_invoke and probe.
func ctJVMAddAgent() {
	good := ctJVMAgentHost(map[string]ctJVMAgentAnswer{
		"GET " + ctJVMAgentBase + "/mbeans":                                                   {status: 200, body: ctJVMMBeans},
		"GET http://spectra-agent/mbeans":                                                     {status: 200, body: `{"mbeans":null}`},
		"GET http://127.0.0.1:41299/mbeans":                                                   {err: "dial tcp 127.0.0.1:41299: connect: connection refused"},
		"GET " + ctJVMAgentBase + "/probes":                                                   {status: 200, body: ctJVMProbes},
		"GET http://spectra-agent/probes":                                                     {status: 200, body: `{"runtime":{"available_processors":1},"threads":{}}`},
		ctJVMAgentQuery("java.lang%3Atype%3DThreading", "ThreadCount"):                        {status: 200, body: `{"mbean":"java.lang:type=Threading","attribute":"ThreadCount","type":"java.lang.Integer","value":25}`},
		ctJVMAgentQuery("java.lang%3Atype%3DMemory", "HeapMemoryUsage"):                       {status: 200, body: `{"mbean":"java.lang:type=Memory","attribute":"HeapMemoryUsage","type":"javax.management.openmbean.CompositeDataSupport","value":{"used":31277056,"max":2147483648,"committed":268435456,"init":268435456,"note":"a&b <c>"}}`},
		ctJVMAgentQuery("com.example%3Atype%3DCache%2Cname%3D%22a%20b%22", "Missing%20Attr"):  {status: 200, body: `{"mbean":"com.example:type=Cache,name=\"a b\"","attribute":"Missing Attr","error":"javax.management.AttributeNotFoundException: No such attribute: Missing Attr"}`},
		ctJVMAgentQuery("java.lang%3Atype%3DBogus", "X"):                                      {status: 404, body: "{\"error\":\"not found\"}"},
		"POST " + ctJVMAgentBase + "/mbean-operation":                                         {status: 200, body: `{"mbean":"java.lang:type=Memory","operation":"gc","type":"void"}`},
		"POST http://spectra-agent/mbean-operation":                                           {status: 200, body: `{"mbean":"com.example:type=Cache","operation":"size","type":"java.lang.Long","value":1234567}`},
		"GET http://spectra-agent/mbean-attribute?name=java.lang%3Atype%3DMemory&attribute=X": {status: 401, body: " {\"error\":\"unauthorized\"} \n"},
	})
	ctJVMAdd("agent-http", good, ctJVMCalls(
		`{"operation":"mbeans","pid":4012}`,
		`{"operation":"mbeans","pid":4012,"include_raw":true}`,
		`{"operation":"mbean_read","pid":4012,"mbean_name":"java.lang:type=Threading","attribute":"ThreadCount"}`,
		`{"operation":"mbean_read","pid":4012,"mbean_name":"java.lang:type=Memory","attribute":"HeapMemoryUsage","include_raw":true}`,
		`{"operation":"mbean_read","pid":4012,"mbean_name":"com.example:type=Cache,name=\"a b\"","attribute":"Missing Attr"}`,
		`{"operation":"mbean_read","pid":4012,"mbean_name":"java.lang:type=Bogus","attribute":"X"}`,
		`{"operation":"mbean_invoke","pid":4012,"mbean_name":"java.lang:type=Memory","mbean_operation":"gc"}`,
		`{"operation":"probe","pid":4012}`,
		`{"operation":"probe","pid":4012,"include_raw":true}`,
	)...)
	ctJVMAdd("agent-unix", good, ctJVMCalls(
		`{"operation":"mbeans","pid":4016,"include_raw":true}`,
		`{"operation":"mbean_invoke","pid":4016,"mbean_name":"com.example:type=Cache","mbean_operation":"size"}`,
		`{"operation":"mbean_read","pid":4016,"mbean_name":"java.lang:type=Memory","attribute":"X"}`,
		`{"operation":"probe","pid":4016}`,
	)...)
	ctJVMAdd("agent-upstream-errors", good, ctJVMCalls(
		`{"operation":"mbeans","pid":4017}`,
		`{"operation":"mbean_read","pid":4012,"mbean_name":"java.lang:type=Memory","attribute":"Nope"}`,
		`{"operation":"mbeans","pid":4014}`,
	)...)
	broken := ctJVMAgentHost(map[string]ctJVMAgentAnswer{
		"GET " + ctJVMAgentBase + "/mbeans":                     {status: 200, body: "<html>not the agent</html>"},
		"GET " + ctJVMAgentBase + "/probes":                     {status: 500, body: ""},
		"POST " + ctJVMAgentBase + "/mbean-operation":           {status: 405, body: " {\"error\":\"method not allowed\"} \n"},
		ctJVMAgentQuery("java.lang%3Atype%3DMemory", "Verbose"): {status: 200, body: `{"mbean":"java.lang:type=Memory","attribute":"Verbose","type":"java.lang.Boolean","value":"yes"}`},
	})
	ctJVMAdd("agent-bad-answers", broken, ctJVMCalls(
		`{"operation":"mbeans","pid":4012}`,
		`{"operation":"probe","pid":4012}`,
		`{"operation":"mbean_invoke","pid":4012,"mbean_name":"java.lang:type=Memory","mbean_operation":"gc"}`,
		`{"operation":"mbean_read","pid":4012,"mbean_name":"java.lang:type=Memory","attribute":"Verbose"}`,
	)...)
	ctJVMAdd("agent-not-attached", good, ctJVMCalls(
		`{"operation":"mbeans","pid":4013,"auto_attach":false}`,
		`{"operation":"mbean_read","pid":4013,"mbean_name":"java.lang:type=Memory","attribute":"Verbose","auto_attach":false}`,
		`{"operation":"mbean_invoke","pid":4013,"mbean_name":"java.lang:type=Memory","mbean_operation":"gc","auto_attach":false}`,
		`{"operation":"probe","pid":4013,"auto_attach":false}`,
		`{"operation":"mbeans","pid":4013}`,
		`{"operation":"probe","pid":4013,"auto_attach":true,"agent":"agent/spectra-agent.jar"}`,
		`{"operation":"mbeans","pid":4019,"auto_attach":null,"agent":"lib/agent.jar"}`,
		`{"operation":"probe","pid":4020,"agent":"agent/spectra-agent.jar"}`,
		`{"operation":"mbeans","pid":4014,"auto_attach":false}`,
	)...)
	ctJVMAdd("agent-auto-attach", good, ctJVMCalls(
		`{"operation":"mbeans","pid":4018,"agent":"agent/spectra-agent.jar"}`,
		`{"operation":"probe","pid":4012,"auto_attach":false}`,
	)...)
	withEnv := ctJVMAgentHost(map[string]ctJVMAgentAnswer{})
	withEnv.env = map[string]string{"HOME": "/Users/user", "SPECTRA_AGENT_JAR": "lib/agent.jar"}
	withEnv.answers[ctJVMKey("java", "--add-modules", "jdk.attach", "-cp", "lib/agent.jar", "com.spectra.agent.AttachMain", "4012", "lib/agent.jar")] = ctJVMOut("")
	ctJVMAdd("attach", good, ctJVMCalls(
		`{"operation":"attach","pid":4012}`,
		`{"operation":"attach","pid":4012,"agent":"agent/spectra-agent.jar"}`,
		`{"operation":"attach","pid":4013}`,
		`{"operation":"attach","pid":4015}`,
		`{"operation":"attach","pid":4020}`,
		`{"operation":"attach","pid":4012,"agent":"nope.jar"}`,
		`{"operation":"attach"}`,
	)...)
	ctJVMAdd("attach-env-jar", withEnv, ctJVMCalls(`{"operation":"attach","pid":4012}`)...)
	missing := ctJVMAgentHost(nil)
	missing.agent = nil
	missing.answers = map[string]proc.Response{ctJVMKey("jcmd", "4012", "VM.system_properties"): ctJVMOut(ctJVMAgentProps)}
	missing.files = map[string]string{"keep.txt": "no jar here\n"}
	ctJVMAdd("attach-no-jar", missing, ctJVMCalls(`{"operation":"attach","pid":4012}`)...)
}

// ctJVMAddValidation covers argument errors and the job_start validator.
func ctJVMAddValidation() {
	quiet := ctJVMHost{os: hostos.Linux}
	ctJVMAdd("args-errors", quiet, ctJVMCalls(
		`{"operation":"bogus"}`,
		`{"operation":"Bogus<&> "}`,
		`[1]`,
		`"x"`,
		`7`,
		`{"pid":"4012"}`,
		`{"pid":1.5}`,
		`{"include_raw":"yes"}`,
		`{"auto_attach":"no"}`,
		`{"samples":true,"pid":"x"}`,
		`{"operation":5}`,
		`{"confirm_sensitive":1}`,
		`{"operation":"explain"}`,
		`{"operation":"gc_stats"}`,
		`{"operation":"vm_memory"}`,
		`{"operation":"thread_dump"}`,
		`{"operation":"heap_histogram"}`,
		`{"operation":"attach"}`,
		`{"operation":"mbeans"}`,
		`{"operation":"probe"}`,
		`{"operation":"mbean_read"}`,
		`{"operation":"mbean_read","pid":1}`,
		`{"operation":"mbean_read","pid":1,"mbean_name":"a"}`,
		`{"operation":"mbean_read","pid":1,"attribute":"b"}`,
		`{"operation":"mbean_invoke"}`,
		`{"operation":"mbean_invoke","pid":1,"mbean_name":"a"}`,
		`{"operation":"mbean_invoke","pid":1,"mbean_operation":"op"}`,
		`{"operation":"heap_dump"}`,
		`{"operation":"heap_dump","pid":20}`,
		`{"operation":"heap_dump","confirm_sensitive":true}`,
		`{"operation":"heap_leak_suspects"}`,
		`{"operation":"heap_leak_suspects","confirm_sensitive":true}`,
		`{"operation":"heap_leak_suspects","confirm_sensitive":true,"dest":"relative.hprof"}`,
		`{"operation":"heap_leak_suspects","confirm_sensitive":true,"dest":"/tmp/not-a-dump.txt"}`,
		`{"operation":"heap_leak_suspects","confirm_sensitive":true,"dest":"/nonexistent-spectra-contract/x.hprof"}`,
		`{"operation":"heap_leak_suspects","confirm_sensitive":true,"dest":"/nonexistent-spectra-contract/X.HPROF"}`,
		`{"operation":"flamegraph","pid":20,"confirm_sensitive":true,"asprof_path":"/bin/sh"}`,
		`{"operation":"flamegraph","pid":20}`,
		`{"operation":"flamegraph","confirm_sensitive":true}`,
		`{"operation":"flamegraph","pid":20,"confirm_sensitive":true,"duration_seconds":-1}`,
		`{"operation":"flamegraph","pid":20,"confirm_sensitive":true,"duration_seconds":61}`,
		`{"operation":"flamegraph","pid":20,"confirm_sensitive":true,"event":"x;rm"}`,
		`{"operation":"flamegraph","pid":20,"confirm_sensitive":true,"dest":"/tmp/out.exe"}`,
		`{"operation":"flamegraph","pid":20,"confirm_sensitive":true,"dest":"/tmp/OUT.HTML","event":"nope"}`,
	)...)
	// Slow operations answer their argument errors at job_start, and only
	// flamegraph is wrapped; the one valid job blocks until the server stops.
	block := ctJVMHost{os: hostos.Linux, flame: func(ctx context.Context, _ int, _ jvm.FlamegraphOptions) error {
		<-ctx.Done()
		return ctx.Err()
	}}
	ctJVMAdd("job-start", block, []string{
		ctMCPCall(1, "job_start", `{"tool":"jvm","arguments":{"operation":"list"}}`),
		ctMCPCall(2, "job_start", `{"tool":"jvm"}`),
		ctMCPCall(3, "job_start", `{"tool":"jvm","arguments":{"operation":"flamegraph","pid":1}}`),
		ctMCPCall(4, "job_start", `{"tool":"jvm","arguments":{"operation":"flamegraph","confirm_sensitive":true}}`),
		ctMCPCall(5, "job_start", `{"tool":"jvm","arguments":{"operation":"flamegraph","pid":1,"confirm_sensitive":true,"duration_seconds":600}}`),
		ctMCPCall(6, "job_start", `{"tool":"jvm","arguments":{"operation":"flamegraph","pid":1,"confirm_sensitive":true,"event":"x;rm"}}`),
		ctMCPCall(7, "job_start", `{"tool":"jvm","arguments":{"operation":"flamegraph","pid":1,"confirm_sensitive":true,"dest":"/tmp/x.exe"}}`),
		ctMCPCall(8, "job_start", `{"tool":"jvm","arguments":{"operation":"flamegraph","pid":1,"confirm_sensitive":true,"asprof_path":"/bin/sh"}}`),
		ctMCPCall(9, "job_start", `{"tool":"jvm","arguments":{"operation":"flamegraph","pid":"x"}}`),
		ctMCPCall(10, "job_start", `{"tool":"jvm","arguments":{"operation":"flamegraph","pid":4012,"confirm_sensitive":true,"duration_seconds":5,"event":"wall"}}`),
	}...)
}
