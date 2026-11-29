package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/artifact"
	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/jvm"
	"github.com/kaeawc/spectra/internal/proc"
)

// The recorders for the rest of `spectra jvm` (#866): gc-stats, vm-memory,
// jmx, explain, jfr, heap-dump, flamegraph, attach and the agent's mbeans,
// mbean-read, mbean-invoke and probe. Each case runs in its root/ (the
// working directory, so relative paths resolve there) on recorded jcmd,
// jstat, jfr, asprof, java and ps answers; the agent's HTTP answers replay
// through a round tripper and are written to agent.json, every directory and
// manifest write to mutations.json. Replayed by crates/cli/tests/contract.rs.

// ctJVMRestAgentAnswer is one recorded agent answer: a status and body, or
// the round tripper's error.
type ctJVMRestAgentAnswer struct {
	status int
	body   string
	err    string
}

// ctJVMRestHost is one recorded machine for the rest of `spectra jvm`.
type ctJVMRestHost struct {
	os      hostos.Kind
	env     map[string]string
	files   map[string]string // under root/, the working directory
	answers map[string]proc.Response
	seq     map[string][]proc.Response // answered in order, the last one repeated
	agent   map[string]ctJVMRestAgentAnswer
	// realMkdir makes directories for real (still logged) instead of only logging them, for
	// hosts whose HOME sits under a non-directory so nothing is ever created.
	realMkdir bool
}

// ctJVMRestMutation is one directory or manifest write, in mutations.json.
type ctJVMRestMutation struct {
	Op   string `json:"op"`
	Path string `json:"path"`
	Mode string `json:"mode"`
	Data string `json:"data,omitempty"`
}

// ctJVMRestExchange is one agent request and its answer, in agent.json.
type ctJVMRestExchange struct {
	Endpoint    string `json:"endpoint"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Token       string `json:"token"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
	Status      int    `json:"status"`
	Response    string `json:"response"`
	Error       string `json:"error"`
}

// ctJVMRestLog collects a run's writes and agent exchanges.
type ctJVMRestLog struct {
	mu        sync.Mutex
	mutations []ctJVMRestMutation
	exchanges []ctJVMRestExchange
}

func (l *ctJVMRestLog) mutate(m ctJVMRestMutation) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.mutations = append(l.mutations, m)
}

// ctJVMRestManifestFS is artifact.ManifestFS over the case: reads from what
// was written, then root/; writes logged, never made.
type ctJVMRestManifestFS struct {
	root      string
	log       *ctJVMRestLog
	written   map[string][]byte
	realMkdir bool
}

func (m *ctJVMRestManifestFS) ReadFile(name string) ([]byte, error) {
	if b, ok := m.written[name]; ok {
		return b, nil
	}
	b, err := os.ReadFile(filepath.Join(m.root, filepath.FromSlash(name))) // #nosec G304 -- fixture under contract/cases
	if errors.Is(err, fs.ErrNotExist) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return b, err
}

func (m *ctJVMRestManifestFS) MkdirAll(path string, perm os.FileMode) error {
	m.log.mutate(ctJVMRestMutation{Op: "mkdir_all", Path: path, Mode: fmt.Sprintf("%#o", uint32(perm))})
	if m.realMkdir {
		return os.MkdirAll(path, perm)
	}
	return nil
}

func (m *ctJVMRestManifestFS) WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	m.log.mutate(ctJVMRestMutation{Op: "write", Path: path, Mode: fmt.Sprintf("%#o", uint32(perm)), Data: string(data)})
	m.written[path] = append([]byte(nil), data...)
	return nil
}

// ctJVMRestRT answers agent requests from the recorded answers, logging each.
type ctJVMRestRT struct {
	endpoint string
	answers  map[string]ctJVMRestAgentAnswer
	log      *ctJVMRestLog
}

func (rt ctJVMRestRT) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
	}
	key := req.Method + " " + req.URL.String()
	a, ok := rt.answers[key]
	if !ok {
		a = ctJVMRestAgentAnswer{err: "no recorded answer for " + key}
	}
	rt.log.mu.Lock()
	rt.log.exchanges = append(rt.log.exchanges, ctJVMRestExchange{
		Endpoint: rt.endpoint, Method: req.Method, URL: req.URL.String(),
		Token: req.Header.Get("X-Spectra-Agent-Token"), ContentType: req.Header.Get("Content-Type"),
		Body: string(body), Status: a.status, Response: a.body, Error: a.err,
	})
	rt.log.mu.Unlock()
	if a.err != "" {
		return nil, errors.New(a.err)
	}
	return &http.Response{StatusCode: a.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(a.body)), Request: req}, nil
}

// ctJVMRestTransport is jvm's transportForStatus with the real HTTP and Unix
// transports over a replaying round tripper.
type ctJVMRestTransport struct {
	answers map[string]ctJVMRestAgentAnswer
	log     *ctJVMRestLog
}

func (t ctJVMRestTransport) pick(status jvm.AgentStatus) jvm.AgentTransport {
	if status.Transport == "unix" || status.Socket != "" {
		rt := ctJVMRestRT{endpoint: "unix:" + status.Socket, answers: t.answers, log: t.log}
		return jvm.UnixAgentTransport{Client: &http.Client{Transport: rt}}
	}
	rt := ctJVMRestRT{endpoint: fmt.Sprintf("tcp:127.0.0.1:%d", status.Port), answers: t.answers, log: t.log}
	return jvm.HTTPAgentTransport{Client: &http.Client{Transport: rt}}
}

func (t ctJVMRestTransport) GetJSON(status jvm.AgentStatus, path string, dest any) error {
	return t.pick(status).GetJSON(status, path, dest)
}

func (t ctJVMRestTransport) PostJSON(status jvm.AgentStatus, path string, body any, dest any) error {
	return t.pick(status).PostJSON(status, path, body, dest)
}

// ctJVMRestSeq answers the keys in seq in order (the last answer repeated)
// and everything else from the inner runner.
type ctJVMRestSeq struct {
	inner proc.Runner
	mu    sync.Mutex
	seq   map[string][]proc.Response
}

func (s *ctJVMRestSeq) Run(ctx context.Context, cmd proc.Cmd) (proc.Result, error) {
	key := ctJVMKey(cmd.Name, cmd.Args...)
	s.mu.Lock()
	queue, ok := s.seq[key]
	var resp proc.Response
	if ok && len(queue) > 0 {
		resp = queue[0]
		if len(queue) > 1 {
			s.seq[key] = queue[1:]
		}
	}
	s.mu.Unlock()
	if !ok {
		return s.inner.Run(ctx, cmd)
	}
	return resp.Result, resp.Err
}

// ctJVMRestRecord runs `spectra <args>` against h in its root/ and writes
// case kind/name with its calls, agent exchanges and writes.
func ctJVMRestRecord(t *testing.T, kind, name string, h ctJVMRestHost, args []string) {
	t.Helper()
	c := contracttest.New(t, kind, name)
	root := t.TempDir()
	if len(h.files) > 0 {
		root = caseRoot(t, c, h.files)
	}
	fake := proc.NewFake()
	for k, r := range h.answers {
		parts := strings.Split(k, "\x00")
		fake.OnExact(parts[0], parts[1:], r)
	}
	seq := map[string][]proc.Response{}
	for k, v := range h.seq {
		seq[k] = append([]proc.Response(nil), v...)
	}
	rec := &contracttest.Recorder{Inner: &ctJVMRestSeq{inner: fake, seq: seq}}
	run := ctJVMRunner(rec)
	now := contractProcTime(t)
	log := &ctJVMRestLog{}

	for _, k := range []string{"HOME", "SPECTRA_AGENT_JAR"} {
		t.Setenv(k, h.env[k])
	}
	origEnv, origAgent, origMkdir := defaultJVMReadEnv, jvmAgentClient, jvmArtifactMkdirAll
	origCache, origArtifacts, origLocal := cacheStores, artifactRecorder, time.Local
	defer func() {
		defaultJVMReadEnv, jvmAgentClient, jvmArtifactMkdirAll = origEnv, origAgent, origMkdir
		cacheStores, artifactRecorder, time.Local = origCache, origArtifacts, origLocal
	}()
	cacheStores, artifactRecorder = nil, nil
	if path, err := artifact.DefaultManifestPath(); err == nil {
		store := artifact.NewJSONStoreFS(path, &ctJVMRestManifestFS{root: root, log: log, written: map[string][]byte{}, realMkdir: h.realMkdir})
		artifactRecorder = artifact.NewManager(store, clock.NewFake(now))
	}
	time.Local = time.FixedZone("TEST", contractProcTZ)
	defaultJVMReadEnv = func() jvmReadEnv {
		return jvmReadEnv{stdout: os.Stdout, stderr: os.Stderr, run: run, now: func() time.Time { return now.In(time.Local) }}
	}
	jvmAgentClient = func(r jvm.CmdRunner) jvm.AgentClient {
		return jvm.AgentClient{StatusProvider: jvm.CmdStatusProvider{Run: r}, Transport: ctJVMRestTransport{answers: h.agent, log: log}}
	}
	jvmArtifactMkdirAll = func(path string, perm os.FileMode) error {
		log.mutate(ctJVMRestMutation{Op: "mkdir_all", Path: path, Mode: fmt.Sprintf("%#o", uint32(perm))})
		if h.realMkdir {
			return os.MkdirAll(path, perm)
		}
		return nil
	}
	restore := hostos.SetForTest(h.os)
	defer restore()
	input := map[string]any{"args": args, "os": h.os.String(), "env": h.env, "now": contractProcNow, "tz_offset": contractProcTZ}
	if h.realMkdir {
		input["real_mkdir"] = true
	}
	c.Input(t, input)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	var code int
	stdout, stderr := captureStdio(t, func() {
		if err := os.Chdir(root); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chdir(wd) }()
		code = dispatch(args)
	})
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
	rec.SaveSorted(t, c)
	for _, f := range []struct {
		name string
		v    any
	}{{"mutations.json", log.mutations}, {"agent.json", log.exchanges}} {
		b, err := json.MarshalIndent(f.v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		caseFile(t, c, f.name, append(b, '\n'))
	}
}

// ctJVMRestFlagCases are the usage and flag errors every `<sub> [--json]
// <pid>` subcommand shares.
func ctJVMRestFlagCases(sub string) map[string][]string {
	return map[string][]string{
		"flag-no-pid":   {"jvm", sub},
		"flag-two-pids": {"jvm", sub, "1", "2"},
		"flag-bad-pid":  {"jvm", sub, "12x"},
		"flag-help":     {"jvm", sub, "--help"},
		"flag-unknown":  {"jvm", sub, "--bogus", "4012"},
	}
}

func ctJVMRestRecordAll(t *testing.T, kind string, cases map[string]struct {
	h    ctJVMRestHost
	args []string
}) {
	t.Helper()
	for name, tc := range cases {
		ctJVMRestRecord(t, kind, name, tc.h, tc.args)
	}
}

type ctJVMRestCase = struct {
	h    ctJVMRestHost
	args []string
}

// ctJVMRestDarwin is one Mac with a JVM at 4012 and a JDK on PATH.
func ctJVMRestDarwin(answers map[string]proc.Response) ctJVMRestHost {
	return ctJVMRestHost{
		os:      hostos.Darwin,
		env:     map[string]string{"HOME": "/Users/user", "PATH": "/usr/bin:/bin"},
		answers: answers,
	}
}

func ctJVMRestLinux(answers map[string]proc.Response) ctJVMRestHost {
	h := ctJVMRestDarwin(answers)
	h.os = hostos.Linux
	h.env = map[string]string{"HOME": "/home/user", "PATH": "/usr/bin"}
	return h
}

// TestContractJVMGCStatsCases records `spectra jvm gc-stats`.
func TestContractJVMGCStatsCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	ok := map[string]proc.Response{ctJVMKey("jstat", "-gc", "4012"): ctJVMOut(ctJVMGC)}
	full := map[string]proc.Response{ctJVMKey("jstat", "-gc", "4012"): ctJVMOut(
		"S0C S1C S0U S1U EC EU OC OU MC MU CCSC CCSU YGC YGCT FGC FGCT GCT\n0.0 0.0 0.0 0.0 49152.5 12288.5 212992.4 30544.5 56256.0 55523.7 7104.0 6748.9 1234 12.3456 7 1.0005 13.3461\n")}
	cases := map[string]ctJVMRestCase{
		"json":            {ctJVMRestDarwin(ok), []string{"jvm", "gc-stats", "--json", "4012"}},
		"text":            {ctJVMRestDarwin(ok), []string{"jvm", "gc-stats", "4012"}},
		"text-rounding":   {ctJVMRestDarwin(full), []string{"jvm", "gc-stats", "4012"}},
		"json-rounding":   {ctJVMRestDarwin(full), []string{"jvm", "gc-stats", "-json", "4012"}},
		"linux-json":      {ctJVMRestLinux(ok), []string{"jvm", "gc-stats", "--json", "4012"}},
		"jstat-exit":      {ctJVMRestDarwin(map[string]proc.Response{ctJVMKey("jstat", "-gc", "4012"): ctJVMExit(1, "4012 not found\n")}), []string{"jvm", "gc-stats", "4012"}},
		"jstat-missing":   {ctJVMRestDarwin(map[string]proc.Response{ctJVMKey("jstat", "-gc", "4012"): ctJVMNotFound("jstat")}), []string{"jvm", "gc-stats", "--json", "4012"}},
		"jstat-truncated": {ctJVMRestDarwin(map[string]proc.Response{ctJVMKey("jstat", "-gc", "4012"): ctJVMOut("S0C\n")}), []string{"jvm", "gc-stats", "4012"}},
	}
	for name, args := range ctJVMRestFlagCases("gc-stats") {
		cases[name] = ctJVMRestCase{ctJVMRestDarwin(nil), args}
	}
	ctJVMRestRecordAll(t, "jvm-gc-stats", cases)
}

func ctJVMRestVMMemory(nmt proc.Response, codeHeap proc.Response) map[string]proc.Response {
	return map[string]proc.Response{
		ctJVMKey("jcmd", "4012", "GC.heap_info"):                ctJVMOut("4012:\n garbage-first heap   total 262144K, used 30544K [0x0000000780000000, 0x0000000800000000)\n  region size 1024K, 12 young (12288K), 0 survivors (0K)\n Metaspace       used 55523K, committed 56256K, reserved 1114112K\n\n"),
		ctJVMKey("jcmd", "4012", "VM.metaspace"):                ctJVMOut("4012:\n\nTotal Usage - 812 loaders, 9876 classes:\n       Both:   54.22 MB capacity,    54.94 MB ( >99%) committed,    54.22 MB ( 99%) used\n"),
		ctJVMKey("jcmd", "4012", "VM.native_memory", "summary"): nmt,
		ctJVMKey("jcmd", "4012", "VM.classloader_stats"):        ctJVMOut("4012:\nClassLoader         Parent              CLD*               Classes   ChunkSz   BlockSz  Type\nTotal = 812                                                9876  58720256  57671680  \n"),
		ctJVMKey("jcmd", "4012", "Compiler.codecache"):          ctJVMOut("4012:\nCodeCache: size=245760Kb, used=12000Kb, max_used=13000Kb, free=233760Kb\n total_blobs=1000, nmethods=800, adapters=100, full_count=0\n"),
		ctJVMKey("jcmd", "4012", "Compiler.CodeHeap_Analytics"): codeHeap,
	}
}

// TestContractJVMVMMemoryCases records `spectra jvm vm-memory`.
func TestContractJVMVMMemoryCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	nmtOff := ctJVMExit(1, "4012:\nNative memory tracking is not enabled\n")
	ok := ctJVMRestVMMemory(nmtOff, ctJVMOut("4012:\n"))
	gone := map[string]proc.Response{}
	for k := range ok {
		gone[k] = ctJVMExit(1, "4012:\ncom.sun.tools.attach.AttachNotSupportedException: Unable to open socket file\n")
	}
	missing := map[string]proc.Response{}
	for k := range ok {
		missing[k] = ctJVMNotFound("jcmd")
	}
	cases := map[string]ctJVMRestCase{
		"json":         {ctJVMRestDarwin(ok), []string{"jvm", "vm-memory", "--json", "4012"}},
		"text":         {ctJVMRestDarwin(ok), []string{"jvm", "vm-memory", "4012"}},
		"nmt-on-text":  {ctJVMRestDarwin(ctJVMRestVMMemory(ctJVMOut("4012:\n"+ctNMTSummary()), ctJVMOut("4012:\nCodeHeap committed size 4096K\n\n\n"))), []string{"jvm", "vm-memory", "4012"}},
		"linux-json":   {ctJVMRestLinux(ok), []string{"jvm", "vm-memory", "--json", "4012"}},
		"gone-json":    {ctJVMRestDarwin(gone), []string{"jvm", "vm-memory", "--json", "4012"}},
		"gone-text":    {ctJVMRestDarwin(gone), []string{"jvm", "vm-memory", "4012"}},
		"jcmd-missing": {ctJVMRestDarwin(missing), []string{"jvm", "vm-memory", "4012"}},
	}
	for name, args := range ctJVMRestFlagCases("vm-memory") {
		cases[name] = ctJVMRestCase{ctJVMRestDarwin(nil), args}
	}
	ctJVMRestRecordAll(t, "jvm-vm-memory", cases)
}

// ctNMTSummary is a short JDK 21 VM.native_memory summary.
func ctNMTSummary() string {
	return `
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
}

// TestContractJVMJMXCases records `spectra jvm jmx`.
func TestContractJVMJMXCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	ok := map[string]proc.Response{
		ctJVMKey("jcmd", "4012", "ManagementAgent.status"):      ctJVMOut("4012:\nAgent: enabled\n\nConnection Type: local\nConnector Address: service:jmx:rmi://127.0.0.1/stub/rO0ABXN9\n"),
		ctJVMKey("jcmd", "4012", "ManagementAgent.start_local"): ctJVMOut("4012:\nCommand executed successfully\n"),
	}
	fail := map[string]proc.Response{ctJVMKey("jcmd", "4012", "ManagementAgent.status"): ctJVMExit(1, "4012:\njava.io.IOException: No such process\n")}
	cases := map[string]ctJVMRestCase{
		"status-json":       {ctJVMRestDarwin(ok), []string{"jvm", "jmx", "status", "--json", "4012"}},
		"status-text":       {ctJVMRestDarwin(ok), []string{"jvm", "jmx", "status", "4012"}},
		"start-local-json":  {ctJVMRestDarwin(ok), []string{"jvm", "jmx", "start-local", "--json", "4012"}},
		"start-local-text":  {ctJVMRestDarwin(ok), []string{"jvm", "jmx", "start-local", "4012"}},
		"linux-status-json": {ctJVMRestLinux(ok), []string{"jvm", "jmx", "status", "--json", "4012"}},
		"status-fails":      {ctJVMRestDarwin(fail), []string{"jvm", "jmx", "status", "4012"}},
		"jcmd-missing":      {ctJVMRestDarwin(map[string]proc.Response{ctJVMKey("jcmd", "4012", "ManagementAgent.start_local"): ctJVMNotFound("jcmd")}), []string{"jvm", "jmx", "start-local", "4012"}},
		"unknown-sub":       {ctJVMRestDarwin(nil), []string{"jvm", "jmx", "stop", "4012"}},
		"unknown-sub-flags": {ctJVMRestDarwin(nil), []string{"jvm", "jmx", "stop", "--json"}},
		"no-args":           {ctJVMRestDarwin(nil), []string{"jvm", "jmx"}},
		"flag-first":        {ctJVMRestDarwin(nil), []string{"jvm", "jmx", "--json", "status", "4012"}},
		"flag-no-pid":       {ctJVMRestDarwin(nil), []string{"jvm", "jmx", "status"}},
		"flag-bad-pid":      {ctJVMRestDarwin(nil), []string{"jvm", "jmx", "status", "pid"}},
		"flag-help":         {ctJVMRestDarwin(nil), []string{"jvm", "jmx", "start-local", "-h"}},
	}
	ctJVMRestRecordAll(t, "jvm-jmx", cases)
}

// ctJVMRestExplain is 4012 for `spectra jvm explain`: inspectable, with each
// diagnostic section, the class histogram and jstat answers; ps fails so no
// static facts are cached across cases.
func ctJVMRestExplain() map[string]proc.Response {
	a := ctJVMRestVMMemory(ctJVMOut("4012:\nNative memory tracking is not enabled\n"), ctJVMOut(""))
	delete(a, ctJVMKey("jcmd", "4012", "Compiler.CodeHeap_Analytics"))
	for k, v := range map[string]proc.Response{
		ctJVMKey("jcmd", "4012", "VM.version"):             ctJVMOut("4012:\nOpenJDK 64-Bit Server VM version 21.0.6+7-LTS\nJDK 21.0.6\n"),
		ctJVMKey("ps", "-o", "pid=,lstart=", "-p", "4012"): ctJVMExit(1, ""),
		ctJVMKey("jcmd", "4012", "VM.system_properties"):   ctJVMOut(ctJVMServerProps),
		ctJVMKey("jcmd", "4012", "VM.command_line"):        ctJVMOut("4012:\nVM Arguments:\njvm_args: -Xmx2g -XX:+UseSerialGC -XX:+HeapDumpOnOutOfMemoryError -XX:SoftRefLRUPolicyMSPerMB=250\njava_command: com.example.Server --port 8080\n"),
		ctJVMKey("jcmd", "4012", "Thread.print"):           ctJVMOut(ctJVMServerDump),
		ctJVMKey("jcmd", "4012", "GC.class_histogram"):     ctJVMOut("4012:\n num     #instances         #bytes  class name (module)\n-------------------------------------------------------\n   1:         51234        5123400  [B (java.base@21.0.6)\n   7:          4200         134400  java.lang.ref.SoftReference (java.base@21.0.6)\n   9:            42           1344  java.lang.ref.SoftReference\nTotal         55476        5259144\n"),
		ctJVMKey("jstat", "-gc", "4012"):                   ctJVMOut("S0C S1C S0U S1U EC EU OC OU MC MU CCSC CCSU YGC YGCT FGC FGCT GCT\n0.0 0.0 0.0 0.0 49152.0 12288.0 212992.0 200000.5 56256.0 55523.7 7104.0 6748.9 11 0.042 6 1.500 1.542\n"),
		ctJVMKey("jstat", "-class", "4012"):                ctJVMOut(ctJVMClass),
	} {
		a[k] = v
	}
	return a
}

func ctJVMRestGC(ou, mu string, fgc int, gct string) proc.Response {
	return ctJVMOut(fmt.Sprintf("S0C S1C S0U S1U EC EU OC OU MC MU CCSC CCSU YGC YGCT FGC FGCT GCT\n0.0 0.0 0.0 0.0 49152.0 12288.0 212992.0 %s 56256.0 %s 7104.0 6748.9 11 0.042 %d 0.500 %s\n", ou, mu, fgc, gct))
}

// TestContractJVMExplainCases records `spectra jvm explain`.
func TestContractJVMExplainCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	base := ctJVMRestExplain()
	with := func(over map[string]proc.Response) map[string]proc.Response {
		a := map[string]proc.Response{}
		for k, v := range base {
			a[k] = v
		}
		for k, v := range over {
			a[k] = v
		}
		return a
	}
	trend := ctJVMRestDarwin(base)
	trend.seq = map[string][]proc.Response{ctJVMKey("jstat", "-gc", "4012"): {
		ctJVMRestGC("1000.0", "50000.0", 2, "1.0"), ctJVMRestGC("1000.0", "50000.0", 2, "1.0"),
		ctJVMExit(1, "4012 not found\n"), ctJVMRestGC("25000.0", "52000.0", 4, "2.25"),
	}}
	flat := ctJVMRestDarwin(base)
	flat.seq = map[string][]proc.Response{ctJVMKey("jstat", "-gc", "4012"): {ctJVMRestGC("1000.0", "50000.0", 2, "1.0")}}
	noGC := ctJVMRestDarwin(with(map[string]proc.Response{ctJVMKey("jstat", "-gc", "4012"): ctJVMExit(1, "")}))
	noGC.seq = map[string][]proc.Response{ctJVMKey("jstat", "-gc", "4012"): {ctJVMExit(1, "")}}
	nmtOn := with(map[string]proc.Response{
		ctJVMKey("jcmd", "4012", "VM.native_memory", "summary"): ctJVMOut("4012:\n" + ctNMTSummary()),
		ctJVMKey("jcmd", "4012", "VM.command_line"):             ctJVMOut("4012:\nVM Arguments:\njvm_args: -XX:NativeMemoryTracking=summary -Xmx512k\n"),
		ctJVMKey("jcmd", "4012", "GC.class_histogram"):          ctJVMExit(1, "4012:\nGC.class_histogram failed\n"),
	})
	bare := with(map[string]proc.Response{
		ctJVMKey("jcmd", "4012", "VM.command_line"):             ctJVMOut("4012:\nVM Arguments:\njava_command: Main\n"),
		ctJVMKey("jcmd", "4012", "VM.native_memory", "summary"): ctJVMOut("4012:\nsome other output\n"),
		ctJVMKey("jcmd", "4012", "VM.metaspace"):                ctJVMExit(1, ""),
		ctJVMKey("jcmd", "4012", "GC.class_histogram"):          ctJVMOut("4012:\n num     #instances         #bytes  class name\n"),
		ctJVMKey("jcmd", "4012", "Compiler.codecache"):          ctJVMOut("4012:\nCodeCache: size=1000Kb, used=900Kb, max_used=950Kb, free=100Kb\n total_blobs=10, nmethods=8, adapters=1, full_count=2\n"),
		ctJVMKey("jstat", "-gc", "4012"):                        ctJVMOut("S0C S1C S0U S1U EC EU OC OU MC MU CCSC CCSU YGC YGCT FGC FGCT GCT\n0.0 0.0 0.0 0.0 1.0 1.0 0.0 0.0 1.0 1.0 1.0 1.0 1 0.001 0 0.000 0.001\n"),
	})
	gone := map[string]proc.Response{ctJVMKey("jcmd", "999", "VM.version"): ctJVMExit(1, "999:\nNo such process\n")}
	cases := map[string]ctJVMRestCase{
		"json":            {ctJVMRestDarwin(base), []string{"jvm", "explain", "--json", "4012"}},
		"text":            {ctJVMRestDarwin(base), []string{"jvm", "explain", "4012"}},
		"no-soft-refs":    {ctJVMRestDarwin(base), []string{"jvm", "explain", "--soft-refs=false", "4012"}},
		"trend-json":      {trend, []string{"jvm", "explain", "--json", "--samples", "4", "--interval", "1ms", "4012"}},
		"trend-text":      {trend, []string{"jvm", "explain", "--samples", "4", "--interval", "1ms", "4012"}},
		"trend-flat":      {flat, []string{"jvm", "explain", "--samples", "2", "--interval", "1ms", "4012"}},
		"trend-no-gc":     {noGC, []string{"jvm", "explain", "--json", "--samples", "2", "--interval", "-5s", "4012"}},
		"nmt-on-json":     {ctJVMRestDarwin(nmtOn), []string{"jvm", "explain", "--json", "4012"}},
		"nmt-on-text":     {ctJVMRestDarwin(nmtOn), []string{"jvm", "explain", "4012"}},
		"bare-text":       {ctJVMRestDarwin(bare), []string{"jvm", "explain", "4012"}},
		"linux-json":      {ctJVMRestLinux(base), []string{"jvm", "explain", "--json", "4012"}},
		"gone":            {ctJVMRestDarwin(gone), []string{"jvm", "explain", "999"}},
		"flag-samples":    {ctJVMRestDarwin(nil), []string{"jvm", "explain", "--samples", "0", "4012"}},
		"flag-interval":   {ctJVMRestDarwin(nil), []string{"jvm", "explain", "--interval", "soon", "4012"}},
		"flag-soft-refs":  {ctJVMRestDarwin(nil), []string{"jvm", "explain", "--soft-refs=maybe", "4012"}},
		"flag-samples-ok": {ctJVMRestDarwin(nil), []string{"jvm", "explain", "--samples", "3", "x"}},
	}
	for name, args := range ctJVMRestFlagCases("explain") {
		cases[name] = ctJVMRestCase{ctJVMRestDarwin(nil), args}
	}
	ctJVMRestRecordAll(t, "jvm-explain", cases)
}

const ctJVMRestJFRSummary = `
 Version: 2.1
 Chunks: 1,204
 Size: 1,048,576 bytes
 Start: 2026-11-26 10:00:00 (UTC)
 Duration: 60 s

 Event Type                                   Count  Size (bytes)
==================================================================
 jdk.GarbageCollection                           12          768
 jdk.GCPhasePause                                12          600
 jdk.ObjectAllocationInNewTLAB                1,234       98,765
 jdk.SomeRemarkablyLongEventTypeNameThatGoesPastTheColumn  3   96
 jdk.Bad                                          x            1
`

const ctJVMRestJFRGCView = `
                                 Longest GC Pauses

Start Time   Duration  GC Cause
------------ --------- ------------------------
10:00:01     45.1 ms   G1 Evacuation Pause
10:00:15     12.3 ms   Metadata GC Threshold

`

// TestContractJVMJFRCases records `spectra jvm jfr`.
func TestContractJVMJFRCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	rec := "rec.jfr"
	views := map[string]proc.Response{
		ctJVMKey("jfr", "summary", rec):                                                                                 ctJVMOut(ctJVMRestJFRSummary),
		ctJVMKey("jfr", "view", "gc-pauses", rec):                                                                       ctJVMOut(ctJVMRestJFRGCView),
		ctJVMKey("jfr", "view", "allocation-by-site", rec):                                                              ctJVMOut("\nAllocation by Site\n\nMethod                          Allocation Pressure\n------------------------------- -------------------\njava.util.Arrays.copyOf(...)    41.2%\n"),
		ctJVMKey("jfr", "view", "hot-methods", rec):                                                                     ctJVMOut("\nJava Methods that Executes the Most\n\nMethod                     Samples Percent\n-------------------------- ------- -------\ncom.example.Worker.run()   120     60.0%\n"),
		ctJVMKey("jfr", "view", "monitor-blocked", rec):                                                                 ctJVMOut("\nMonitor Blocked\n\nNo events found for 'jdk.JavaMonitorEnter'.\n"),
		ctJVMKey("jfr", "view", "file-io", rec):                                                                         ctJVMOut(""),
		ctJVMKey("jfr", "view", "socket-io", rec):                                                                       ctJVMOut("Host  Bytes\n----------\nlocalhost:5432  1.2 MB\n"),
		ctJVMKey("jcmd", "4012", "JFR.start", "name=spectra"):                                                           ctJVMOut("4012:\nStarted recording 1. No limit specified, using maxsize=250MB as default.\n"),
		ctJVMKey("jcmd", "4012", "JFR.start", "name=incident"):                                                          ctJVMOut("4012:\nCould not start recording, not able to write to file /nonexistent/u.jfr. \n"),
		ctJVMKey("jcmd", "4012", "JFR.dump", "name=spectra", "filename=out/app.jfr"):                                    ctJVMOut("4012:\nDumped recording \"spectra\", 404.9 kB written to:\n\nout/app.jfr\n"),
		ctJVMKey("jcmd", "4012", "JFR.dump", "name=spectra", "filename=/Users/user/.spectra/4012-20261123T100000Z.jfr"): ctJVMOut("4012:\nDumped recording \"spectra\", 1 kB written to:\n"),
		ctJVMKey("jcmd", "4012", "JFR.dump", "name=spectra", "filename=/home/user/.spectra/4012-20261123T100000Z.jfr"):  ctJVMOut("4012:\nDumped recording \"spectra\", 1 kB written to:\n"),
		ctJVMKey("jcmd", "4012", "JFR.dump", "name=nope", "filename=x.jfr"):                                             ctJVMOut("4012:\nNo recordings to dump from. Use JFR.start to start a recording.\n"),
		ctJVMKey("jcmd", "4012", "JFR.stop", "name=spectra"):                                                            ctJVMOut("4012:\nStopped recording \"spectra\".\n"),
		ctJVMKey("jcmd", "4012", "JFR.stop", "name=t", "filename=out/t.jfr"):                                            ctJVMOut("4012:\nStopped recording \"t\", 404.9 kB written to:\n\nout/t.jfr\n"),
		ctJVMKey("jcmd", "4012", "JFR.stop", "name=t"):                                                                  ctJVMOut("4012:\nCould not stop recording \"t\".\n"),
		ctJVMKey("jcmd", "4013", "JFR.start", "name=spectra"):                                                           ctJVMNotFound("jcmd"),
	}
	files := map[string]string{"out/app.jfr": "FLR\x00 recording", "out/t.jfr": "FLR\x00 t"}
	host := func(osKind hostos.Kind) ctJVMRestHost {
		h := ctJVMRestDarwin(views)
		if osKind == hostos.Linux {
			h = ctJVMRestLinux(views)
		}
		h.files = files
		return h
	}
	noHome := host(hostos.Darwin)
	noHome.env = map[string]string{"PATH": "/usr/bin"}
	broken := host(hostos.Darwin)
	broken.answers = map[string]proc.Response{
		ctJVMKey("jfr", "summary", rec):                ctJVMNotFound("jfr"),
		ctJVMKey("jfr", "summary", "ok.jfr"):           ctJVMOut("Version: 2.1\n"),
		ctJVMKey("jfr", "view", "gc-pauses", rec):      ctJVMExit(1, "jfr view: unknown view\n"),
		ctJVMKey("jfr", "view", "gc-pauses", "ok.jfr"): ctJVMExit(1, ""),
	}
	d := host(hostos.Darwin)
	homeIsFile := d
	homeIsFile.env = map[string]string{"HOME": "/dev/null/home", "PATH": "/usr/bin:/bin"}
	homeIsFile.realMkdir = true
	cases := map[string]ctJVMRestCase{
		"dump-home-not-a-directory": {homeIsFile, []string{"jvm", "jfr", "dump", "4012"}},
		"start":                     {d, []string{"jvm", "jfr", "start", "4012"}},
		"start-fails":               {d, []string{"jvm", "jfr", "start", "--name", "incident", "4012"}},
		"start-jcmd-missing":        {d, []string{"jvm", "jfr", "start", "4013"}},
		"dump-out":                  {d, []string{"jvm", "jfr", "dump", "--out", "out/app.jfr", "4012"}},
		"dump-default":              {d, []string{"jvm", "jfr", "dump", "4012"}},
		"linux-dump-default":        {host(hostos.Linux), []string{"jvm", "jfr", "dump", "4012"}},
		"dump-no-home":              {noHome, []string{"jvm", "jfr", "dump", "4012"}},
		"dump-no-recording":         {d, []string{"jvm", "jfr", "dump", "--name", "nope", "--out", "x.jfr", "4012"}},
		"dump-no-home-out":          {noHome, []string{"jvm", "jfr", "dump", "--out", "out/app.jfr", "4012"}},
		"stop":                      {d, []string{"jvm", "jfr", "stop", "4012"}},
		"stop-out":                  {d, []string{"jvm", "jfr", "stop", "--name", "t", "--out", "out/t.jfr", "4012"}},
		"stop-fails":                {d, []string{"jvm", "jfr", "stop", "--name", "t", "4012"}},
		"unknown-sub":               {d, []string{"jvm", "jfr", "pause", "4012"}},
		"no-args":                   {d, []string{"jvm", "jfr"}},
		"flag-first":                {d, []string{"jvm", "jfr", "--out", "x", "start", "4012"}},
		"flag-no-pid":               {d, []string{"jvm", "jfr", "start"}},
		"flag-bad-pid":              {d, []string{"jvm", "jfr", "dump", "four"}},
		"flag-help":                 {d, []string{"jvm", "jfr", "stop", "--help"}},
		"summary-json":              {d, []string{"jvm", "jfr", "summary", "--json", rec}},
		"summary-text":              {d, []string{"jvm", "jfr", "summary", rec}},
		"summary-bare-text":         {broken, []string{"jvm", "jfr", "summary", "ok.jfr"}},
		"summary-jfr-missing":       {broken, []string{"jvm", "jfr", "summary", rec}},
		"summary-usage":             {d, []string{"jvm", "jfr", "summary"}},
		"summary-help":              {d, []string{"jvm", "jfr", "summary", "-help"}},
		"analyze-json":              {d, []string{"jvm", "jfr", "analyze", "--json", rec}},
		"analyze-text":              {d, []string{"jvm", "jfr", "analyze", rec}},
		"analyze-views-text":        {d, []string{"jvm", "jfr", "analyze", "--view", "socket-io", "--view", "monitor-blocked", rec}},
		"analyze-quiet-text":        {broken, []string{"jvm", "jfr", "analyze", "--view", "gc-pauses", "ok.jfr"}},
		"analyze-summary-fail":      {broken, []string{"jvm", "jfr", "analyze", rec}},
		"analyze-usage":             {d, []string{"jvm", "jfr", "analyze", "a.jfr", "b.jfr"}},
		"linux-analyze-json":        {host(hostos.Linux), []string{"jvm", "jfr", "analyze", "--json", "--view", "gc-pauses", rec}},
		"view-json":                 {d, []string{"jvm", "jfr", "view", "--json", "gc-pauses", rec}},
		"view-text":                 {d, []string{"jvm", "jfr", "view", "gc-pauses", rec}},
		"view-empty-text":           {d, []string{"jvm", "jfr", "view", "file-io", rec}},
		"view-fails":                {broken, []string{"jvm", "jfr", "view", "gc-pauses", rec}},
		"view-usage":                {d, []string{"jvm", "jfr", "view", "gc-pauses"}},
	}
	ctJVMRestRecordAll(t, "jvm-jfr", cases)
}

// TestContractJVMHeapDumpCases records `spectra jvm heap-dump`.
func TestContractJVMHeapDumpCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	answers := map[string]proc.Response{
		ctJVMKey("jcmd", "4012", "GC.heap_dump", "dumps/app.hprof"):                                  ctJVMOut("4012:\nDumping heap to dumps/app.hprof ...\nHeap dump file created [5242880 bytes in 0.031 secs]\n"),
		ctJVMKey("jcmd", "4012", "GC.heap_dump", "/Users/user/.spectra/4012-20261123T100000Z.hprof"): ctJVMOut("4012:\nHeap dump file created [1 bytes in 0.001 secs]\n"),
		ctJVMKey("jcmd", "4012", "GC.heap_dump", "/home/user/.spectra/4012-20261123T100000Z.hprof"):  ctJVMOut("4012:\nHeap dump file created [1 bytes in 0.001 secs]\n"),
		ctJVMKey("jcmd", "4012", "GC.heap_dump", "exists.hprof"):                                     ctJVMOut("4012:\nDumping heap to exists.hprof ...\nUnable to create exists.hprof: File exists\n"),
		ctJVMKey("jcmd", "4013", "GC.heap_dump", "x.hprof"):                                          ctJVMExit(1, "4013:\ncom.sun.tools.attach.AttachNotSupportedException: Unable to open socket file\n"),
		ctJVMKey("jcmd", "4014", "GC.heap_dump", "x.hprof"):                                          ctJVMNotFound("jcmd"),
	}
	files := map[string]string{"dumps/app.hprof": "JAVA PROFILE 1.0.2\x00 fixture", "exists.hprof": "old"}
	d := ctJVMRestDarwin(answers)
	d.files = files
	l := ctJVMRestLinux(answers)
	l.files = files
	noHome := d
	noHome.env = map[string]string{"PATH": "/usr/bin"}
	badManifest := d
	badManifest.files = map[string]string{"dumps/app.hprof": "JAVA PROFILE", "Users/user/.spectra/artifacts.json": "[\n  {\"id\": \"art-1\", \"kind\": \"jfr\", \"sensitivity\": \"medium-high\", \"created_at\": \"2026-11-20T09:00:00.5Z\"}\n]\n"}
	homeIsFile := d
	homeIsFile.env = map[string]string{"HOME": "/dev/null/home", "PATH": "/usr/bin:/bin"}
	homeIsFile.realMkdir = true
	manifestMkdir := d
	manifestMkdir.env = map[string]string{"HOME": "/dev/null", "PATH": "/usr/bin:/bin"}
	manifestMkdir.realMkdir = true
	manifestObject := d
	manifestObject.files = map[string]string{"dumps/app.hprof": "JAVA PROFILE", "Users/user/.spectra/artifacts.json": "{}"}
	cases := map[string]ctJVMRestCase{
		"home-not-a-directory":   {homeIsFile, []string{"jvm", "heap-dump", "4012"}},
		"manifest-mkdir-fails":   {manifestMkdir, []string{"jvm", "heap-dump", "--out", "dumps/app.hprof", "4012"}},
		"manifest-decode-object": {manifestObject, []string{"jvm", "heap-dump", "--out", "dumps/app.hprof", "4012"}},
		"out":                    {d, []string{"jvm", "heap-dump", "--out", "dumps/app.hprof", "4012"}},
		"default":                {d, []string{"jvm", "heap-dump", "4012"}},
		"linux-default":          {l, []string{"jvm", "heap-dump", "4012"}},
		"no-home":                {noHome, []string{"jvm", "heap-dump", "4012"}},
		"no-home-out":            {noHome, []string{"jvm", "heap-dump", "--out", "dumps/app.hprof", "4012"}},
		"manifest-append":        {badManifest, []string{"jvm", "heap-dump", "-out", "dumps/app.hprof", "4012"}},
		"file-exists":            {d, []string{"jvm", "heap-dump", "--out", "exists.hprof", "4012"}},
		"jcmd-fails":             {d, []string{"jvm", "heap-dump", "--out", "x.hprof", "4013"}},
		"jcmd-missing":           {d, []string{"jvm", "heap-dump", "--out", "x.hprof", "4014"}},
		"flag-no-pid":            {d, []string{"jvm", "heap-dump"}},
		"flag-two-pids":          {d, []string{"jvm", "heap-dump", "1", "2"}},
		"flag-bad-pid":           {d, []string{"jvm", "heap-dump", "--out", "x", "pid"}},
		"flag-help":              {d, []string{"jvm", "heap-dump", "--help"}},
		"flag-out-empty":         {d, []string{"jvm", "heap-dump", "--out"}},
	}
	ctJVMRestRecordAll(t, "jvm-heap-dump", cases)
}

// TestContractJVMFlamegraphCases records `spectra jvm flamegraph`.
func TestContractJVMFlamegraphCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	answers := map[string]proc.Response{
		ctJVMKey("asprof", "-d", "30", "-e", "cpu", "-f", "/Users/user/.spectra/4012-20261123T100000Z-cpu.html", "4012"):  ctJVMOut("Profiling for 30 seconds\nDone\n"),
		ctJVMKey("asprof", "-d", "30", "-e", "cpu", "-f", "/home/user/.spectra/4012-20261123T100000Z-cpu.html", "4012"):   ctJVMOut("Done\n"),
		ctJVMKey("/opt/async-profiler/bin/asprof", "-d", "7", "-e", "wall", "-f", "out/wall.html", "4012"):                ctJVMOut("Done\n"),
		ctJVMKey("asprof", "-d", "5", "-e", "cpu", "-f", "/Users/user/.spectra/4012-20261123T100000Z- cpu .html", "4012"): ctJVMOut("Done\n"),
		ctJVMKey("asprof", "-d", "30", "-e", "lock", "-f", "x.html", "4013"):                                              ctJVMExit(1, "Target JVM failed to load libasyncProfiler\n"),
		ctJVMKey("asprof", "-d", "30", "-e", "cpu", "-f", "x.html", "4014"):                                               ctJVMNotFound("asprof"),
	}
	d := ctJVMRestDarwin(answers)
	d.files = map[string]string{"out/wall.html": "<html>flamegraph</html>\n"}
	noHome := d
	noHome.env = map[string]string{"PATH": "/usr/bin"}
	homeIsFile := d
	homeIsFile.env = map[string]string{"HOME": "/dev/null/home", "PATH": "/usr/bin:/bin"}
	homeIsFile.realMkdir = true
	cases := map[string]ctJVMRestCase{
		"home-not-a-directory": {homeIsFile, []string{"jvm", "flamegraph", "4012"}},
		"default":              {d, []string{"jvm", "flamegraph", "4012"}},
		"linux-default":        {ctJVMRestLinux(answers), []string{"jvm", "flamegraph", "4012"}},
		"out-wall":             {d, []string{"jvm", "flamegraph", "--event", "wall", "--duration", "7", "--asprof", "/opt/async-profiler/bin/asprof", "--out", "out/wall.html", "4012"}},
		"event-spaces":         {d, []string{"jvm", "flamegraph", "--event", " cpu ", "--duration", "5", "4012"}},
		"asprof-fails":         {d, []string{"jvm", "flamegraph", "--event", "lock", "--out", "x.html", "4013"}},
		"asprof-missing":       {d, []string{"jvm", "flamegraph", "--out", "x.html", "4014"}},
		"no-home":              {noHome, []string{"jvm", "flamegraph", "4012"}},
		"flag-duration":        {d, []string{"jvm", "flamegraph", "--duration", "0", "4012"}},
		"flag-duration-x":      {d, []string{"jvm", "flamegraph", "--duration", "-1", "x"}},
		"flag-no-pid":          {d, []string{"jvm", "flamegraph"}},
		"flag-bad-pid":         {d, []string{"jvm", "flamegraph", "x"}},
		"flag-help":            {d, []string{"jvm", "flamegraph", "--help"}},
		"flag-bad-int":         {d, []string{"jvm", "flamegraph", "--duration", "ten", "4012"}},
	}
	ctJVMRestRecordAll(t, "jvm-flamegraph", cases)
}

const (
	ctJVMRestAgentProps = "4012:\njava.home=" + ctJVMTemurin + "\nspectra.agent.port=41234\nspectra.agent.token=t0ken-fixture\n"
	ctJVMRestUnixProps  = "4012:\nspectra.agent.socket=/var/folders/xx/T/spectra-agent-4012.sock\nspectra.agent.token=t0ken-fixture\n"
)

func ctJVMRestJava(jar string, pid string, extra ...string) string {
	return ctJVMKey("java", append([]string{"--add-modules", "jdk.attach", "-cp", jar, "com.spectra.agent.AttachMain", pid, jar}, extra...)...)
}

// TestContractJVMAttachCases records `spectra jvm attach`: the jar from
// --agent, SPECTRA_AGENT_JAR or ./agent/spectra-agent.jar (the binary's own
// directory holds none), the java attach call and the published status.
func TestContractJVMAttachCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	jar := "agent/spectra-agent.jar"
	answers := map[string]proc.Response{
		ctJVMRestJava(jar, "4012"):             ctJVMOut(""),
		ctJVMRestJava("lib/agent.jar", "4012"): ctJVMOut(""),
		ctJVMRestJava(jar, "4012", "transport=unix;socket=/tmp/s.sock;counters=heap=java.lang:type=Memory:HeapMemoryUsage|threads=java.lang:type=Threading:ThreadCount;workflows=memory=heap=java.lang:type=Memory:HeapMemoryUsage"): ctJVMOut(""),
		ctJVMRestJava(jar, "4012", "transport=http"):     ctJVMOut(""),
		ctJVMRestJava(jar, "4013"):                       ctJVMExit(1, ""),
		ctJVMRestJava(jar, "4014"):                       ctJVMOut(""),
		ctJVMRestJava(jar, "4015"):                       ctJVMNotFound("java"),
		ctJVMKey("jcmd", "4012", "VM.system_properties"): ctJVMOut(ctJVMRestAgentProps),
		ctJVMKey("jcmd", "4014", "VM.system_properties"): ctJVMOut("4014:\nspectra.agent.port=0\nspectra.agent.token=t\n"),
	}
	unixAnswers := map[string]proc.Response{}
	for k, v := range answers {
		unixAnswers[k] = v
	}
	unixAnswers[ctJVMKey("jcmd", "4012", "VM.system_properties")] = ctJVMOut(ctJVMRestUnixProps)
	files := map[string]string{jar: "PK\x05\x06 fixture jar", "lib/agent.jar": "PK fixture"}
	d := ctJVMRestDarwin(answers)
	d.files = files
	u := ctJVMRestDarwin(unixAnswers)
	u.files = files
	envJar := d
	envJar.env = map[string]string{"HOME": "/Users/user", "SPECTRA_AGENT_JAR": "lib/agent.jar"}
	envMissing := d
	envMissing.env = map[string]string{"HOME": "/Users/user", "SPECTRA_AGENT_JAR": "/opt/spectra/missing.jar"}
	noJar := ctJVMRestDarwin(answers)
	l := ctJVMRestLinux(answers)
	l.files = files
	cases := map[string]ctJVMRestCase{
		"found-json":             {d, []string{"jvm", "attach", "--json", "4012"}},
		"found-text":             {d, []string{"jvm", "attach", "4012"}},
		"agent-flag":             {d, []string{"jvm", "attach", "--agent", "lib/agent.jar", "4012"}},
		"env-jar":                {envJar, []string{"jvm", "attach", "--json", "4012"}},
		"env-jar-missing":        {envMissing, []string{"jvm", "attach", "4012"}},
		"agent-missing":          {d, []string{"jvm", "attach", "--agent", "nope.jar", "4012"}},
		"no-jar":                 {noJar, []string{"jvm", "attach", "4012"}},
		"unix-json":              {u, []string{"jvm", "attach", "--json", "--transport", "unix", "--socket", "/tmp/s.sock", "--counter", "heap=java.lang:type=Memory:HeapMemoryUsage", "--counter", "threads=java.lang:type=Threading:ThreadCount", "--workflow", "memory=heap=java.lang:type=Memory:HeapMemoryUsage", "4012"}},
		"unix-text":              {u, []string{"jvm", "attach", "--transport", "unix", "--socket", "/tmp/s.sock", "--counter", "heap=java.lang:type=Memory:HeapMemoryUsage", "--counter", "threads=java.lang:type=Threading:ThreadCount", "--workflow", "memory=heap=java.lang:type=Memory:HeapMemoryUsage", "4012"}},
		"http-explicit":          {d, []string{"jvm", "attach", "-transport=http", "4012"}},
		"linux-json":             {l, []string{"jvm", "attach", "--json", "4012"}},
		"java-fails":             {d, []string{"jvm", "attach", "4013"}},
		"java-missing":           {d, []string{"jvm", "attach", "4015"}},
		"not-published":          {d, []string{"jvm", "attach", "4014"}},
		"flag-transport":         {d, []string{"jvm", "attach", "--transport", "tcp", "4012"}},
		"flag-transport-bad-pid": {d, []string{"jvm", "attach", "--transport", "tcp", "x"}},
		"flag-no-pid":            {d, []string{"jvm", "attach"}},
		"flag-bad-pid":           {d, []string{"jvm", "attach", "x"}},
		"flag-help":              {d, []string{"jvm", "attach", "--help"}},
	}
	ctJVMRestRecordAll(t, "jvm-attach", cases)
}

const ctJVMRestBase = "http://127.0.0.1:41234"

const ctJVMRestMBeans = `{"mbeans":[
{"name":"java.lang:type=Memory","class":"sun.management.MemoryImpl","attributes":[{"name":"Verbose","type":"boolean","readable":true,"writable":true},{"name":"HeapMemoryUsage","type":"javax.management.openmbean.CompositeData","readable":true,"writable":false}],"operations":[{"name":"gc","return_type":"void","impact":1}]},
{"name":"com.example:type=Cache,name=sessions","class":"com.example.CacheMBean","attributes":[{"name":"Size","type":"int","readable":true,"writable":false}],"operations":[{"name":"clear","return_type":"void","impact":1},{"name":"find","return_type":"java.lang.String","impact":0,"parameters":[{"name":"key","type":"java.lang.String"}]}]},
{"name":"java.lang:type=Threading","class":"sun.management.ThreadImpl","attributes":[{"name":"ThreadCount","type":"int","readable":true,"writable":false}]},
{"name":"JMImplementation:type=MBeanServerDelegate"}
]}`

// ctJVMRestAgentHost is 4012 with the agent attached over HTTP (or, for
// 4016, its Unix socket) and 4013 without it.
func ctJVMRestAgentHost(agent map[string]ctJVMRestAgentAnswer) ctJVMRestHost {
	h := ctJVMRestDarwin(map[string]proc.Response{
		ctJVMKey("jcmd", "4012", "VM.system_properties"): ctJVMOut(ctJVMRestAgentProps),
		ctJVMKey("jcmd", "4013", "VM.system_properties"): ctJVMOut("4013:\njava.home=" + ctJVMTemurin + "\n"),
		ctJVMKey("jcmd", "4014", "VM.system_properties"): ctJVMExit(1, "4014:\nNo such process\n"),
		ctJVMKey("jcmd", "4016", "VM.system_properties"): ctJVMOut(strings.ReplaceAll(ctJVMRestUnixProps, "4012", "4016")),
		ctJVMKey("jcmd", "4017", "VM.system_properties"): ctJVMOut("4017:\nspectra.agent.port=41299\nspectra.agent.token=t0ken-fixture\n"),
	})
	h.agent = agent
	return h
}

// TestContractJVMMBeansCases records `spectra jvm mbeans`.
func TestContractJVMMBeansCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	h := ctJVMRestAgentHost(map[string]ctJVMRestAgentAnswer{
		"GET " + ctJVMRestBase + "/mbeans":  {status: 200, body: ctJVMRestMBeans},
		"GET http://spectra-agent/mbeans":   {status: 200, body: `{"mbeans":null}`},
		"GET http://127.0.0.1:41299/mbeans": {err: "dial tcp 127.0.0.1:41299: connect: connection refused"},
	})
	unauthorized := ctJVMRestAgentHost(map[string]ctJVMRestAgentAnswer{"GET " + ctJVMRestBase + "/mbeans": {status: 401, body: "{\"error\":\"unauthorized\"}\n"}})
	garbage := ctJVMRestAgentHost(map[string]ctJVMRestAgentAnswer{"GET " + ctJVMRestBase + "/mbeans": {status: 200, body: "<html>not the agent</html>"}})
	mistyped := ctJVMRestAgentHost(map[string]ctJVMRestAgentAnswer{"GET " + ctJVMRestBase + "/mbeans": {status: 200, body: `{"mbeans":[{"name":"x","attributes":[{"readable":"yes"}]}]}`}})
	cases := map[string]ctJVMRestCase{
		"json":         {h, []string{"jvm", "mbeans", "--json", "4012"}},
		"text":         {h, []string{"jvm", "mbeans", "4012"}},
		"unix-json":    {h, []string{"jvm", "mbeans", "--json", "4016"}},
		"unix-text":    {h, []string{"jvm", "mbeans", "4016"}},
		"not-attached": {h, []string{"jvm", "mbeans", "4013"}},
		"no-jvm":       {h, []string{"jvm", "mbeans", "--json", "4014"}},
		"refused":      {h, []string{"jvm", "mbeans", "4017"}},
		"unauthorized": {unauthorized, []string{"jvm", "mbeans", "4012"}},
		"not-json":     {garbage, []string{"jvm", "mbeans", "--json", "4012"}},
		"mistyped":     {mistyped, []string{"jvm", "mbeans", "4012"}},
		"linux-json":   {func() ctJVMRestHost { l := h; l.os = hostos.Linux; return l }(), []string{"jvm", "mbeans", "--json", "4012"}},
	}
	for name, args := range ctJVMRestFlagCases("mbeans") {
		cases[name] = ctJVMRestCase{h, args}
	}
	ctJVMRestRecordAll(t, "jvm-mbeans", cases)
}

// TestContractJVMMBeanReadCases records `spectra jvm mbean-read`.
func TestContractJVMMBeanReadCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	q := func(name, attr string) string {
		return "GET " + ctJVMRestBase + "/mbean-attribute?name=" + name + "&attribute=" + attr
	}
	h := ctJVMRestAgentHost(map[string]ctJVMRestAgentAnswer{
		q("java.lang%3Atype%3DThreading", "ThreadCount"):                                      {status: 200, body: `{"mbean":"java.lang:type=Threading","attribute":"ThreadCount","type":"java.lang.Integer","value":25}`},
		q("java.lang%3Atype%3DMemory", "HeapMemoryUsage"):                                     {status: 200, body: `{"mbean":"java.lang:type=Memory","attribute":"HeapMemoryUsage","type":"javax.management.openmbean.CompositeDataSupport","value":{"used":31277056,"max":2147483648,"committed":268435456,"init":268435456,"note":"a&b <c>"}}`},
		q("java.lang%3Atype%3DRuntime", "InputArguments"):                                     {status: 200, body: `{"mbean":"java.lang:type=Runtime","attribute":"InputArguments","type":"[Ljava.lang.String;","value":["-Xmx2g",null,true,1.5e-7]}`},
		q("com.example%3Atype%3DCache%2Cname%3D%22a%20b%22", "Missing%20Attr%3F%23%26%2B%25"): {status: 200, body: `{"mbean":"com.example:type=Cache,name=\"a b\"","attribute":"Missing Attr?#&+%","error":"javax.management.AttributeNotFoundException: No such attribute: Missing Attr?#&+%"}`},
		q("java.lang%3Atype%3DMemory", "Verbose"):                                             {status: 200, body: `{"mbean":"java.lang:type=Memory","attribute":"Verbose","value":null}`},
		q("java.lang%3Atype%3DBogus", "X"):                                                    {status: 404, body: "{\"error\":\"not found\"}"},
	})
	cases := map[string]ctJVMRestCase{
		"int-json":       {h, []string{"jvm", "mbean-read", "--json", "4012", "java.lang:type=Threading", "ThreadCount"}},
		"int-text":       {h, []string{"jvm", "mbean-read", "4012", "java.lang:type=Threading", "ThreadCount"}},
		"composite-json": {h, []string{"jvm", "mbean-read", "--json", "4012", "java.lang:type=Memory", "HeapMemoryUsage"}},
		"composite-text": {h, []string{"jvm", "mbean-read", "4012", "java.lang:type=Memory", "HeapMemoryUsage"}},
		"array-text":     {h, []string{"jvm", "mbean-read", "4012", "java.lang:type=Runtime", "InputArguments"}},
		"array-json":     {h, []string{"jvm", "mbean-read", "--json", "4012", "java.lang:type=Runtime", "InputArguments"}},
		"error-text":     {h, []string{"jvm", "mbean-read", "4012", `com.example:type=Cache,name="a b"`, "Missing Attr?#&+%"}},
		"error-json":     {h, []string{"jvm", "mbean-read", "--json", "4012", `com.example:type=Cache,name="a b"`, "Missing Attr?#&+%"}},
		"null-text":      {h, []string{"jvm", "mbean-read", "4012", "java.lang:type=Memory", "Verbose"}},
		"not-found":      {h, []string{"jvm", "mbean-read", "4012", "java.lang:type=Bogus", "X"}},
		"control-char":   {h, []string{"jvm", "mbean-read", "4012", "java.lang:type=Memory", "Bad\nName"}},
		"not-attached":   {h, []string{"jvm", "mbean-read", "4013", "java.lang:type=Memory", "Verbose"}},
		"flag-two-args":  {h, []string{"jvm", "mbean-read", "4012", "java.lang:type=Memory"}},
		"flag-bad-pid":   {h, []string{"jvm", "mbean-read", "x", "java.lang:type=Memory", "Verbose"}},
		"flag-help":      {h, []string{"jvm", "mbean-read", "-h"}},
	}
	ctJVMRestRecordAll(t, "jvm-mbean-read", cases)
}

// TestContractJVMMBeanInvokeCases records `spectra jvm mbean-invoke`, each
// POST replayed: nothing runs against a live JVM.
func TestContractJVMMBeanInvokeCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	post := "POST " + ctJVMRestBase + "/mbean-operation"
	h := ctJVMRestAgentHost(map[string]ctJVMRestAgentAnswer{
		post: {status: 200, body: `{"mbean":"java.lang:type=Memory","operation":"gc","type":"void"}`},
		"POST http://spectra-agent/mbean-operation": {status: 200, body: `{"mbean":"com.example:type=Cache","operation":"size","type":"java.lang.Long","value":1234567}`},
	})
	failing := ctJVMRestAgentHost(map[string]ctJVMRestAgentAnswer{
		post: {status: 200, body: `{"mbean":"com.example:type=Cache","operation":"find","error":"operation requires parameters"}`},
	})
	server := ctJVMRestAgentHost(map[string]ctJVMRestAgentAnswer{post: {status: 405, body: " {\"error\":\"method not allowed\"} \n"}})
	cases := map[string]ctJVMRestCase{
		"gc-json":      {h, []string{"jvm", "mbean-invoke", "--json", "4012", "java.lang:type=Memory", "gc"}},
		"gc-text":      {h, []string{"jvm", "mbean-invoke", "4012", "java.lang:type=Memory", "gc"}},
		"unix-text":    {h, []string{"jvm", "mbean-invoke", "4016", "com.example:type=Cache", "size"}},
		"unix-json":    {h, []string{"jvm", "mbean-invoke", "--json", "4016", "com.example:type=Cache", "size"}},
		"error-text":   {failing, []string{"jvm", "mbean-invoke", "4012", "com.example:type=Cache", "find"}},
		"error-json":   {failing, []string{"jvm", "mbean-invoke", "--json", "4012", "com.example:type=Cache", "find"}},
		"html-escape":  {failing, []string{"jvm", "mbean-invoke", "4012", "com.example:type=<Cache>&x", "find"}},
		"http-405":     {server, []string{"jvm", "mbean-invoke", "4012", "java.lang:type=Memory", "gc"}},
		"not-attached": {h, []string{"jvm", "mbean-invoke", "4013", "java.lang:type=Memory", "gc"}},
		"flag-no-args": {h, []string{"jvm", "mbean-invoke"}},
		"flag-bad-pid": {h, []string{"jvm", "mbean-invoke", "-1x", "a", "b"}},
		"flag-help":    {h, []string{"jvm", "mbean-invoke", "--help"}},
	}
	ctJVMRestRecordAll(t, "jvm-mbean-invoke", cases)
}

// TestContractJVMProbeCases records `spectra jvm probe`.
func TestContractJVMProbeCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	full := `{"runtime":{"available_processors":10,"free_memory":201326592,"total_memory":268435456,"max_memory":2147483648},"threads":{"live":25},
"counters":[{"name":"heap","mbean":"java.lang:type=Memory","attribute":"HeapMemoryUsage","type":"javax.management.openmbean.CompositeDataSupport","value":{"used":67108864,"max":2147483648}},
{"name":"threads","mbean":"java.lang:type=Threading","attribute":"ThreadCount","type":"java.lang.Integer","value":25},
{"name":"a-very-long-counter-name","mbean":"x:type=Y","attribute":"Z","error":"javax.management.InstanceNotFoundException: x:type=Y"}],
"workflows":[{"name":"memory","counters":[{"name":"heap","mbean":"java.lang:type=Memory","attribute":"HeapMemoryUsage","value":0.25},{"name":"old","mbean":"java.lang:type=MemoryPool,name=G1 Old Gen","attribute":"Usage","error":"not found"}]},{"name":"empty"}]}`
	h := ctJVMRestAgentHost(map[string]ctJVMRestAgentAnswer{
		"GET " + ctJVMRestBase + "/probes":  {status: 200, body: full},
		"GET http://spectra-agent/probes":   {status: 200, body: `{"runtime":{"available_processors":1},"threads":{}}`},
		"GET http://127.0.0.1:41299/probes": {err: "dial tcp 127.0.0.1:41299: connect: connection refused"},
	})
	broken := ctJVMRestAgentHost(map[string]ctJVMRestAgentAnswer{"GET " + ctJVMRestBase + "/probes": {status: 500, body: ""}})
	mistyped := ctJVMRestAgentHost(map[string]ctJVMRestAgentAnswer{"GET " + ctJVMRestBase + "/probes": {status: 200, body: `{"runtime":{"free_memory":"lots"}}`}})
	cases := map[string]ctJVMRestCase{
		"json":         {h, []string{"jvm", "probe", "--json", "4012"}},
		"text":         {h, []string{"jvm", "probe", "4012"}},
		"unix-json":    {h, []string{"jvm", "probe", "--json", "4016"}},
		"unix-text":    {h, []string{"jvm", "probe", "4016"}},
		"not-attached": {h, []string{"jvm", "probe", "--json", "4013"}},
		"refused":      {h, []string{"jvm", "probe", "4017"}},
		"http-500":     {broken, []string{"jvm", "probe", "4012"}},
		"mistyped":     {mistyped, []string{"jvm", "probe", "4012"}},
		"linux-text":   {func() ctJVMRestHost { l := h; l.os = hostos.Linux; return l }(), []string{"jvm", "probe", "4012"}},
	}
	for name, args := range ctJVMRestFlagCases("probe") {
		cases[name] = ctJVMRestCase{h, args}
	}
	ctJVMRestRecordAll(t, "jvm-probe", cases)
}
