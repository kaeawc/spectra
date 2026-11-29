package mcp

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
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/fsutil"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/idgen"
	"github.com/kaeawc/spectra/internal/jvm"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/toolchain"
)

// The jvm tool's contract cases (tool-jvm-*): every operation through the
// real MCP handlers over the real internal/jvm package functions, fed the
// replayed jps, jcmd, jstat and ps answers of calls.json, a fixture tree
// (root/) and the agent's HTTP answers (agent.json). The JVM collector and
// the agent seam are the ones the CLI recorders in cmd/spectra
// (contract_jvm*_test.go) use for the same functions; the Rust replay is
// crates/mcp/tests/tools_jvm.rs.

// ctJVMTZ is time.Local while recording: ps start times are read in it.
const ctJVMTZ = -21600

// ctJVMAgentAnswer is one recorded agent answer: a status and body, or the
// round tripper's error.
type ctJVMAgentAnswer struct {
	status int
	body   string
	err    string
}

// ctJVMHost is one recorded machine for the jvm tool.
type ctJVMHost struct {
	os      hostos.Kind
	env     map[string]string
	files   map[string]string // under root/, without the leading slash
	answers map[string]proc.Response
	seq     map[string][]proc.Response // answered in order, the last one repeated
	agent   map[string]ctJVMAgentAnswer
	// chdir runs the case in root/, where a relative agent jar path resolves.
	chdir bool
	// flame replaces the flamegraph capture; nil runs asprof through the replayed runner.
	flame func(ctx context.Context, pid int, opts jvm.FlamegraphOptions) error
	// artifacts is where the artifact store lives: "" a temporary directory the case never
	// reads, "fixed" ctJVMWork/artifacts, "broken" a directory that cannot be made.
	artifacts string
	// work are files under ctJVMWork (written to root/ too); links are symlinks beside them.
	work  map[string]string
	links map[string]string
	// dumps are the heap dumps jcmd writes, by destination path (written when jcmd confirms).
	dumps map[string]string
	// captures are the flamegraphs asprof writes, by pid (written when asprof succeeds).
	captures map[int]string
	// asprof answers every asprof call that targets a pid: the staged path in its arguments
	// depends on the artifact ids, so it is matched by pid, not recorded verbatim.
	asprof map[string]proc.Response
}

// ctJVMWork is the fixed directory artifact cases work in: the commands, replies and links
// name paths under it, so it must not depend on the machine.
const ctJVMWork = "/tmp/spectra-mcp-contract"

// ctJVMIDs is the artifact id source: 00000001..., padded to a 32-character id.
type ctJVMIDs struct {
	mu sync.Mutex
	n  int
}

func (g *ctJVMIDs) Next() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n++
	return fmt.Sprintf("%08x%s", g.n, strings.Repeat("0", 24))
}

func ctJVMKey(name string, args ...string) string { return name + "\x00" + strings.Join(args, "\x00") }

func ctJVMOut(stdout string) proc.Response {
	return proc.Response{Result: proc.Result{Stdout: []byte(stdout)}}
}

func ctJVMExit(code int, stdout string) proc.Response {
	return proc.Response{Result: proc.Result{ExitCode: code, Stdout: []byte(stdout)}}
}

func ctJVMNotFound(name string) proc.Response {
	return proc.Response{Result: proc.Result{ExitCode: -1}, Err: fmt.Errorf("exec: %q: executable file not found in $PATH", name)}
}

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

// ctJVMSeq answers the keys in seq in order (the last answer repeated) and
// everything else from the inner runner.
type ctJVMSeq struct {
	inner proc.Runner
	mu    sync.Mutex
	seq   map[string][]proc.Response
}

func (s *ctJVMSeq) Run(ctx context.Context, cmd proc.Cmd) (proc.Result, error) {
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

// ctJVMFS is toolchain's filesystem over a case's root/ tree.
type ctJVMFS struct{ root string }

func (f ctJVMFS) host(name string) string { return filepath.Join(f.root, filepath.FromSlash(name)) }

func (f ctJVMFS) ReadDir(name string) ([]os.DirEntry, error) { return os.ReadDir(f.host(name)) }

func (f ctJVMFS) Stat(name string) (os.FileInfo, error) { return os.Stat(f.host(name)) }

func (f ctJVMFS) ReadFile(name string) ([]byte, error) {
	return os.ReadFile(f.host(name)) // #nosec G304 -- fixture under contract/cases
}

// ctJVMToolchains answers the JDK inventory jvmOptions reads.
type ctJVMToolchains struct{ jdks []toolchain.JDKInstall }

func (c ctJVMToolchains) CollectToolchains(context.Context, toolchain.CollectOptions) toolchain.Toolchains {
	return toolchain.Toolchains{JDKs: c.jdks}
}

// ctJVMCollector is JVMCollector over the real jvm package functions with the
// case's replayed runner and fixture tree.
type ctJVMCollector struct {
	run      jvm.CmdRunner
	root     string
	cache    *jvm.StaticCache
	flame    func(ctx context.Context, pid int, opts jvm.FlamegraphOptions) error
	dumps    map[string]string
	captures map[int]string
}

func (c ctJVMCollector) options(o jvm.CollectOptions) jvm.CollectOptions {
	o.CmdRunner = c.run
	o.StaticCache = c.cache
	o.PathExists = func(p string) bool {
		_, err := os.Stat(filepath.Join(c.root, filepath.FromSlash(p)))
		return err == nil
	}
	o.ReadLink = func(p string) (string, error) {
		return os.Readlink(filepath.Join(c.root, filepath.FromSlash(p)))
	}
	return o
}

func (c ctJVMCollector) CollectJVMs(ctx context.Context, opts jvm.CollectOptions) []jvm.Info {
	return jvm.CollectAll(ctx, c.options(opts))
}

func (c ctJVMCollector) InspectJVM(ctx context.Context, pid int, opts jvm.CollectOptions) *jvm.Info {
	return jvm.InspectPID(ctx, pid, c.options(opts))
}

func (c ctJVMCollector) CollectExplanation(ctx context.Context, pid int, opts jvm.ExplainOptions) (*jvm.Explanation, error) {
	opts.CmdRunner = c.run
	return jvm.CollectExplanation(ctx, pid, opts)
}

func (c ctJVMCollector) CollectGCStats(_ context.Context, pid int) (*jvm.GCStats, error) {
	return jvm.CollectGCStats(pid, c.run)
}

func (c ctJVMCollector) CollectVMMemoryDiagnostics(_ context.Context, pid int) jvm.VMMemoryDiagnostics {
	return jvm.CollectVMMemoryDiagnostics(pid, c.run)
}

func (c ctJVMCollector) ThreadDump(_ context.Context, pid int) ([]byte, error) {
	return jvm.ThreadDump(pid, c.run)
}

func (c ctJVMCollector) HeapHistogram(_ context.Context, pid int) ([]byte, error) {
	return jvm.HeapHistogram(pid, c.run)
}

// HeapDump runs the replayed jcmd and, when it confirms, leaves the dump jcmd would have
// written at dest.
func (c ctJVMCollector) HeapDump(_ context.Context, pid int, dest string) error {
	if err := jvm.HeapDump(pid, dest, c.run); err != nil {
		return err
	}
	if content, ok := c.dumps[dest]; ok {
		return os.WriteFile(dest, []byte(content), 0o600)
	}
	return nil
}

func (c ctJVMCollector) CaptureFlamegraph(ctx context.Context, pid int, opts jvm.FlamegraphOptions) error {
	if c.flame != nil {
		return c.flame(ctx, pid, opts)
	}
	// asprof writes the capture where -f says when it succeeds.
	opts.CmdRunner = func(name string, args ...string) ([]byte, error) {
		out, err := c.run(name, args...)
		content, ok := c.captures[pid]
		if err != nil || !ok {
			return out, err
		}
		for i, a := range args {
			if a == "-f" && i+1 < len(args) {
				return out, os.WriteFile(args[i+1], []byte(content), 0o600)
			}
		}
		return out, err
	}
	return jvm.CaptureFlamegraph(pid, opts)
}

// ctJVMExchange is one agent request and its answer, in agent.json.
type ctJVMExchange struct {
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

// ctJVMLog collects the agent exchanges of a run.
type ctJVMLog struct {
	mu        sync.Mutex
	exchanges []ctJVMExchange
}

// ctJVMRT answers agent requests from the recorded answers, logging each.
type ctJVMRT struct {
	endpoint string
	answers  map[string]ctJVMAgentAnswer
	log      *ctJVMLog
}

func (rt ctJVMRT) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
	}
	key := req.Method + " " + req.URL.String()
	a, ok := rt.answers[key]
	if !ok {
		a = ctJVMAgentAnswer{err: "no recorded answer for " + key}
	}
	rt.log.mu.Lock()
	rt.log.exchanges = append(rt.log.exchanges, ctJVMExchange{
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

// ctJVMTransport is jvm's transportForStatus with the real HTTP and Unix
// transports over a replaying round tripper.
type ctJVMTransport struct {
	answers map[string]ctJVMAgentAnswer
	log     *ctJVMLog
}

func (t ctJVMTransport) pick(status jvm.AgentStatus) jvm.AgentTransport {
	if status.Transport == "unix" || status.Socket != "" {
		rt := ctJVMRT{endpoint: "unix:" + status.Socket, answers: t.answers, log: t.log}
		return jvm.UnixAgentTransport{Client: &http.Client{Transport: rt}}
	}
	rt := ctJVMRT{endpoint: fmt.Sprintf("tcp:127.0.0.1:%d", status.Port), answers: t.answers, log: t.log}
	return jvm.HTTPAgentTransport{Client: &http.Client{Transport: rt}}
}

func (t ctJVMTransport) GetJSON(status jvm.AgentStatus, path string, dest any) error {
	return t.pick(status).GetJSON(status, path, dest)
}

func (t ctJVMTransport) PostJSON(status jvm.AgentStatus, path string, body any, dest any) error {
	return t.pick(status).PostJSON(status, path, body, dest)
}

// ctJVMCaseFile writes (or checks) one file of the case directory.
func ctJVMCaseFile(t testing.TB, c contracttest.Case, name string, content []byte) {
	t.Helper()
	p := filepath.Join(c.Dir, filepath.FromSlash(name))
	if *contracttest.Update {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := fsutil.WriteFileAtomic(p, content, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(p) // #nosec G304 -- path is under contract/cases
	if errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s: %v (write it with -contract-update)", p, err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(content) {
		t.Fatalf("%s no longer matches the test fixture; rewrite it with -contract-update", p)
	}
}

// ctJVMCaseRoot writes (or checks) the files under the case's root/ tree.
func ctJVMCaseRoot(t testing.TB, c contracttest.Case, files map[string]string) {
	t.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ctJVMCaseFile(t, c, "root/"+name, []byte(files[name]))
	}
}

func ctJVMIndented(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

// ctJVMAdd registers tool-jvm-<name>: requests over a session on host h.
func ctJVMAdd(name string, h ctJVMHost, requests ...string) {
	ctMCPAddTool("tool-jvm-"+name, ctMCPSpec{
		Requests: ctMCPSession(requests...),
		OS:       h.os,
		Host:     ctJVMHostJSON(h),
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, srv *Server) {
			t.Helper()
			ctJVMSetup(t, c, h, cols, srv)
		},
	})
}

// ctJVMHostJSON is what the Rust replay needs beside root/, calls.json and agent.json.
func ctJVMHostJSON(h ctJVMHost) map[string]any {
	captures := map[string]string{}
	for pid, content := range h.captures {
		captures[fmt.Sprint(pid)] = content
	}
	return map[string]any{"os": h.os.String(), "tz_offset": ctJVMTZ, "artifacts": h.artifacts, "captures": captures}
}

// ctJVMCaseLink writes (or checks) a symlink of the case directory.
func ctJVMCaseLink(t testing.TB, c contracttest.Case, name, target string) {
	t.Helper()
	p := filepath.Join(c.Dir, filepath.FromSlash(name))
	if *contracttest.Update {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(p)
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.Readlink(p)
	if err != nil || got != target {
		t.Fatalf("%s: points at %q (%v), want %q; rewrite it with -contract-update", p, got, err, target)
	}
}

// ctJVMArtifacts prepares the artifact store directory and the real files of an artifact case.
func ctJVMArtifacts(t *testing.T, c contracttest.Case, h ctJVMHost, srv *Server) {
	t.Helper()
	if h.artifacts == "" {
		srv.SetArtifactDir(t.TempDir())
		return
	}
	_ = os.RemoveAll(ctJVMWork)
	t.Cleanup(func() { _ = os.RemoveAll(ctJVMWork) })
	for _, dir := range []string{ctJVMWork, ctJVMWork + "/artifacts"} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	names := make([]string, 0, len(h.work))
	for name := range h.work {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		path := filepath.Join(ctJVMWork, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(h.work[name]), 0o600); err != nil {
			t.Fatal(err)
		}
		ctJVMCaseFile(t, c, "root"+ctJVMWork+"/"+name, []byte(h.work[name]))
	}
	for name, target := range h.links {
		if err := os.Symlink(target, filepath.Join(ctJVMWork, filepath.FromSlash(name))); err != nil {
			t.Fatal(err)
		}
		ctJVMCaseLink(t, c, "root"+ctJVMWork+"/"+name, target)
	}
	for path, content := range h.dumps {
		ctJVMCaseFile(t, c, "root"+path, []byte(content))
	}
	switch h.artifacts {
	case "fixed":
		srv.SetArtifactDir(ctJVMWork + "/artifacts")
	case "broken":
		// A regular file where the directories would have to be made.
		if err := os.WriteFile(ctJVMWork+"/blocker", []byte("not a directory\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ctJVMCaseFile(t, c, "root"+ctJVMWork+"/blocker", []byte("not a directory\n"))
		srv.SetArtifactDir(ctJVMWork + "/blocker/artifacts")
	default:
		t.Fatalf("unknown artifacts mode %q", h.artifacts)
	}
	origIDs := idgen.Default
	t.Cleanup(func() { idgen.Default = origIDs })
	idgen.Default = &ctJVMIDs{}
}

// ctJVMSetup installs h's replayed seams for one recording and writes the case's inputs.
func ctJVMSetup(t *testing.T, c contracttest.Case, h ctJVMHost, cols *Collectors, srv *Server) {
	t.Helper()
	root := filepath.Join(c.Dir, "root")
	if len(h.files) > 0 {
		ctJVMCaseRoot(t, c, h.files)
	}
	ctJVMArtifacts(t, c, h, srv)
	env := h.env
	if env == nil {
		env = map[string]string{}
	}
	ctJVMCaseFile(t, c, "env.json", ctJVMIndented(t, env))
	fake := proc.NewFake()
	for k, r := range h.answers {
		parts := strings.Split(k, "\x00")
		fake.OnExact(parts[0], parts[1:], r)
	}
	for pid, resp := range h.asprof {
		pid := pid
		fake.On(func(cmd proc.Cmd) bool {
			return cmd.Name == "asprof" && len(cmd.Args) > 0 && cmd.Args[len(cmd.Args)-1] == pid
		}, resp)
	}
	seq := map[string][]proc.Response{}
	for k, v := range h.seq {
		seq[k] = append([]proc.Response(nil), v...)
	}
	rec := &contracttest.Recorder{Inner: &ctJVMSeq{inner: fake, seq: seq}}
	run := ctJVMRunner(rec)
	log := &ctJVMLog{}

	t.Setenv("SPECTRA_AGENT_JAR", env["SPECTRA_AGENT_JAR"])
	origLocal, origAgent := time.Local, jvmAgent
	t.Cleanup(func() { time.Local, jvmAgent = origLocal, origAgent })
	time.Local = time.FixedZone("TEST", ctJVMTZ)
	if h.chdir {
		wd, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chdir(root); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chdir(wd) })
	}
	client := func() jvm.AgentClient {
		return jvm.AgentClient{StatusProvider: jvm.CmdStatusProvider{Run: run}, Transport: ctJVMTransport{answers: h.agent, log: log}}
	}
	jvmAgent = jvmAgentOps{
		Attach: func(_ context.Context, pid int, jar string) (jvm.AgentStatus, error) {
			return jvm.AttachAgent(pid, jar, run)
		},
		MBeans: func(_ context.Context, pid int) (jvm.MBeansResult, error) { return client().MBeans(pid) },
		ReadMBeanAttribute: func(_ context.Context, pid int, mbean, attribute string) (jvm.MBeanAttributeValue, error) {
			return client().ReadMBeanAttribute(pid, mbean, attribute)
		},
		InvokeMBeanOperation: func(_ context.Context, pid int, mbean, operation string) (jvm.MBeanInvocation, error) {
			return client().InvokeMBeanOperation(pid, mbean, operation)
		},
		Probes: func(_ context.Context, pid int) (jvm.AgentProbes, error) { return client().Probes(pid) },
	}
	jdks := toolchain.CollectJDKs(context.Background(), toolchain.CollectOptions{
		OS: h.os, Arch: "arm64", FS: ctJVMFS{root: root},
		EnvLookup: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
	})
	cols.Toolchain = ctJVMToolchains{jdks: jdks}
	cols.JVMs = ctJVMCollector{run: run, root: root, cache: jvm.NewStaticCache(), flame: h.flame, dumps: h.dumps, captures: h.captures}
	if len(h.answers) > 0 || len(h.seq) > 0 || len(h.asprof) > 0 {
		t.Cleanup(func() { rec.SaveSorted(t, c) })
	}
	if h.agent != nil {
		t.Cleanup(func() {
			log.mu.Lock()
			defer log.mu.Unlock()
			ctJVMCaseFile(t, c, "agent.json", ctJVMIndented(t, log.exchanges))
		})
	}
}

// ctJVMArgs is a jvm tools/call line.
func ctJVMCall(id int, args string) string { return ctMCPCall(id, "jvm", args) }

// ctJVMCalls numbers argument objects as consecutive jvm calls.
func ctJVMCalls(args ...string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = ctJVMCall(i+1, a)
	}
	return out
}
