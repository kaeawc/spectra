package helper

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
)

// The helper cases (contract/cases/helper) drive the dispatcher the way a
// connection does, one raw request per step, against the launchd tests' fake
// world: a fake filesystem with owners, modes and inodes, a scripted
// launchctl/codesign/sfltool host, a fixed clock and deterministic random
// bytes. The plain commands (powermetrics, ps, pfctl, sqlite3) answer from a
// script, fs_usage and tcpdump are fake sessions, and captures go to a temp
// directory. case.json holds the world (filesystem snapshots, admin answers,
// the steps); calls.json holds every command in order; expected.stdout holds
// each response as the helper writes it, then the audit log. Nothing runs as
// root and nothing on the host changes.

// ctHelperSelf stands for the test process's own uid in a step (a capture is
// finalized for its owner, which a non-root recorder can only do for itself).
const ctHelperSelf = ^uint32(0)

// ctHelperNetBase is the capture directory the expected output names.
const ctHelperNetBase = "/var/tmp/spectra-netcap"

type ctHelperNode struct {
	Path      string `json:"path"`
	Mode      uint32 `json:"mode"`
	UID       uint32 `json:"uid"`
	GID       uint32 `json:"gid"`
	Dev       uint64 `json:"dev"`
	Ino       uint64 `json:"ino"`
	Size      int64  `json:"size"`
	MtimeNS   int64  `json:"mtime_ns"`
	Data      string `json:"data,omitempty"`
	DataB64   string `json:"data_b64,omitempty"`
	DataGzB64 string `json:"data_gz_b64,omitempty"`
	Link      string `json:"link,omitempty"`
}

type ctHelperAdmin struct {
	UID   uint32 `json:"uid"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type ctHelperStarter struct {
	Output string `json:"output"`
	Error  string `json:"error"`
}

type ctHelperStepIn struct {
	UID     uint32         `json:"uid"`
	Self    bool           `json:"self"`
	Now     string         `json:"now"`
	Hold    bool           `json:"hold"`
	Request string         `json:"request"`
	FS      []ctHelperNode `json:"fs,omitempty"`
}

type ctHelperInput struct {
	OS         string           `json:"os"`
	Host       string           `json:"host"`
	RateLimit  int              `json:"rate_limit"`
	NetCapture bool             `json:"net_capture"`
	FS         []ctHelperNode   `json:"fs"`
	Admin      []ctHelperAdmin  `json:"admin"`
	FSUsage    ctHelperStarter  `json:"fs_usage"`
	TCPDump    ctHelperStarter  `json:"tcpdump"`
	Steps      []ctHelperStepIn `json:"steps"`
}

// ctHelperStep is one request. req builds it from the tokens prepare
// returned so far; before changes the world first; advance moves the clock.
type ctHelperStep struct {
	uid     uint32
	req     func(tokens []string) string
	before  func(w *world)
	advance time.Duration
	hold    bool
}

type ctHelperCmd struct {
	out string
	err string
}

type ctHelperScenario struct {
	name       string
	os         hostos.Kind
	setup      func(w *world)
	steps      []ctHelperStep
	commands   map[string]ctHelperCmd
	fsUsage    ctHelperStarter
	tcpdump    ctHelperStarter
	netCapture bool
	rateLimit  int
}

func ctHelperRequest(id any, method, params string) string {
	idText, _ := json.Marshal(id)
	s := `{"jsonrpc":"2.0","id":` + string(idText) + `,"method":"` + method + `"`
	if params != "" {
		s += `,"params":` + params
	}
	return s + "}"
}

func ctHelperRaw(uid uint32, raw string) ctHelperStep {
	return ctHelperStep{uid: uid, req: func([]string) string { return raw }}
}

func ctHelperCall(uid uint32, method, params string) ctHelperStep {
	return ctHelperRaw(uid, ctHelperRequest(1, method, params))
}

func ctHelperPrepare(uid uint32, label, action string) ctHelperStep {
	return ctHelperCall(uid, MethodLaunchdPrepare, `{"label":"`+label+`","action":"`+action+`"}`)
}

// ctHelperExec runs action with the i-th token prepare returned ("bogus" when
// there is none).
func ctHelperExec(uid uint32, action string, i int) ctHelperStep {
	method := MethodLaunchdDisable
	if action == "enable" {
		method = MethodLaunchdEnable
	}
	return ctHelperStep{uid: uid, req: func(tokens []string) string {
		token := "bogus"
		if i >= 0 && i < len(tokens) {
			token = tokens[i]
		}
		return ctHelperRequest(1, method, `{"token":"`+token+`"}`)
	}}
}

func (s ctHelperStep) then(before func(w *world)) ctHelperStep {
	s.before = before
	return s
}

func (s ctHelperStep) after(d time.Duration) ctHelperStep {
	s.advance = d
	return s
}

func ctHelperDumpFS(f *fakeFS) []ctHelperNode {
	f.mu.Lock()
	defer f.mu.Unlock()
	paths := make([]string, 0, len(f.nodes))
	for p := range f.nodes {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	out := make([]ctHelperNode, 0, len(paths))
	for _, p := range paths {
		n := f.nodes[p]
		node := ctHelperNode{
			Path: p, Mode: uint32(n.meta.Mode), UID: n.meta.UID, GID: n.meta.GID, Dev: n.meta.Dev, Ino: n.meta.Ino,
			Size: n.meta.Size, MtimeNS: n.meta.ModTime.UnixNano(), Link: n.link,
		}
		switch {
		case len(n.data) > 64<<10:
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			_, _ = zw.Write(n.data)
			_ = zw.Close()
			node.DataGzB64 = base64.StdEncoding.EncodeToString(buf.Bytes())
		case utf8.Valid(n.data):
			node.Data = string(n.data)
		default:
			node.DataB64 = base64.StdEncoding.EncodeToString(n.data)
		}
		out = append(out, node)
	}
	return out
}

// ctHelperRunner answers the plain commands from the script and the launchd
// tools from the fake host.
type ctHelperRunner struct {
	host     *fakeHost
	commands map[string]ctHelperCmd
}

func (r ctHelperRunner) Run(ctx context.Context, c proc.Cmd) (proc.Result, error) {
	if strings.HasPrefix(c.Name, "/") {
		return r.host.Run(ctx, c)
	}
	key := strings.Join(append([]string{c.Name}, c.Args...), " ")
	cmd, ok := r.commands[key]
	if !ok {
		return proc.Result{}, fmt.Errorf("unscripted command %s", key)
	}
	if cmd.err != "" {
		return proc.Result{}, fmt.Errorf("%s", cmd.err)
	}
	return proc.Result{Stdout: []byte(cmd.out)}, nil
}

type ctHelperProcess struct {
	ctx context.Context
}

func (p ctHelperProcess) Wait() error {
	<-p.ctx.Done()
	return p.ctx.Err()
}

func ctHelperRecord(t *testing.T, sc ctHelperScenario) {
	t.Helper()
	w := newWorld(t)
	if sc.setup != nil {
		sc.setup(w)
	}
	initial := ctHelperDumpFS(w.fs)
	c := contracttest.New(t, "helper", sc.name)
	rec := &contracttest.Recorder{Inner: ctHelperRunner{host: w.host, commands: sc.commands}}
	run := func(name string, args ...string) ([]byte, error) {
		res, err := rec.Run(context.Background(), proc.Cmd{Name: name, Args: args})
		if err != nil {
			return nil, err
		}
		return res.Stdout, nil
	}
	var audit bytes.Buffer
	d := NewDispatcher()
	d.SetAuditWriter(&audit)
	d.SetClock(func() time.Time { return w.now })
	if sc.rateLimit > 0 {
		d.SetRateLimit(sc.rateLimit, time.Minute)
	}
	fsStarter := func(ctx context.Context, stdout, _ io.Writer, _ string, _ ...string) (fsUsageProcess, error) {
		if sc.fsUsage.Error != "" {
			return nil, fmt.Errorf("%s", sc.fsUsage.Error)
		}
		_, _ = io.WriteString(stdout, sc.fsUsage.Output)
		return ctHelperProcess{ctx: ctx}, nil
	}
	base := ""
	var net *netCaptureManager
	if sc.netCapture {
		base = t.TempDir()
		if err := os.Chmod(base, 0o711); err != nil {
			t.Fatal(err)
		}
		net = newNetCaptureManager(func(ctx context.Context, stdout, _ io.Writer, _ string, _ ...string) (netCaptureProcess, error) {
			if sc.tcpdump.Error != "" {
				return nil, fmt.Errorf("%s", sc.tcpdump.Error)
			}
			_, _ = io.WriteString(stdout, sc.tcpdump.Output)
			return ctHelperProcess{ctx: ctx}, nil
		}, base, os.Geteuid)
		net.random = &countingRand{}
	}
	registerAllWith(d, run, fsStarter, net)
	var admins []ctHelperAdmin
	osKind := sc.os
	if osKind == hostos.Unknown {
		osKind = hostos.Darwin
	}
	svc := registerLaunchd(d, LaunchdOptions{
		OS: osKind, Runner: rec, FS: w.fs,
		Now:  func() time.Time { return w.now },
		Rand: &countingRand{},
		IsAdmin: func(ctx context.Context, uid uint32) (bool, error) {
			ok, err := w.svc.isAdmin(ctx, uid)
			a := ctHelperAdmin{UID: uid, OK: ok}
			if err != nil {
				a.Error = err.Error()
			}
			admins = append(admins, a)
			return ok, err
		},
	})

	// Only the off-Darwin refusal names the host (Go's hostos.Current()), so every case is
	// recorded as a Darwin host and that one is checked only where it was recorded.
	if osKind != hostos.Darwin && runtime.GOOS != "darwin" && !*contracttest.Update {
		t.Skip("the unsupported-OS text names the recording host (darwin)")
	}
	in := ctHelperInput{OS: osKind.String(), Host: "darwin", RateLimit: sc.rateLimit, NetCapture: sc.netCapture, FSUsage: sc.fsUsage, TCPDump: sc.tcpdump}
	launchd := false
	var tokens []string
	var out bytes.Buffer
	for _, st := range sc.steps {
		if st.before != nil {
			st.before(w)
		}
		w.now = w.now.Add(st.advance)
		uid := st.uid
		self := uid == ctHelperSelf
		if self {
			uid = uint32(os.Getuid()) // #nosec G115 -- a uid fits in uint32
		}
		raw := st.req(tokens)
		launchd = launchd || strings.Contains(raw, `"helper.launchd.`)
		step := ctHelperStepIn{UID: uid, Self: self, Now: w.now.UTC().Format(time.RFC3339Nano), Hold: st.hold, Request: raw}
		if self {
			step.UID = 0
		}
		if st.before != nil {
			step.FS = ctHelperDumpFS(w.fs)
		}
		if st.hold {
			svc.changeMu.Lock()
		}
		resp := d.handle(uid, []byte(raw))
		if st.hold {
			svc.changeMu.Unlock()
		}
		line, err := json.Marshal(resp)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(line)
		out.WriteByte('\n')
		var res struct {
			Token string `json:"token"`
		}
		if b, err := json.Marshal(resp.Result); err == nil && json.Unmarshal(b, &res) == nil && res.Token != "" {
			tokens = append(tokens, res.Token)
		}
		in.Steps = append(in.Steps, step)
	}
	if launchd {
		in.FS = initial
	}
	in.Admin = admins
	out.WriteString("--- audit\n")
	out.Write(audit.Bytes())
	hasSelf := false
	for _, st := range sc.steps {
		hasSelf = hasSelf || st.uid == ctHelperSelf
	}
	got := ctHelperNormalize(out.Bytes(), base, hasSelf)
	c.Input(t, in)
	rec.Save(t, c)
	c.Expect(t, got, 0)
}

// ctHelperNormalize names the temp capture directory and the recorder's own
// uid the same way on every host.
//
// The uid is renamed only in scenarios with a self step: a literal peer uid that
// happens to equal the recorder's (501 on a typical Mac) stays as written.
func ctHelperNormalize(out []byte, base string, hasSelf bool) []byte {
	s := string(out)
	uid := strconv.Itoa(os.Getuid())
	if base != "" {
		s = strings.ReplaceAll(s, base+"/"+uid+"/", ctHelperNetBase+"/self/")
		s = strings.ReplaceAll(s, base, ctHelperNetBase)
		if hasSelf {
			s = regexp.MustCompile(`"uid":`+uid+`([,}])`).ReplaceAllString(s, `"uid":"self"$1`)
		}
	}
	return []byte(s)
}

func TestContractHelperCases(t *testing.T) {
	var all []ctHelperScenario
	all = append(all, ctHelperDispatcherScenarios()...)
	all = append(all, ctHelperMethodScenarios()...)
	all = append(all, ctHelperSessionScenarios()...)
	all = append(all, ctHelperLaunchdScenarios()...)
	all = append(all, ctHelperLaunchdRefusalScenarios()...)
	seen := map[string]bool{}
	for _, sc := range all {
		if seen[sc.name] {
			t.Fatalf("duplicate case %s", sc.name)
		}
		seen[sc.name] = true
		t.Run(sc.name, func(t *testing.T) { ctHelperRecord(t, sc) })
	}
}

func ctHelperDispatcherScenarios() []ctHelperScenario {
	health := func(uid uint32) ctHelperStep { return ctHelperCall(uid, "helper.health", "") }
	return []ctHelperScenario{
		{name: "health", steps: []ctHelperStep{health(501)}},
		{name: "health-root", steps: []ctHelperStep{health(0)}},
		{name: "health-ignores-params", steps: []ctHelperStep{ctHelperCall(501, "helper.health", `{"x":[1,2]}`)}},
		{name: "id-string", steps: []ctHelperStep{ctHelperRaw(501, `{"jsonrpc":"2.0","id":"abc","method":"helper.health"}`)}},
		{name: "id-missing", steps: []ctHelperStep{ctHelperRaw(501, `{"jsonrpc":"2.0","method":"helper.health"}`)}},
		{name: "id-null", steps: []ctHelperStep{ctHelperRaw(501, `{"jsonrpc":"2.0","id":null,"method":"helper.health"}`)}},
		{name: "id-object-compacted", steps: []ctHelperStep{ctHelperRaw(501, "{\"jsonrpc\":\"2.0\",\"id\": { \"a\" : [1, 2.50, \"x y\"] } ,\"method\":\"helper.health\"}")}},
		{name: "id-html-escaped", steps: []ctHelperStep{ctHelperRaw(501, `{"jsonrpc":"2.0","id":"<a&b>","method":"nope"}`)}},
		{name: "parse-error", steps: []ctHelperStep{ctHelperRaw(501, `{not json`)}},
		{name: "parse-error-array", steps: []ctHelperStep{ctHelperRaw(501, `[1,2]`)}},
		{name: "parse-error-method-type", steps: []ctHelperStep{ctHelperRaw(501, `{"jsonrpc":"2.0","id":1,"method":5}`)}},
		{name: "parse-error-empty", steps: []ctHelperStep{ctHelperRaw(501, ``)}},
		{name: "request-null", steps: []ctHelperStep{ctHelperRaw(501, `null`)}},
		{name: "invalid-version", steps: []ctHelperStep{ctHelperRaw(501, `{"jsonrpc":"1.0","id":7,"method":"helper.health"}`)}},
		{name: "invalid-no-method", steps: []ctHelperStep{ctHelperRaw(501, `{"jsonrpc":"2.0","id":7}`)}},
		{name: "method-not-found", steps: []ctHelperStep{ctHelperCall(501, "helper.unknown", "")}},
		{name: "keys-case-insensitive", steps: []ctHelperStep{ctHelperRaw(501, `{"JSONRPC":"2.0","ID":3,"Method":"helper.health"}`)}},
		{name: "keys-duplicate-last-wins", steps: []ctHelperStep{ctHelperRaw(501, `{"jsonrpc":"2.0","id":1,"method":"helper.nope","method":"helper.health","id":2}`)}},
		{name: "rate-limit-per-uid", rateLimit: 2, steps: []ctHelperStep{
			health(501), health(501), health(502), health(501), health(501).after(time.Minute + time.Millisecond),
		}},
	}
}

func ctHelperMethodScenarios() []ctHelperScenario {
	pmArgs := func(samplers, ms string) string {
		return "powermetrics --samplers " + samplers + " -n 1 -i " + ms + " --format plist"
	}
	const plist = `<?xml version="1.0"?><plist><dict><key>tasks</key><array/></dict></plist>`
	pm := func(name, params, samplers, ms string) ctHelperScenario {
		return ctHelperScenario{
			name:     name,
			steps:    []ctHelperStep{ctHelperCall(501, "helper.powermetrics.sample", params)},
			commands: map[string]ctHelperCmd{pmArgs(samplers, ms): {out: plist}},
		}
	}
	const ps = "    1     0  1000  2000     0 root             /sbin/launchd\n  412     1  3000  4000     0 root             /usr/libexec/agentd --flag\n"
	tccQuery := func(id string) string {
		return "sqlite3 /Library/Application Support/com.apple.TCC/TCC.db SELECT service, auth_value FROM access WHERE client=\"" + id + "\""
	}
	tcc := func(name, params string) ctHelperScenario {
		return ctHelperScenario{name: name, steps: []ctHelperStep{ctHelperCall(501, "helper.tcc.system.query", params)}}
	}
	out := []ctHelperScenario{
		pm("powermetrics-default", "", "cpu_power,gpu_power,network,disk", "500"),
		pm("powermetrics-null-params", "null", "cpu_power,gpu_power,network,disk", "500"),
		pm("powermetrics-empty-object", "{}", "cpu_power,gpu_power,network,disk", "500"),
		pm("powermetrics-samplers", `{"duration_ms":250,"samplers":["tasks","cpu_power","ane_power"]}`, "tasks,cpu_power,ane_power", "250"),
		pm("powermetrics-samplers-dedupe", `{"samplers":["tasks","tasks","cpu_power"]}`, "tasks,cpu_power", "500"),
		pm("powermetrics-unknown-sampler-default", `{"samplers":["tasks","rm -rf /"]}`, "cpu_power,gpu_power,network,disk", "500"),
		pm("powermetrics-sampler-null-element", `{"samplers":["tasks",null]}`, "cpu_power,gpu_power,network,disk", "500"),
		pm("powermetrics-at-max", `{"duration_ms":10000}`, "cpu_power,gpu_power,network,disk", "10000"),
		pm("powermetrics-duration-null", `{"duration_ms":null}`, "cpu_power,gpu_power,network,disk", "500"),
		pm("powermetrics-keys-folded", `{"DURATION_MS":300,"Samplers":["thermal"]}`, "thermal", "300"),
		pm("powermetrics-every-sampler", `{"samplers":["tasks","cpu_power","gpu_power","ane_power","network","disk","interrupts","thermal"]}`,
			"tasks,cpu_power,gpu_power,ane_power,network,disk,interrupts,thermal", "500"),
		pm("powermetrics-over-max", `{"duration_ms":10001}`, "", ""),
		pm("powermetrics-huge", `{"duration_ms":2147483647}`, "", ""),
		pm("powermetrics-zero", `{"duration_ms":0}`, "", ""),
		pm("powermetrics-negative", `{"duration_ms":-5}`, "", ""),
		pm("powermetrics-wrong-type", `{"duration_ms":"forever"}`, "", ""),
		pm("powermetrics-float", `{"duration_ms":1.5}`, "", ""),
		pm("powermetrics-exponent", `{"duration_ms":1e3}`, "", ""),
		pm("powermetrics-params-array", `[]`, "", ""),
		pm("powermetrics-params-string", `"x"`, "", ""),
		pm("powermetrics-samplers-string", `{"samplers":"tasks"}`, "", ""),
		pm("powermetrics-sampler-number", `{"samplers":[1]}`, "", ""),
		{name: "powermetrics-fails", steps: []ctHelperStep{ctHelperCall(501, "helper.powermetrics.sample", "")},
			commands: map[string]ctHelperCmd{pmArgs("cpu_power,gpu_power,network,disk", "500"): {err: "exit status 1"}}},
		{name: "process-tree", steps: []ctHelperStep{ctHelperCall(501, "helper.process.tree", "")},
			commands: map[string]ctHelperCmd{"ps -axwwo pid=,ppid=,rss=,vsz=,uid=,user=,command=": {out: ps}}},
		{name: "process-tree-fails", steps: []ctHelperStep{ctHelperCall(501, "helper.process.tree", "")},
			commands: map[string]ctHelperCmd{"ps -axwwo pid=,ppid=,rss=,vsz=,uid=,user=,command=": {err: "signal: killed"}}},
		{name: "firewall-rules", steps: []ctHelperStep{ctHelperCall(501, "helper.firewall.rules", "")},
			commands: map[string]ctHelperCmd{"pfctl -s rules": {out: "block drop all\npass out all\n"}}},
		{name: "firewall-rules-fails", steps: []ctHelperStep{ctHelperCall(501, "helper.firewall.rules", "")},
			commands: map[string]ctHelperCmd{"pfctl -s rules": {err: "exit status 1"}}},
		tcc("tcc-no-params", ""),
		tcc("tcc-empty-object", "{}"),
		tcc("tcc-wrong-type", `{"bundle_id":5}`),
		tcc("tcc-invalid-bundle-id", `{"bundle_id":"x'; --"}`),
		tcc("tcc-unicode-bundle-id", `{"bundle_id":"café.app"}`),
		{name: "tcc-query", steps: []ctHelperStep{ctHelperCall(501, "helper.tcc.system.query", `{"bundle_id":"com.example.App-1"}`)},
			commands: map[string]ctHelperCmd{tccQuery("com.example.App-1"): {out: "kTCCServiceCamera|2\nkTCCServiceMicrophone|0\n"}}},
		{name: "tcc-query-fails", steps: []ctHelperStep{ctHelperCall(501, "helper.tcc.system.query", `{"bundle_id":"com.example.app"}`)},
			commands: map[string]ctHelperCmd{tccQuery("com.example.app"): {err: "exit status 1"}}},
	}
	return out
}

func ctHelperSessionScenarios() []ctHelperScenario {
	start := func(uid uint32, params string) ctHelperStep {
		return ctHelperCall(uid, "helper.fs_usage.start", params)
	}
	stop := func(uid uint32, handle string) ctHelperStep {
		return ctHelperCall(uid, "helper.fs_usage.stop", `{"handle":"`+handle+`"}`)
	}
	fsu := ctHelperStarter{Output: "open /tmp/example\n"}
	nstart := func(uid uint32, params string) ctHelperStep {
		return ctHelperCall(uid, "helper.net_capture.start", params)
	}
	nstop := func(uid uint32, handle string) ctHelperStep {
		return ctHelperCall(uid, "helper.net_capture.stop", `{"handle":"`+handle+`"}`)
	}
	pcap := ctHelperStarter{Output: "pcap"}
	ok := `{"interface":"en0","duration_ms":5000,"snap_len":4096,"proto":"tcp","host":"api.example.com","port":443}`
	return []ctHelperScenario{
		{name: "fs-usage-no-params", steps: []ctHelperStep{start(501, "")}},
		{name: "fs-usage-missing-pid", steps: []ctHelperStep{start(501, `{"mode":"filesys"}`)}},
		{name: "fs-usage-negative-pid", steps: []ctHelperStep{start(501, `{"pid":-1}`)}},
		{name: "fs-usage-pid-string", steps: []ctHelperStep{start(501, `{"pid":"42"}`)}},
		{name: "fs-usage-params-array", steps: []ctHelperStep{start(501, `[42]`)}},
		{name: "fs-usage-bad-mode", steps: []ctHelperStep{start(501, `{"pid":42,"mode":"bad"}`)}},
		{name: "fs-usage-mode-quoted", steps: []ctHelperStep{start(501, `{"pid":42,"mode":"a\"b\n"}`)}},
		{name: "fs-usage-duration-too-long", steps: []ctHelperStep{start(501, `{"pid":42,"duration_ms":60001}`)}},
		{name: "fs-usage-duration-overflow", steps: []ctHelperStep{start(501, `{"pid":42,"duration_ms":9223372036855}`)}},
		{name: "fs-usage-start-stop", fsUsage: fsu, steps: []ctHelperStep{
			start(501, `{"pid":42,"mode":"pathname","duration_ms":1000}`), stop(501, "fsu-1"), stop(501, "fsu-1"),
		}},
		{name: "fs-usage-defaults", fsUsage: fsu, steps: []ctHelperStep{start(501, `{"pid":42}`), stop(501, "fsu-1")}},
		{name: "fs-usage-every-mode", fsUsage: fsu, steps: []ctHelperStep{
			start(501, `{"pid":1,"mode":"network"}`), start(501, `{"pid":1,"mode":"filesys"}`), start(501, `{"pid":1,"mode":"exec"}`),
			start(501, `{"pid":1,"mode":"diskio"}`), stop(0, "fsu-1"), stop(0, "fsu-2"), stop(0, "fsu-3"), stop(0, "fsu-4"),
		}},
		{name: "fs-usage-stop-other-uid", fsUsage: ctHelperStarter{Output: "open /tmp/secret\n"}, steps: []ctHelperStep{
			start(501, `{"pid":42,"duration_ms":10000}`), stop(502, "fsu-1"), stop(501, "fsu-1"),
			start(501, `{"pid":42,"duration_ms":10000}`), stop(0, "fsu-2"),
		}},
		{name: "fs-usage-stop-unknown", steps: []ctHelperStep{stop(501, "fsu-9")}},
		{name: "fs-usage-stop-empty", steps: []ctHelperStep{stop(501, "")}},
		{name: "fs-usage-stop-no-params", steps: []ctHelperStep{ctHelperCall(501, "helper.fs_usage.stop", "")}},
		{name: "fs-usage-stop-wrong-type", steps: []ctHelperStep{ctHelperCall(501, "helper.fs_usage.stop", `{"handle":1}`)}},
		{name: "fs-usage-starter-fails", fsUsage: ctHelperStarter{Error: `exec: "fs_usage": executable file not found in $PATH`}, steps: []ctHelperStep{
			start(501, `{"pid":42}`), start(501, `{"pid":42}`),
		}},
		{name: "net-capture-no-params", netCapture: true, steps: []ctHelperStep{nstart(501, "")}},
		{name: "net-capture-no-interface", netCapture: true, steps: []ctHelperStep{nstart(501, `{}`)}},
		{name: "net-capture-bad-interface", netCapture: true, steps: []ctHelperStep{nstart(501, `{"interface":"en0;rm","duration_ms":60001}`)}},
		{name: "net-capture-too-long", netCapture: true, steps: []ctHelperStep{nstart(501, `{"interface":"en0","duration_ms":60001}`)}},
		{name: "net-capture-negative-duration", netCapture: true, steps: []ctHelperStep{nstart(501, `{"interface":"en0","duration_ms":-5}`)}},
		{name: "net-capture-bad-snap-len", netCapture: true, steps: []ctHelperStep{nstart(501, `{"interface":"en0","snap_len":10}`)}},
		{name: "net-capture-bad-proto", netCapture: true, steps: []ctHelperStep{nstart(501, `{"interface":"en0","proto":"icmp"}`)}},
		{name: "net-capture-bad-host", netCapture: true, steps: []ctHelperStep{nstart(501, `{"interface":"en0","host":"bad host!"}`)}},
		{name: "net-capture-bad-port", netCapture: true, steps: []ctHelperStep{nstart(501, `{"interface":"en0","port":70000}`)}},
		{name: "net-capture-port-string", netCapture: true, steps: []ctHelperStep{nstart(501, `{"interface":"en0","port":"443"}`)}},
		{name: "net-capture-start-stop", netCapture: true, tcpdump: pcap, steps: []ctHelperStep{
			nstart(ctHelperSelf, ok), nstop(ctHelperSelf, "netcap-1"), nstop(ctHelperSelf, "netcap-1"),
		}},
		{name: "net-capture-handles-after-refusals", netCapture: true, tcpdump: pcap, steps: []ctHelperStep{
			nstart(ctHelperSelf, `{"interface":"en0;x"}`), nstart(ctHelperSelf, `{"interface":"lo0","proto":"UDP"}`), nstop(0, "netcap-2"),
		}},
		{name: "net-capture-stop-other-uid", netCapture: true, tcpdump: pcap, steps: []ctHelperStep{
			nstart(ctHelperSelf, `{"interface":"en0"}`), nstop(4242424, "netcap-1"), nstop(ctHelperSelf, "netcap-1"),
		}},
		{name: "net-capture-stop-unknown", netCapture: true, steps: []ctHelperStep{nstop(501, "netcap-7")}},
		{name: "net-capture-stop-empty", netCapture: true, steps: []ctHelperStep{nstop(501, "")}},
		{name: "net-capture-starter-fails", netCapture: true, tcpdump: ctHelperStarter{Error: "fork/exec tcpdump: permission denied"}, steps: []ctHelperStep{
			nstart(ctHelperSelf, `{"interface":"en0"}`),
		}},
	}
}

func ctHelperLaunchdScenarios() []ctHelperScenario {
	prep, exec := ctHelperPrepare, ctHelperExec
	onArg := func(verb string, fn func(h *fakeHost) proc.Result) func(w *world) {
		return func(w *world) {
			w.host.set(func(h *fakeHost) {
				h.hook = func(argv []string) (proc.Result, bool) {
					if len(argv) > 1 && argv[1] == verb {
						return fn(h), true
					}
					return proc.Result{}, false
				}
			})
		}
	}
	unloaded := func(w *world) { w.host.set(func(h *fakeHost) { h.loaded, h.disabled, h.pid = false, true, 0 }) }
	out := []ctHelperScenario{
		{name: "launchd-disable", steps: []ctHelperStep{prep(501, testLabel, "disable"), exec(501, "disable", 0)}},
		{name: "launchd-enable-bootstraps", setup: unloaded, steps: []ctHelperStep{prep(501, testLabel, "enable"), exec(501, "enable", 0)}},
		{name: "launchd-enable-loaded-only-enables", setup: func(w *world) { w.host.disabled = true }, steps: []ctHelperStep{
			prep(0, testLabel, "enable"), exec(0, "enable", 0),
		}},
		{name: "launchd-disable-unloaded-no-bootout", setup: func(w *world) { w.host.loaded = false }, steps: []ctHelperStep{
			prep(501, testLabel, "disable"), exec(501, "disable", 0),
		}},
		{name: "launchd-benign-policy-and-clutter", setup: func(w *world) {
			writeDenylist(w, "<string>com.other.*</string>", "<string>ZZZZZ99999</string>")
			writeSM(w, managedPrefsDir, "Label", "com.other.thing")
			w.fs.file(systemLaunchDaemonsDir+"/.hidden.plist", "garbage", 0, 0, 0o644)
			w.fs.file(systemLaunchDaemonsDir+"/notes.txt", "garbage", 0, 0, 0o644)
			w.host.detritus[testBundle] = true
		}, steps: []ctHelperStep{prep(501, testLabel, "disable")}},
		{name: "launchd-helper-tool-owned-by-app", setup: func(w *world) {
			tool := privilegedHelperToolsDir + "/com.example.agentd"
			w.fs.file(tool, "bin", 0, 0, 0o544)
			w.fs.rewrite(testPlist, daemonPlist(testLabel, tool, "<key>AssociatedBundleIdentifiers</key><string>com.example.app</string>"))
			w.host.jobProgram = tool
		}, steps: []ctHelperStep{prep(501, testLabel, "disable")}},
		{name: "launchd-helper-tool-ambiguous-owner", setup: func(w *world) {
			tool := privilegedHelperToolsDir + "/com.example.agentd"
			w.fs.file(tool, "bin", 0, 0, 0o544)
			w.fs.rewrite(testPlist, daemonPlist(testLabel, tool, "<key>AssociatedBundleIdentifiers</key><array><string>com.example.app</string><string>bad id!</string></array>"))
			w.fs.dir("/Applications/Copy.app/Contents", 0, 0, 0o755)
			w.fs.file("/Applications/Copy.app/Contents/Info.plist", infoPlist("COM.EXAMPLE.APP"), 0, 0, 0o644)
			w.host.jobProgram = tool
		}, steps: []ctHelperStep{prep(501, testLabel, "disable")}},
		{name: "launchd-token-single-use", steps: []ctHelperStep{prep(501, testLabel, "disable"), exec(501, "disable", 0), exec(501, "disable", 0)}},
		{name: "launchd-token-expiry", steps: []ctHelperStep{
			prep(501, testLabel, "disable"), exec(501, "disable", 0).after(tokenTTL), exec(501, "disable", 0),
		}},
		{name: "launchd-token-bound-to-uid-and-action", setup: func(w *world) { w.admin[600] = true }, steps: []ctHelperStep{
			prep(501, testLabel, "disable"), exec(600, "disable", 0), prep(501, testLabel, "disable"), exec(501, "enable", 1), exec(501, "disable", 1),
		}},
		{name: "launchd-token-evicts-oldest", steps: []ctHelperStep{
			prep(501, testLabel, "disable"), prep(501, testLabel, "disable").after(time.Second), prep(501, testLabel, "disable").after(time.Second),
			prep(501, testLabel, "disable").after(time.Second), prep(501, testLabel, "disable").after(time.Second),
			exec(501, "disable", 0), exec(501, "disable", 4),
		}},
		{name: "launchd-execute-reruns-checks", steps: []ctHelperStep{
			prep(501, testLabel, "disable"),
			exec(501, "disable", 0).then(func(w *world) { writeSM(w, managedPrefsDir, "Label", testLabel) }),
			prep(501, testLabel, "enable"),
		}},
		{name: "launchd-execute-program-made-writable", steps: []ctHelperStep{
			prep(501, testLabel, "enable"), exec(501, "enable", 0).then(func(w *world) { w.fs.chown(testProgram, 501, 20) }),
		}},
		{name: "launchd-execute-refuses-non-admin", steps: []ctHelperStep{
			prep(501, testLabel, "disable"), exec(501, "disable", 0).then(func(w *world) { w.admin[501] = false }),
		}},
		{name: "launchd-enable-skips-bootstrap-when-loaded", setup: unloaded, steps: []ctHelperStep{
			prep(501, testLabel, "enable"),
			exec(501, "enable", 0).then(onArg("enable", func(h *fakeHost) proc.Result { h.disabled, h.loaded, h.pid = false, true, 5; return proc.Result{} })),
		}},
		{name: "launchd-enable-another-job-loaded", setup: unloaded, steps: []ctHelperStep{
			prep(501, testLabel, "enable"),
			exec(501, "enable", 0).then(onArg("enable", func(h *fakeHost) proc.Result {
				h.disabled, h.loaded, h.jobPath = false, true, "/Library/LaunchDaemons/impostor.plist"
				return proc.Result{}
			})),
		}},
		{name: "launchd-enable-bootstrap-fails", setup: unloaded, steps: []ctHelperStep{
			prep(501, testLabel, "enable"),
			exec(501, "enable", 0).then(onArg("bootstrap", func(*fakeHost) proc.Result {
				return proc.Result{ExitCode: 5, Stderr: []byte("Bootstrap failed: 5: Input/output error")}
			})),
		}},
		{name: "launchd-enable-post-bootstrap-mismatch", setup: unloaded, steps: []ctHelperStep{
			prep(501, testLabel, "enable"),
			exec(501, "enable", 0).then(onArg("bootstrap", func(h *fakeHost) proc.Result { h.loaded, h.jobProgram = true, "/opt/other"; return proc.Result{} })),
		}},
		{name: "launchd-enable-fails", steps: []ctHelperStep{
			prep(501, testLabel, "enable"),
			exec(501, "enable", 0).then(onArg("enable", func(*fakeHost) proc.Result { return proc.Result{ExitCode: 1, Stderr: []byte("Not privileged\n")} })),
		}},
		{name: "launchd-disable-bootout-fails", steps: []ctHelperStep{
			prep(501, testLabel, "disable"),
			exec(501, "disable", 0).then(onArg("bootout", func(*fakeHost) proc.Result {
				return proc.Result{ExitCode: 5, Stderr: []byte("Boot-out failed: 5: Input/output error")}
			})),
		}},
		{name: "launchd-disable-bootout-gone", steps: []ctHelperStep{
			prep(501, testLabel, "disable"),
			exec(501, "disable", 0).then(onArg("bootout", func(h *fakeHost) proc.Result {
				h.loaded, h.pid = false, 0
				return proc.Result{ExitCode: 3, Stderr: []byte("Boot-out failed: 3: No such process")}
			})),
		}},
		{name: "launchd-disable-bootout-pending", steps: []ctHelperStep{
			prep(501, testLabel, "disable"),
			exec(501, "disable", 0).then(onArg("bootout", func(*fakeHost) proc.Result {
				return proc.Result{ExitCode: 36, Stderr: []byte("Boot-out failed: 36: Operation now in progress")}
			})),
		}},
		{name: "launchd-disable-fails", steps: []ctHelperStep{
			prep(501, testLabel, "disable"),
			exec(501, "disable", 0).then(onArg("disable", func(*fakeHost) proc.Result { return proc.Result{ExitCode: 1, Stderr: []byte("Not privileged\n")} })),
		}},
		{name: "launchd-disable-does-not-add-bootout", setup: func(w *world) { w.host.loaded = false }, steps: []ctHelperStep{
			prep(501, testLabel, "disable"),
			exec(501, "disable", 0).then(onArg("disable", func(h *fakeHost) proc.Result { h.disabled, h.loaded, h.pid = true, true, 3; return proc.Result{} })),
		}},
		{name: "launchd-enable-loaded-not-running", setup: unloaded, steps: []ctHelperStep{
			prep(501, testLabel, "enable"),
			exec(501, "enable", 0).then(func(w *world) {
				w.host.set(func(h *fakeHost) {
					h.hook = func(argv []string) (proc.Result, bool) {
						if len(argv) > 1 && argv[1] == "bootstrap" {
							h.loaded, h.pid = true, 0
							return proc.Result{}, true
						}
						if len(argv) > 2 && argv[1] == "print" && h.loaded && h.pid == 0 {
							return proc.Result{Stdout: []byte("system/" + h.label + " = {\n\tpath = " + h.jobPath + "\n\tstate = not running\n\tprogram = " + h.jobProgram + "\n}\n")}, true
						}
						return proc.Result{}, false
					}
				})
			}),
		}},
		{name: "launchd-one-change-in-flight", steps: []ctHelperStep{
			prep(501, testLabel, "disable"), func() ctHelperStep { s := exec(501, "disable", 0); s.hold = true; return s }(),
		}},
		{name: "launchd-unsupported-off-darwin", os: hostos.Linux, steps: []ctHelperStep{
			prep(0, testLabel, "disable"), exec(0, "disable", -1), exec(0, "enable", -1), ctHelperCall(0, MethodLaunchdPrepare, `{"label":1}`),
		}},
		{name: "launchd-params-invalid", steps: []ctHelperStep{
			ctHelperCall(501, MethodLaunchdPrepare, `{"label":"com.example.agentd","action":"disable","extra":1}`),
			ctHelperCall(501, MethodLaunchdPrepare, `{"label":"../../etc/x","action":"disable"}`),
			ctHelperCall(501, MethodLaunchdPrepare, `{"label":"com.example.agentd","action":"kickstart"}`),
			ctHelperCall(501, MethodLaunchdPrepare, ""),
			ctHelperCall(501, MethodLaunchdPrepare, "null"),
			ctHelperCall(501, MethodLaunchdPrepare, "[]"),
			ctHelperCall(501, MethodLaunchdPrepare, `"x"`),
			ctHelperCall(501, MethodLaunchdPrepare, `{"label":1,"action":"disable"}`),
			ctHelperCall(501, MethodLaunchdPrepare, `{"Label":"com.example.agentd","ACTION":"disable","label":"a"}`),
			ctHelperCall(501, MethodLaunchdPrepare, `{"label":"`+strings.Repeat("a.", 100)+`b","action":"disable"}`),
			ctHelperCall(501, MethodLaunchdDisable, `{"token":"x","label":"com.example.agentd"}`),
			ctHelperCall(501, MethodLaunchdDisable, `{"token":""}`),
			ctHelperCall(501, MethodLaunchdEnable, `{"token":"`+strings.Repeat("t", 65)+`"}`),
			ctHelperCall(501, MethodLaunchdEnable, ""),
			ctHelperCall(501, MethodLaunchdEnable, `{"token":true}`),
		}},
	}
	out = append(out, ctHelperRateLimitScenarios()...)
	out = append(out, ctHelperTargetChangedScenarios()...)
	for i, flags := range []string{"[  ] (0)", "[ legacy, curated ] (0x5)", "[ sandboxed ] (0x40)"} {
		f := flags
		out = append(out, ctHelperScenario{name: fmt.Sprintf("launchd-btm-known-flags-%d", i+1), setup: func(w *world) {
			w.host.btm = strings.Replace(testBTM, "[ legacy ] (0x1)", f, 1)
		}, steps: []ctHelperStep{prep(501, testLabel, "disable")}})
	}
	return out
}

func ctHelperRateLimitScenarios() []ctHelperScenario {
	missing := func(uid uint32) ctHelperStep { return ctHelperPrepare(uid, "com.example.missing", "disable") }
	var prep []ctHelperStep
	for range 31 {
		prep = append(prep, missing(501))
	}
	prep = append(prep, missing(0), missing(501).after(time.Minute))
	var change []ctHelperStep
	for i := range 11 {
		change = append(change, ctHelperExec(501, []string{"disable", "enable"}[i%2], -1))
	}
	change = append(change, ctHelperExec(501, "enable", -1).after(10*time.Minute))
	return []ctHelperScenario{
		{name: "launchd-prepare-rate-limit", steps: prep},
		{name: "launchd-change-rate-limit", steps: change},
	}
}

func ctHelperTargetChangedScenarios() []ctHelperScenario {
	cases := []struct {
		name   string
		action string
		loaded bool
		change func(w *world)
	}{
		{"plist-bytes", "disable", true, func(w *world) {
			w.fs.rewrite(testPlist, daemonPlist(testLabel, testProgram, "<key>RunAtLoad</key><true/>"))
		}},
		{"plist-inode", "disable", true, func(w *world) { w.fs.file(testPlist, daemonPlist(testLabel, testProgram, ""), 0, 0, 0o644) }},
		{"program", "disable", true, func(w *world) {
			other := testBundle + "/Contents/Library/LaunchServices/agentd2"
			w.fs.file(other, "bin", 0, 0, 0o755)
			w.fs.rewrite(testPlist, daemonPlist(testLabel, other, ""))
			w.host.set(func(h *fakeHost) { h.jobProgram = other })
		}},
		{"team-id", "disable", true, func(w *world) { w.host.set(func(h *fakeHost) { h.team = "ZYXWV98765" }) }},
		{"program-rewritten", "disable", true, func(w *world) { w.fs.rewrite(testProgram, "\xcf\xfa\xed\xfe\x07") }},
		{"program-replaced", "disable", true, func(w *world) { w.fs.file(testProgram, "\xcf\xfa\xed\xfe", 0, 0, 0o755) }},
		{"program-cdhash", "disable", true, func(w *world) {
			w.host.set(func(h *fakeHost) { h.cdhash[testProgram] = "fedcba9876543210fedcba9876543210fedcba98" })
		}},
		{"disable-loaded-after-prepare", "disable", false, func(w *world) { w.host.set(func(h *fakeHost) { h.loaded, h.pid = true, 9 }) }},
		{"enable-loaded-after-prepare", "enable", false, func(w *world) { w.host.set(func(h *fakeHost) { h.loaded, h.pid = true, 9 }) }},
		{"enable-unloaded-after-prepare", "enable", true, func(w *world) { w.host.set(func(h *fakeHost) { h.loaded = false }) }},
	}
	var out []ctHelperScenario
	for _, tc := range cases {
		loaded := tc.loaded
		out = append(out, ctHelperScenario{
			name:  "launchd-target-changed-" + tc.name,
			setup: func(w *world) { w.host.loaded = loaded },
			steps: []ctHelperStep{ctHelperPrepare(501, testLabel, tc.action), ctHelperExec(501, tc.action, 0).then(tc.change)},
		})
	}
	return out
}

var ctHelperSlugRE = regexp.MustCompile(`[^a-z0-9]+`)

// ctHelperLaunchdRefusalScenarios replays the launchd refusal table: both
// actions refuse with the case's reason and run nothing.
func ctHelperLaunchdRefusalScenarios() []ctHelperScenario {
	var out []ctHelperScenario
	for _, tc := range launchdRefusalCases {
		label := tc.label
		if label == "" {
			label = testLabel
		}
		out = append(out, ctHelperScenario{
			name:  "launchd-refuse-" + strings.Trim(ctHelperSlugRE.ReplaceAllString(strings.ToLower(tc.name), "-"), "-"),
			setup: tc.setup,
			steps: []ctHelperStep{ctHelperPrepare(tc.uid, label, "disable"), ctHelperPrepare(tc.uid, label, "enable")},
		})
	}
	return out
}
