package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/fsutil"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/hostwatch"
	"github.com/kaeawc/spectra/internal/jvm"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
)

// pageToken is the SDK's pagination cursor payload; gob names the type, so the
// bytes match what the SDK encodes.
type pageToken struct{ LastUID string }

func ctProtoCursor(uid string) string {
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(pageToken{LastUID: uid}); err != nil {
		panic(err)
	}
	return base64.URLEncoding.EncodeToString(buf.Bytes())
}

// The protocol cases of resources, prompts, completion and subscriptions
// (contract/cases/mcp/{resources,prompts,completion,subscribe,listen}-*): the
// methods the SDK server answers with Spectra's static surface. They record
// the list, read, get, complete and subscribe wire shapes, error codes and
// wording, and the 2026-07-28 forms. The Rust replay is
// crates/mcp/tests/contract.rs.

// ctProtoReq is a request line; params "" leaves the member out.
func ctProtoReq(id int, method, params string) string {
	if params == "" {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q}`, id, method)
	}
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":%s}`, id, method, params)
}

// ctProtoList is the requests every paginated list method answers alike.
func ctProtoList(method, afterFirst string) []string {
	cursor := func(uid string) string { return fmt.Sprintf(`{"cursor":%q}`, ctProtoCursor(uid)) }
	return ctMCPSession(
		ctProtoReq(1, method, ""),
		ctProtoReq(2, method, "null"),
		ctProtoReq(3, method, "{}"),
		ctProtoReq(4, method, `{"cursor":""}`),
		ctProtoReq(5, method, `{"cursor":null}`),
		ctProtoReq(6, method, `{"cursor":"abc"}`),
		ctProtoReq(7, method, `{"cursor":"!!"}`),
		ctProtoReq(8, method, `{"cursor":5}`),
		ctProtoReq(9, method, "[]"),
		ctProtoReq(10, method, `"x"`),
		ctProtoReq(11, method, cursor(afterFirst)),
		ctProtoReq(12, method, cursor("~")),
		ctProtoReq(13, method, cursor("")),
		ctProtoReq(14, method, `{"_meta":{"progressToken":7},"cursor":""}`),
		ctProtoReq(15, method, `{"_meta":5}`),
		ctProtoReq(16, method, `{"cursor":"<a&b>"}`),
	)
}

func ctProtoPlainCases(cases map[string][]string) {
	cases["resources-list"] = ctProtoList("resources/list", "spectra://capabilities")
	cases["resources-templates-list"] = ctProtoList("resources/templates/list", "spectra://artifact/{kind}/{id}")
	cases["prompts-list"] = ctProtoList("prompts/list", "incident-triage")
	cases["resources-list-before-initialize"] = []string{
		ctProtoReq(1, "resources/list", ""),
		ctProtoReq(2, "prompts/list", ""),
		ctProtoReq(3, "prompts/get", `{"name":"incident-triage"}`),
		ctProtoReq(4, "resources/read", `{"uri":"spectra://capabilities"}`),
		ctProtoReq(5, "completion/complete", `{"ref":{"type":"ref/prompt","name":"incident-triage"},"argument":{"name":"x","value":""}}`),
		ctProtoReq(6, "resources/templates/list", ""),
		ctMCPInit("2025-11-25"),
		ctProtoReq(7, "resources/list", "{}"),
	}
	cases["resources-read"] = ctMCPSession(
		ctProtoReq(1, "resources/read", `{"uri":"spectra://capabilities"}`),
		ctProtoReq(2, "resources/read", `{"uri":"spectra://workflows/debugging"}`),
		ctProtoReq(3, "resources/read", `{"uri":"spectra://capabilities","extra":true,"_meta":{"progressToken":"p"}}`),
		ctProtoReq(4, "resources/read", `{"uri":"spectra://nope"}`),
		ctProtoReq(5, "resources/read", `{"uri":""}`),
		ctProtoReq(6, "resources/read", `{}`),
		ctProtoReq(7, "resources/read", `{"uri":"<a&b> é"}`),
		ctProtoReq(8, "resources/read", `{"uri":"spectra://capabilities/"}`),
		ctProtoReq(9, "resources/read", `{"uri":"SPECTRA://CAPABILITIES"}`),
		ctProtoReq(10, "resources/read", `{"uri":"spectra://artifact/nope/x.txt"}`),
		ctProtoReq(11, "resources/read", `{"uri":"spectra://artifact/sample/.hidden"}`),
		ctProtoReq(12, "resources/read", `{"uri":"spectra://artifact/sample/a/b"}`),
		ctProtoReq(13, "resources/read", `{"uri":"spectra://artifact/heap"}`),
		ctProtoReq(14, "resources/read", `{"uri":5}`),
		ctProtoReq(15, "resources/read", `{"uri":null}`),
		ctProtoReq(16, "resources/read", ""),
		ctProtoReq(17, "resources/read", "null"),
		ctProtoReq(18, "resources/read", "[]"),
		ctProtoReq(19, "resources/read", `"spectra://capabilities"`),
		ctProtoReq(20, "resources/read", `{"uri":"spectra://capabilities","uri":"spectra://workflows/debugging"}`),
		ctProtoReq(21, "resources/read", `{"URI":"spectra://capabilities"}`),
	)
	cases["prompts-get"] = ctMCPSession(
		ctProtoReq(1, "prompts/get", `{"name":"incident-triage","arguments":{"target":"Safari"}}`),
		ctProtoReq(2, "prompts/get", `{"name":"incident-triage"}`),
		ctProtoReq(3, "prompts/get", `{"name":"incident-triage","arguments":{}}`),
		ctProtoReq(4, "prompts/get", `{"name":"incident-triage","arguments":null}`),
		ctProtoReq(5, "prompts/get", `{"name":"jvm-memory-debug","arguments":{"pid":"4242","extra":"x"}}`),
		ctProtoReq(6, "prompts/get", `{"name":"baseline-diff-review","arguments":{"id_b":"snap-2","id_a":"snap-1"}}`),
		ctProtoReq(7, "prompts/get", `{"name":"incident-triage","arguments":{"target":"<a&b> é \"q\" \\ \n\t\u0001"}}`),
		ctProtoReq(8, "prompts/get", `{"name":"incident-triage","arguments":{"":"empty key","z":"","a":"1"}}`),
		ctProtoReq(9, "prompts/get", `{"name":"nope"}`),
		ctProtoReq(10, "prompts/get", `{"name":""}`),
		ctProtoReq(11, "prompts/get", `{}`),
		ctProtoReq(12, "prompts/get", `{"name":"<a&b> é"}`),
		ctProtoReq(13, "prompts/get", `{"name":5}`),
		ctProtoReq(14, "prompts/get", `{"name":"incident-triage","arguments":[1]}`),
		ctProtoReq(15, "prompts/get", `{"name":"incident-triage","arguments":{"target":5}}`),
		ctProtoReq(16, "prompts/get", `{"name":"incident-triage","arguments":{"target":"a","pid":true}}`),
		ctProtoReq(17, "prompts/get", `{"name":"incident-triage","arguments":"x"}`),
		ctProtoReq(18, "prompts/get", ""),
		ctProtoReq(19, "prompts/get", "null"),
		ctProtoReq(20, "prompts/get", "[]"),
		ctProtoReq(21, "prompts/get", `{"name":"incident-triage","arguments":{"target":"a","target":"b"}}`),
		ctProtoReq(22, "prompts/get", `{"name":"Incident-Triage"}`),
		ctProtoReq(23, "prompts/get", `{"name":"incident-triage","arguments":{"target":null}}`),
	)
	cases["resources-2026-07-28"] = []string{
		ctMCPInit("2026-07-28"), ctMCPInitialized,
		ctProtoReq(1, "resources/list", ""),
		ctProtoReq(2, "resources/templates/list", ""),
		ctProtoReq(3, "resources/read", `{"uri":"spectra://capabilities"}`),
		ctProtoReq(4, "resources/read", `{"uri":"spectra://nope"}`),
		ctProtoReq(5, "prompts/list", ""),
		ctProtoReq(6, "prompts/get", `{"name":"incident-triage","arguments":{"target":"x"}}`),
		ctProtoReq(7, "prompts/get", `{"name":"nope"}`),
		ctProtoReq(8, "completion/complete", `{"ref":{"type":"ref/resource","uri":"spectra://artifact/{kind}/{id}"},"argument":{"name":"kind","value":"s"}}`),
	}
	// A value in the SDK's decode error is cut at 32 bytes, wherever that falls.
	pad := `"pad":"` + strings.Repeat("x", 40) + `"`
	multi := `"pad":"` + strings.Repeat("é", 20) + `"`
	cases["resources-decode-errors"] = ctMCPSession(
		ctProtoReq(1, "resources/read", `{"uri":5,`+pad+`}`),
		ctProtoReq(2, "resources/read", `{"uri":5,`+multi+`}`),
		ctProtoReq(3, "resources/list", `{"cursor":true,`+pad+`}`),
		ctProtoReq(4, "resources/templates/list", `{"cursor":{"a":1},`+pad+`}`),
		ctProtoReq(5, "prompts/list", `{"cursor":[1,2,3],`+pad+`}`),
		ctProtoReq(6, "prompts/get", `{"name":"x","arguments":{"a":1,`+pad+`}}`),
		ctProtoReq(7, "prompts/get", `{"arguments":{"a":"b","c":{"d":1}},`+pad+`,"name":"x"}`),
		ctProtoReq(8, "resources/read", `{"requestState":5,"uri":"spectra://capabilities"}`),
		ctProtoReq(9, "resources/read", `{"uri":"spectra://capabilities","requestState":"state","inputResponses":{}}`),
		ctProtoReq(10, "resources/read", `{"uri":5,"uri":"spectra://capabilities"}`),
		ctProtoReq(11, "resources/read", `{"uri":"spectra://capabilities","uri":5}`),
		ctProtoReq(12, "resources/read", `{"_meta":[],"uri":5}`),
		ctProtoReq(13, "completion/complete", `{"ref":{"type":"ref/prompt","name":"incident-triage"},"argument":{"name":"pid","value":5,`+pad+`}}`),
		ctProtoReq(14, "completion/complete", `{"ref":{"type":"ref/prompt","uri":"x"},"argument":{"name":"pid","value":""}}`),
		ctProtoReq(15, "completion/complete", `{"ref":{"type":"ref/resource"},"argument":{"name":"kind","value":"s"}}`),
		ctProtoReq(16, "completion/complete", `{"ref":{},"argument":{"name":"kind","value":"s"}}`),
		ctProtoReq(17, "completion/complete", `{"argument":{"name":"x","value":5},"ref":{"type":"ref/prompt","name":"incident-triage"}}`),
		ctProtoReq(18, "completion/complete", `{"argument":{"name":5,"value":5},"ref":{"type":5}}`),
		ctProtoReq(19, "completion/complete", `{"ref":{"type":"ref/prompt","name":"incident-triage"},"argument":{"name":"x","value":""},"context":{"arguments":{"a":"b","c":null}},"_meta":{"progressToken":1}}`),
	)
	ctProtoCompletionPlain(cases)
	ctProtoSubscribePlain(cases)
}

func ctProtoComplete(id int, ref, name, value, ctxArgs string) string {
	p := fmt.Sprintf(`{"ref":%s,"argument":{"name":%q,"value":%q}`, ref, name, value)
	if ctxArgs != "" {
		p += `,"context":{"arguments":` + ctxArgs + `}`
	}
	return ctProtoReq(id, "completion/complete", p+"}")
}

const (
	ctProtoTemplateRef = `{"type":"ref/resource","uri":"spectra://artifact/{kind}/{id}"}`
	ctProtoTriageRef   = `{"type":"ref/prompt","name":"incident-triage"}`
)

func ctProtoCompletionPlain(cases map[string][]string) {
	cases["completion-errors"] = ctMCPSession(
		ctProtoReq(1, "completion/complete", ""),
		ctProtoReq(2, "completion/complete", "null"),
		ctProtoReq(3, "completion/complete", "{}"),
		ctProtoReq(4, "completion/complete", `{"ref":null,"argument":{"name":"x","value":""}}`),
		ctProtoReq(5, "completion/complete", `{"ref":{"type":"ref/prompt","name":"incident-triage"}}`),
		ctProtoReq(6, "completion/complete", `{"ref":{"type":"ref/prompt","name":"incident-triage"},"argument":{"name":"","value":"x"}}`),
		ctProtoReq(7, "completion/complete", `{"ref":{"type":"ref/prompt","name":"incident-triage"},"argument":{"value":"x"}}`),
		ctProtoReq(8, "completion/complete", `{"ref":5,"argument":{"name":"x","value":""}}`),
		ctProtoReq(9, "completion/complete", `{"ref":{"type":5},"argument":{"name":"x","value":""}}`),
		ctProtoReq(10, "completion/complete", `{"ref":{"type":"ref/prompt"},"argument":{"name":5,"value":""}}`),
		ctProtoReq(11, "completion/complete", `{"ref":{"type":"ref/prompt"},"argument":{"name":"x","value":5}}`),
		ctProtoReq(12, "completion/complete", `{"ref":{"type":"ref/prompt"},"argument":[]}`),
		ctProtoReq(13, "completion/complete", `{"ref":{"type":"ref/prompt","name":"incident-triage"},"argument":{"name":"x","value":""},"context":{"arguments":{"a":1}}}`),
		ctProtoReq(14, "completion/complete", `{"ref":{"type":"ref/prompt","name":"incident-triage"},"argument":{"name":"x","value":""},"context":[]}`),
		ctProtoReq(15, "completion/complete", `[]`),
		ctProtoReq(16, "completion/complete", `{"ref":{"type":"ref/prompt","name":7},"argument":{"name":"x","value":""}}`),
		ctProtoReq(17, "completion/complete", `{"ref":{"type":"ref/prompt","name":"incident-triage"},"argument":{"name":"x","value":""},"context":{"arguments":null}}`),
	)
	cases["completion-plain"] = ctMCPSession(
		ctProtoComplete(1, ctProtoTriageRef, "no_such_arg", "1", ""),
		ctProtoComplete(2, `{"type":"ref/unknown"}`, "pid", "", ""),
		ctProtoComplete(3, `{"type":"ref/resource","uri":"spectra://capabilities"}`, "kind", "", ""),
		ctProtoComplete(4, `{"type":"ref/resource"}`, "kind", "", ""),
		ctProtoComplete(5, ctProtoTemplateRef, "kind", "", ""),
		ctProtoComplete(6, ctProtoTemplateRef, "kind", "s", ""),
		ctProtoComplete(7, ctProtoTemplateRef, "kind", "f", ""),
		ctProtoComplete(8, ctProtoTemplateRef, "kind", "x", ""),
		ctProtoComplete(9, ctProtoTemplateRef, "kind", "S", ""),
		ctProtoComplete(10, ctProtoTemplateRef, "id", "", ""),
		ctProtoComplete(11, ctProtoTemplateRef, "id", "", `{"kind":"../x"}`),
		ctProtoComplete(12, ctProtoTemplateRef, "id", "", `{"kind":"nope"}`),
		ctProtoComplete(13, ctProtoTemplateRef, "other", "", `{"kind":"sample"}`),
		ctProtoComplete(14, ctProtoTriageRef, "kind", "s", ""),
		ctProtoComplete(15, `{"type":"ref/prompt","name":"unknown-prompt"}`, "target", "", ""),
		ctProtoComplete(16, `{"type":"ref/resource","uri":"spectra://artifact/{kind}/{id}","name":"x"}`, "kind", "sa", ""),
		ctProtoComplete(17, ctProtoTemplateRef, "kind", "<a&b>", ""),
		ctProtoComplete(18, `{"type":"ref/prompt","name":"incident-triage"}`, "roots", "relative/path", ""),
		ctProtoComplete(19, `{"type":"ref/prompt","name":"incident-triage"}`, "under", "relative", ""),
	)
}

func ctProtoSubscribePlain(cases map[string][]string) {
	for _, version := range []string{"2025-11-25", "2026-07-28"} {
		cases["subscribe-"+version] = []string{
			ctMCPInit(version), ctMCPInitialized,
			ctProtoReq(1, "resources/subscribe", `{"uri":"spectra://capabilities"}`),
			ctProtoReq(2, "resources/subscribe", `{"uri":"spectra://capabilities"}`),
			ctProtoReq(3, "resources/subscribe", `{"uri":"spectra://workflows/debugging"}`),
			ctProtoReq(4, "resources/subscribe", `{"uri":"spectra://nope"}`),
			ctProtoReq(5, "resources/subscribe", `{"uri":""}`),
			ctProtoReq(6, "resources/subscribe", `{"uri":"<a&b> é\"x"}`),
			ctProtoReq(7, "resources/subscribe", `{"uri":"spectra://artifact/sample/x.txt"}`),
			ctProtoReq(8, "resources/subscribe", `{}`),
			ctProtoReq(9, "resources/subscribe", `{"uri":5}`),
			ctProtoReq(10, "resources/subscribe", ""),
			ctProtoReq(11, "resources/subscribe", "null"),
			ctProtoReq(12, "resources/subscribe", "[]"),
			ctProtoReq(13, "resources/unsubscribe", `{"uri":"spectra://capabilities"}`),
			ctProtoReq(14, "resources/unsubscribe", `{"uri":"spectra://capabilities"}`),
			ctProtoReq(15, "resources/unsubscribe", `{"uri":"spectra://nope"}`),
			ctProtoReq(16, "resources/unsubscribe", `{}`),
			ctProtoReq(17, "resources/unsubscribe", `{"uri":5}`),
			ctProtoReq(18, "resources/unsubscribe", ""),
			ctProtoReq(19, "resources/unsubscribe", "null"),
			`{"jsonrpc":"2.0","method":"resources/subscribe","params":{"uri":"spectra://capabilities"}}`,
			ctProtoReq(20, "ping", ""),
		}
	}
	cases["subscribe-before-initialize"] = []string{
		ctProtoReq(1, "resources/subscribe", `{"uri":"spectra://capabilities"}`),
		ctProtoReq(2, "resources/subscribe", `{"uri":"spectra://nope"}`),
		ctProtoReq(3, "resources/unsubscribe", `{"uri":"spectra://capabilities"}`),
		ctProtoReq(4, "subscriptions/listen", `{"notifications":{}}`),
		ctMCPInit("2025-11-25"),
		ctProtoReq(5, "resources/subscribe", `{"uri":"spectra://workflows/debugging"}`),
	}
}

// The fixture cases: sessions whose host matters. Each runs with its artifact
// store, home directory, process table, JVM list, snapshot store and daemon
// the Rust replay rebuilds from case.json's host, root/ and calls.json.

// ctProtoDir is where the directory-completion fixtures live: a fixed path,
// because completions echo the typed prefix, so the same bytes record on
// every machine. It is created and removed around each case.
const ctProtoDir = "/tmp/spectra-mcp-contract"

// ctProtoSnapshot is one stored snapshot the replay seeds its store with.
type ctProtoSnapshot struct {
	ID          string `json:"id"`
	MachineUUID string `json:"machine_uuid"`
	TakenAt     string `json:"taken_at"`
	Kind        string `json:"kind"`
	JSON        string `json:"json"`
}

// ctProtoSample is the host sample the recording's local sampler returns.
type ctProtoSample struct {
	At             string  `json:"at"`
	NCPU           int     `json:"ncpu"`
	Load1          float64 `json:"load1"`
	Load5          float64 `json:"load5"`
	Load15         float64 `json:"load15"`
	MemoryPressure string  `json:"memory_pressure"`
	SwapUsedMB     float64 `json:"swap_used_mb"`
	MemFreePct     float64 `json:"mem_free_pct"`
	DataFreeGB     float64 `json:"data_free_gb"`
	Thermal        bool    `json:"thermal_throttled"`
}

// ctProtoDaemon is a daemon the recording's connector reaches: its current
// sample and the alerts (as the daemon's JSON writes them).
type ctProtoDaemon struct {
	Sample ctProtoSample `json:"sample"`
	Alerts []string      `json:"alerts"`
}

// ctProtoHost is case.json's host.
type ctProtoHost struct {
	// ArtifactDir is where root/ holds the artifact store.
	ArtifactDir string `json:"artifact_dir,omitempty"`
	// Links are the symlinks of the artifact store: path -> target.
	Home      string            `json:"home,omitempty"`
	Snapshots []ctProtoSnapshot `json:"snapshots,omitempty"`
	// Sample is what a host without a daemon samples.
	Sample *ctProtoSample `json:"sample,omitempty"`
	// Daemon is a running daemon; nil is none running.
	Daemon *ctProtoDaemon `json:"daemon,omitempty"`
	// Samples are the host samples the "#sample <name>" directives push on the
	// daemon's stream.
	Samples map[string]ctProtoSample `json:"samples,omitempty"`
	// EOFWaitMS is how long a session whose input closed waits for open calls.
	EOFWaitMS int64 `json:"eof_wait_ms,omitempty"`
	// Extra is how many more lines a request line writes after its reply.
	Extra map[string]int `json:"extra,omitempty"`
}

// ctProtoRoot writes (or checks) files and symlinks under the case's root/ and
// returns the root.
func ctProtoRoot(t *testing.T, c contracttest.Case, files, links map[string]string) string {
	t.Helper()
	root := filepath.Join(c.Dir, "root")
	for _, name := range ctProtoSorted(files) {
		path := filepath.Join(root, filepath.FromSlash(name))
		if *contracttest.Update {
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := fsutil.WriteFileAtomic(path, []byte(files[name]), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path) // #nosec G304 -- path is under contract/cases
		if err != nil {
			t.Fatalf("%s: %v (write it with -contract-update)", path, err)
		}
		if string(got) != files[name] {
			t.Fatalf("%s no longer matches the test fixture; rewrite it with -contract-update", path)
		}
	}
	for _, name := range ctProtoSorted(links) {
		path := filepath.Join(root, filepath.FromSlash(name))
		if *contracttest.Update {
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			_ = os.Remove(path)
			if err := os.Symlink(links[name], path); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.Readlink(path)
		if err != nil || got != links[name] {
			t.Fatalf("%s -> %q, %v; want %q (rewrite it with -contract-update)", path, got, err, links[name])
		}
	}
	return root
}

func ctProtoSorted(m map[string]string) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// ctProtoStore copies files and symlinks into a fresh real artifact store
// (directories 0700, files 0600) and returns its path.
func ctProtoStore(t *testing.T, files, links map[string]string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "artifacts")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range ctProtoSorted(files) {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(files[name]), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range ctProtoSorted(links) {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(links[name], path); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// ctProtoFixed fixes the directory and the home a case uses and removes them
// afterwards.
func ctProtoFixed(t *testing.T, tree map[string]string) {
	t.Helper()
	_ = os.RemoveAll(ctProtoDir)
	t.Cleanup(func() { _ = os.RemoveAll(ctProtoDir) })
	for _, name := range ctProtoSorted(tree) {
		path := filepath.Join(ctProtoDir, filepath.FromSlash(name))
		if strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(path, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(tree[name]), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// ctProtoSampleFrom is the daemon's Sample for a recorded one.
func ctProtoSampleFrom(s ctProtoSample) hostwatch.Sample {
	at, err := time.Parse(time.RFC3339Nano, s.At)
	if err != nil {
		panic(err)
	}
	return hostwatch.Sample{At: at, NCPU: s.NCPU, Load1: s.Load1, Load5: s.Load5, Load15: s.Load15, MemoryPressure: s.MemoryPressure,
		SwapUsedMB: s.SwapUsedMB, MemFreePct: s.MemFreePct, DataFreeGB: s.DataFreeGB, ThermalThrottled: s.Thermal}
}

// ctProtoDaemonClient answers the requests of a daemon that runs.
type ctProtoDaemonClient struct {
	*fakeStreamClient
	d      ctProtoDaemon
	alerts []hostwatch.Alert
}

func (c *ctProtoDaemonClient) Current(context.Context) (hostwatch.Sample, []hostwatch.Alert, error) {
	return ctProtoSampleFrom(c.d.Sample), c.alerts, nil
}

func (c *ctProtoDaemonClient) Alerts(context.Context, string, int) ([]hostwatch.Alert, error) {
	return c.alerts, nil
}

// ctProtoSetup wires a case's host into the recording server. The daemon is
// not running unless the host has one; the local sampler answers the host's
// sample; a stream a running daemon opens never delivers.
func ctProtoSetup(host *ctProtoHost, files, links map[string]string, procs map[string]string, jvms string) func(*testing.T, contracttest.Case, *Collectors, *Server) {
	return ctProtoSetupStream(host, files, links, procs, jvms, nil)
}

// ctProtoSetupStream is ctProtoSetup with the daemon's stream a test drives
// (events and samples through stream), instead of one that never delivers.
func ctProtoSetupStream(host *ctProtoHost, files, links map[string]string, procs map[string]string, jvms string, stream *fakeStream) func(*testing.T, contracttest.Case, *Collectors, *Server) {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, srv *Server) {
		t.Helper()
		all := map[string]string{}
		if host.ArtifactDir != "" {
			dir := ctProtoStore(t, files, links)
			srv.SetArtifactDir(dir)
			for name, content := range files {
				all[strings.TrimPrefix(host.ArtifactDir, "/")+"/"+name] = content
			}
		}
		if host.Home != "" {
			t.Setenv("HOME", host.Home)
		}
		var rootLinks map[string]string
		if len(links) > 0 {
			rootLinks = map[string]string{}
			for name, target := range links {
				rootLinks[strings.TrimPrefix(host.ArtifactDir, "/")+"/"+name] = target
			}
		}
		for name, content := range procs {
			all[name] = content
		}
		if len(all) > 0 || len(rootLinks) > 0 {
			root := ctProtoRoot(t, c, all, rootLinks)
			if len(procs) > 0 {
				cols.Processes = ctProtoProcs{root: root}
			}
		}
		if jvms != "" {
			rec := &contracttest.Recorder{Inner: ctProtoJVMFake(jvms)}
			cols.JVMs = ctProtoJVMs{run: ctJVMRunner(rec)}
			t.Cleanup(func() { rec.SaveSorted(t, c) })
		}
		srv.eofWait = time.Duration(host.EOFWaitMS) * time.Millisecond
		if host.EOFWaitMS == 0 {
			srv.eofWait = 200 * time.Millisecond
		}
		srv.SetDaemonConnector(func(context.Context) (daemonWatchClient, bool) {
			if host.Daemon == nil {
				return nil, false
			}
			var alerts []hostwatch.Alert
			for _, raw := range host.Daemon.Alerts {
				var a hostwatch.Alert
				if err := json.Unmarshal([]byte(raw), &a); err != nil {
					panic(err)
				}
				alerts = append(alerts, a)
			}
			f := stream
			if f == nil {
				f = newFakeStream()
			}
			return &ctProtoDaemonClient{fakeStreamClient: &fakeStreamClient{f}, d: *host.Daemon, alerts: alerts}, true
		})
		if stream != nil {
			// A notification follows the event it answers at once.
			srv.liveCfg.alertDebounce = time.Millisecond
			srv.liveCfg.healthMinInterval = time.Millisecond
		}
		srv.liveCfg.sampleLocal = func(context.Context) (hostwatch.Sample, error) {
			if host.Sample == nil {
				return hostwatch.Sample{}, errors.New("no host sample")
			}
			return ctProtoSampleFrom(*host.Sample), nil
		}
	}
}

// ctProtoProcs lists the Linux /proc tree under root, as the server's
// process collector does for a Linux host.
type ctProtoProcs struct {
	root string
	ProcessCollector
}

func (p ctProtoProcs) CollectProcesses(ctx context.Context, _ process.CollectOptions) []process.Info {
	return process.CollectAll(ctx, process.CollectOptions{
		OS: hostos.Linux, ProcFS: filepath.Join(p.root, "proc"), PageSize: 4096,
		Now: func() time.Time { return reportNow }, MemoryBytes: func() uint64 { return 0 },
		LookupUser: func(int) (string, error) { return "", errors.New("no passwd") },
	})
}

// ctProtoJVMs lists JVMs through jvm.CollectAll over a replayed runner.
type ctProtoJVMs struct {
	JVMCollector
	run jvm.CmdRunner
}

func (j ctProtoJVMs) CollectJVMs(ctx context.Context, opts jvm.CollectOptions) []jvm.Info {
	opts.CmdRunner = j.run
	return jvm.CollectAll(ctx, opts)
}

// ctProtoJVMFake answers jps with the given listing; every other command
// fails, so a JVM is its pid and main class.
func ctProtoJVMFake(jps string) proc.Runner {
	fake := proc.NewFake()
	fake.OnExact("jps", []string{"-l"}, proc.Response{Result: proc.Result{Stdout: []byte(jps)}})
	return fake
}

// ctProtoProcTree is a /proc tree of the processes pid -> comm. btime is
// fixed, so start times do not move.
func ctProtoProcTree(procs map[int]string) map[string]string {
	files := map[string]string{"proc/stat": "cpu  1 2 3 4\nbtime 1795248000\nprocesses 900\n"}
	for pid, comm := range procs {
		p := fmt.Sprintf("proc/%d/", pid)
		files[p+"stat"] = fmt.Sprintf("%d (%s) S 1 %d %d 0 -1 4194560 100 0 0 0 5 6 0 0 20 0 1 0 %d 1048576 100 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0\n", pid, comm, pid, pid, 12000000+pid)
		files[p+"cmdline"] = "/usr/bin/" + comm + "\x00"
		files[p+"status"] = fmt.Sprintf("Name:\t%s\nState:\tS (sleeping)\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n", comm)
	}
	return files
}
