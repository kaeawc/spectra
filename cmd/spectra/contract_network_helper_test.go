package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/artifact"
	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/netcap"
)

// The network helper cases run `spectra network firewall` and `spectra
// network capture start|stop` through dispatch with the helper client
// answering from a script (helper.json), the artifact manifest read from the
// case tree and its writes logged to mutations.json, and `stop --summarize`
// reading its pcap from the tree. Every path is under the contract home.
// Replayed by crates/cli/tests/contract.rs.

const ctNetCapDir = contractMacHome + "/.spectra/netcap"

// ctNetCapScenario is one recorded command.
type ctNetCapScenario struct {
	name   string
	args   []string
	helper []ctHelperExchange
	// files are the case tree's readable files; denied ones cannot be read.
	files  map[string]string
	denied []string
	// noHome runs without $HOME: no manifest.
	noHome bool
}

// ctNetCapRecorder is the manifest Manager with the case tree standing in
// for the disk Manager.Record stats a record's path on.
type ctNetCapRecorder struct {
	inner artifact.Recorder
	fsys  ctFS
}

func (r ctNetCapRecorder) Record(ctx context.Context, rec artifact.Record) (artifact.Record, error) {
	if rec.SizeBytes == 0 && rec.Path != "" {
		if info, err := r.fsys.Stat(rec.Path); err == nil && !info.IsDir() {
			rec.SizeBytes = info.Size()
		}
	}
	return r.inner.Record(ctx, rec)
}

// ctNetCapSeams points the network helper commands at h, the tree and log.
func ctNetCapSeams(h *ctHelperClient, now time.Time, fsys ctFS, log *[]ctNativeOp) func() {
	origStart, origStop, origRules, origSum := networkCaptureStart, networkCaptureStop, networkFirewallRules, networkCaptureSummarize
	origCache, origArtifacts := cacheStores, artifactRecorder
	networkCaptureStart, networkCaptureStop, networkFirewallRules = h.NetCaptureStart, h.NetCaptureStop, h.FirewallRules
	networkCaptureSummarize = func(path string, limit int) (netcap.PCAPSummary, error) {
		data, err := fsys.ReadFile(path)
		if err != nil {
			return netcap.PCAPSummary{}, fmt.Errorf("open pcap: %w", err)
		}
		return netcap.SummarizePCAP(bytes.NewReader(data), limit)
	}
	// As initArtifactRecorder: no home, no manifest.
	cacheStores, artifactRecorder = nil, nil
	if path, err := artifact.DefaultManifestPath(); err == nil {
		m := artifact.NewManager(&ctSampleManifest{path: path, fsys: fsys, log: log}, clock.NewFake(now))
		artifactRecorder = ctNetCapRecorder{inner: m, fsys: fsys}
	}
	return func() {
		networkCaptureStart, networkCaptureStop, networkFirewallRules, networkCaptureSummarize = origStart, origStop, origRules, origSum
		cacheStores, artifactRecorder = origCache, origArtifacts
	}
}

// ctNetCapRun records sc through dispatch.
func ctNetCapRun(t *testing.T, kind string, sc ctNetCapScenario) {
	t.Helper()
	c := contracttest.New(t, kind, sc.name)
	defer withContractLocal(t)()
	defer withContractHostOS(hostos.Darwin)()
	t.Setenv("SPECTRA_DEBUG", "")
	env := map[string]string{"HOME": contractMacHome}
	if sc.noHome {
		env["HOME"] = ""
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	tree := newCtTree("/")
	for p, body := range sc.files {
		tree.text(p, body)
	}
	for _, p := range sc.denied {
		tree.add(ctNode{Path: p, Type: "file", Size: 1, Denied: true})
	}
	h := &ctHelperClient{script: sc.helper}
	var log []ctNativeOp
	defer ctNetCapSeams(h, contractProcTime(t), ctFS{tree}, &log)()
	c.Input(t, map[string]any{"args": sc.args, "os": "darwin", "now": contractProcNow, "tz_offset": contractProcTZ, "env": env})
	tree.write(t, c)
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(sc.args) })
	h.save(t, c)
	mb, err := jsonIndent(log)
	if err != nil {
		t.Fatal(err)
	}
	caseFile(t, c, "mutations.json", mb)
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
}

// TestContractNetworkFirewallCases records `spectra network firewall`, raw
// and JSON: rules with and without a trailing newline, no rules, a null or
// missing result, other result fields, a missing, rate-limited and failing
// helper, and flag errors.
func TestContractNetworkFirewallCases(t *testing.T) {
	rules := map[string]any{"raw_rules": "block drop in all\npass out quick all keep state\n", "count": 2}
	scenarios := []ctNetCapScenario{
		{name: "text", args: []string{"network", "firewall"}, helper: []ctHelperExchange{ctHelperOK(t, rules)}},
		{name: "json", args: []string{"network", "firewall", "--json"}, helper: []ctHelperExchange{ctHelperOK(t, rules)}},
		{name: "text-no-newline", args: []string{"network", "firewall"}, helper: []ctHelperExchange{ctHelperRaw(`{"raw_rules":"pass all"}`)}},
		{name: "text-empty", args: []string{"network", "firewall"}, helper: []ctHelperExchange{ctHelperRaw(`{"raw_rules":""}`)}},
		{name: "text-not-a-string", args: []string{"network", "firewall"}, helper: []ctHelperExchange{ctHelperRaw(`{"raw_rules":3}`)}},
		{name: "text-null", args: []string{"network", "firewall"}, helper: []ctHelperExchange{ctHelperRaw(`null`)}},
		{name: "json-null", args: []string{"network", "firewall", "--json"}, helper: []ctHelperExchange{ctHelperRaw(`null`)}},
		{name: "json-numbers", args: []string{"network", "firewall", "-json"}, helper: []ctHelperExchange{ctHelperRaw(`{"a":1.50,"b":1e21,"c":12345678901234567890,"d":[1,"<x>",true,null],"e":{"z":0.000001}}`)}},
		{name: "no-result", args: []string{"network", "firewall"}, helper: []ctHelperExchange{{}}},
		{name: "unavailable", args: []string{"network", "firewall"}, helper: []ctHelperExchange{ctHelperUnavailable}},
		{name: "rate-limited", args: []string{"network", "firewall", "--json"}, helper: []ctHelperExchange{ctHelperRateLimited}},
		{name: "other-error", args: []string{"network", "firewall"}, helper: []ctHelperExchange{ctHelperFail("other", 0, "helper: read header: EOF")}},
		{name: "bad-json", args: []string{"network", "firewall"}, helper: []ctHelperExchange{ctHelperRaw(`[1]`)}},
		{name: "flag-unknown", args: []string{"network", "firewall", "--nope"}},
		{name: "flag-help", args: []string{"network", "firewall", "-h"}},
	}
	for _, sc := range scenarios {
		ctNetCapRun(t, "network-firewall", sc)
	}
}

// TestContractNetworkCaptureHelperCases records `spectra network capture
// start` and `stop`, JSON and text: the parameters sent, every result field
// the text prints (whole and fractional numbers, booleans, nulls, empty
// strings), the artifact manifest (new, appended, unreadable, no home), stop
// with --summarize over a pcap in the tree, a missing, rate-limited and
// failing helper, and usage and flag errors.
func TestContractNetworkCaptureHelperCases(t *testing.T) {
	pcap := ctNetCapDir + "/cap-1.pcap"
	started := map[string]any{"handle": "cap-1", "interface": "en0", "duration_ms": 30000, "output_path": pcap}
	stopped := map[string]any{"handle": "cap-1", "interface": "en0", "duration_ms": 30000, "output_path": pcap, "size_bytes": 4096, "wait_error": ""}
	manifest := contractMacHome + "/.spectra/artifacts.json"
	prior := `[
  {
    "id": "art-0011223344556677",
    "kind": "heap_dump",
    "sensitivity": "very-high",
    "source": "cli",
    "path": "/Users/user/.spectra/1-20261122T100000Z.hprof",
    "created_at": "2026-11-22T10:00:00Z"
  }
]
`
	withPcap := map[string]string{pcap: contractPCAPMixed()}
	odd := `{"handle":"cap-2","interface":"utun3","duration_ms":1.5,"output_path":"","size_bytes":100000000,"wait_error":"signal: killed","owner_error":true,"stat_error":null,"extra":"x"}`
	scenarios := []ctNetCapScenario{
		{name: "start-text", args: []string{"network", "capture", "start", "--interface", "en0"}, helper: []ctHelperExchange{ctHelperOK(t, started)}},
		{name: "start-json-filters", args: []string{"network", "capture", "start", "--json", "--interface=en0", "--duration", "1m30.5s", "--snaplen", "96", "--proto", "tcp", "--host", "example.com", "--port", "443"}, helper: []ctHelperExchange{ctHelperOK(t, started)}},
		{name: "start-appends-manifest", args: []string{"network", "capture", "start", "--interface", "en0"}, helper: []ctHelperExchange{ctHelperOK(t, started)}, files: map[string]string{manifest: prior}},
		{name: "start-sizes-capture", args: []string{"network", "capture", "start", "--interface", "en0"}, helper: []ctHelperExchange{ctHelperOK(t, started)}, files: withPcap},
		{name: "start-manifest-unreadable", args: []string{"network", "capture", "start", "--interface", "en0"}, helper: []ctHelperExchange{ctHelperOK(t, started)}, denied: []string{manifest}},
		{name: "start-no-home", args: []string{"network", "capture", "start", "--interface", "en0"}, helper: []ctHelperExchange{ctHelperOK(t, started)}, noHome: true},
		{name: "start-odd-fields", args: []string{"network", "capture", "start", "--interface", "utun3", "--duration", "1500us"}, helper: []ctHelperExchange{ctHelperRaw(odd)}},
		{name: "start-odd-fields-json", args: []string{"network", "capture", "start", "--interface", "utun3", "--json"}, helper: []ctHelperExchange{ctHelperRaw(odd)}},
		{name: "start-null", args: []string{"network", "capture", "start", "--interface", "en0"}, helper: []ctHelperExchange{ctHelperRaw(`null`)}},
		{name: "start-null-json", args: []string{"network", "capture", "start", "--interface", "en0", "--json"}, helper: []ctHelperExchange{ctHelperRaw(`null`)}},
		{name: "start-no-result", args: []string{"network", "capture", "start", "--interface", "en0"}, helper: []ctHelperExchange{{}}},
		{name: "start-unavailable", args: []string{"network", "capture", "start", "--interface", "en0"}, helper: []ctHelperExchange{ctHelperUnavailable}},
		{name: "start-rejected", args: []string{"network", "capture", "start", "--interface", "en0;rm"}, helper: []ctHelperExchange{ctHelperFail("rpc", -32602, "invalid interface")}},
		{name: "start-no-interface", args: []string{"network", "capture", "start"}},
		{name: "start-flag-unknown", args: []string{"network", "capture", "start", "--nope"}},
		{name: "start-flag-duration-bad", args: []string{"network", "capture", "start", "--interface", "en0", "--duration", "soon"}},
		{name: "start-flag-help", args: []string{"network", "capture", "start", "-h"}},

		{name: "stop-text", args: []string{"network", "capture", "stop", "cap-1"}, helper: []ctHelperExchange{ctHelperOK(t, stopped)}},
		{name: "stop-json", args: []string{"network", "capture", "stop", "--json", "cap-1"}, helper: []ctHelperExchange{ctHelperOK(t, stopped)}},
		{name: "stop-summarize-text", args: []string{"network", "capture", "stop", "--summarize", "cap-1"}, helper: []ctHelperExchange{ctHelperOK(t, stopped)}, files: withPcap},
		{name: "stop-summarize-json", args: []string{"network", "capture", "stop", "--summarize", "--json", "--limit", "2", "cap-1"}, helper: []ctHelperExchange{ctHelperOK(t, stopped)}, files: withPcap},
		{name: "stop-summarize-missing-pcap", args: []string{"network", "capture", "stop", "--summarize", "cap-1"}, helper: []ctHelperExchange{ctHelperOK(t, stopped)}},
		{name: "stop-summarize-no-path", args: []string{"network", "capture", "stop", "--summarize", "cap-2"}, helper: []ctHelperExchange{ctHelperRaw(`{"handle":"cap-2"}`)}},
		{name: "stop-summarize-null", args: []string{"network", "capture", "stop", "--summarize", "--json", "cap-2"}, helper: []ctHelperExchange{ctHelperRaw(`null`)}},
		{name: "stop-unavailable", args: []string{"network", "capture", "stop", "cap-1"}, helper: []ctHelperExchange{ctHelperUnavailable}},
		{name: "stop-unknown-handle", args: []string{"network", "capture", "stop", "nope"}, helper: []ctHelperExchange{ctHelperFail("rpc", -32602, `unknown capture handle "nope"`)}},
		{name: "stop-rate-limited", args: []string{"network", "capture", "stop", "cap-1"}, helper: []ctHelperExchange{ctHelperRateLimited}},
		{name: "stop-usage-no-handle", args: []string{"network", "capture", "stop"}},
		{name: "stop-usage-two-handles", args: []string{"network", "capture", "stop", "a", "b"}},
		{name: "stop-flag-limit-bad", args: []string{"network", "capture", "stop", "--limit", "x", "cap-1"}},
	}
	for _, sc := range scenarios {
		ctNetCapRun(t, "network-capture-helper", sc)
	}
	if _, err := os.Stat(pcap); err == nil {
		t.Fatalf("%s exists on this host; the size cases would differ", pcap)
	}
}
