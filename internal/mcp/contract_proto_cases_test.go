package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostwatch"
	"github.com/kaeawc/spectra/internal/snapshot"
	"github.com/kaeawc/spectra/internal/store"
)

const (
	ctProtoSVG   = `<svg xmlns="http://www.w3.org/2000/svg" width="10" height="4"><rect width="1" height="1"/><text>a&amp;b</text></svg>`
	ctProtoSamp  = "Call graph:\n    main <init> & more\n    é end\n"
	ctProtoHeap1 = `{"pid":20,"path":"/dumps/app.hprof","size_bytes":4096,"created":"2026-11-19T08:30:00Z"}`
)

// ctProtoArtifactFiles is the artifact store the artifact cases read.
func ctProtoArtifactFiles() map[string]string {
	return map[string]string{
		"sample/sample-20-20260101T000000Z-aa.txt":          ctProtoSamp,
		"sample/sample-21-20260102T000000Z-bb.txt":          "second",
		"sample/empty.txt":                                  "",
		"sample/data.bin":                                   "\x00\x01\x02\xff\xfe binary",
		"sample/report.json":                                `{"a":1,"html":"<b>&</b>"}`,
		"sample/notes.TXT":                                  "upper case extension",
		"sample/noext":                                      "no extension",
		"sample/.hidden":                                    "never served",
		"flamegraph/flame-20-20260101T000000Z-aa.svg":       ctProtoSVG,
		"flamegraph/flame-20-20260101T000000Z-bb.html":      "<html><body>flame</body></html>",
		"flamegraph/flame-20-20260101T000000Z-cc.jfr":       "JFR\x00\x01",
		"flamegraph/flame-20-20260101T000000Z-dd.collapsed": "main;run 12\nmain;stop 3\n",
		"heap/heap-20-20260101T000000Z-aa.json":             ctProtoHeap1,
		"heap/heap-21-20260101T000000Z-bb.json":             "not json",
		"heap/heap-22-20260101T000000Z-cc.json":             `{"pid":22,"path":"/dumps/<other>.hprof"}`,
		"heap/heap-23-20260101T000000Z-dd.json":             `{"pid":"x"}`,
		// time.Time reads the raw string: an escaped Z fails, a one-digit hour
		// and a comma fraction parse, a lower-case z fails.
		"heap/heap-24-20260101T000000Z-ee.json": `{"pid":24,"path":"/dumps/a.hprof","created":"2026-11-19T08:30:00\u005a"}`,
		"heap/heap-25-20260101T000000Z-ff.json": `{"pid":25,"path":"/dumps/b.hprof","created":"2026-11-19T8:30:00,5Z"}`,
		"heap/heap-26-20260101T000000Z-gg.json": `{"pid":26,"path":"/dumps/c.hprof","created":"2026-11-19T08:30:00z"}`,
	}
}

func ctProtoArtifactLinks() map[string]string {
	return map[string]string{"sample/alias.txt": "sample-21-20260102T000000Z-bb.txt"}
}

func init() {
	art := func(kind, id string) string { return fmt.Sprintf("spectra://artifact/%s/%s", kind, id) }
	read := func(id int, uri string) string {
		return ctProtoReq(id, "resources/read", fmt.Sprintf(`{"uri":%q}`, uri))
	}
	host := &ctProtoHost{ArtifactDir: "/art", Home: "/home/user"}
	ctMCPToolSpecs["resources-artifacts"] = ctMCPSpec{
		Requests: ctMCPSession(
			read(1, art("sample", "sample-20-20260101T000000Z-aa.txt")),
			read(2, art("sample", "sample-21-20260102T000000Z-bb.txt")),
			read(3, art("sample", "empty.txt")),
			read(4, art("sample", "data.bin")),
			read(5, art("sample", "report.json")),
			read(6, art("sample", "notes.TXT")),
			read(7, art("sample", "noext")),
			read(8, art("sample", ".hidden")),
			read(9, art("sample", "alias.txt")),
			read(10, art("sample", "missing.txt")),
			read(11, art("sample", "..")),
			read(12, art("sample", "a..b")),
			read(13, art("sample", "../heap/heap-20-20260101T000000Z-aa.json")),
			read(14, art("flamegraph", "flame-20-20260101T000000Z-aa.svg")),
			read(15, art("flamegraph", "flame-20-20260101T000000Z-bb.html")),
			read(16, art("flamegraph", "flame-20-20260101T000000Z-cc.jfr")),
			read(17, art("flamegraph", "flame-20-20260101T000000Z-dd.collapsed")),
			read(18, art("heap", "heap-20-20260101T000000Z-aa.json")),
			read(19, art("heap", "heap-21-20260101T000000Z-bb.json")),
			read(20, art("heap", "heap-22-20260101T000000Z-cc.json")),
			read(21, art("heap", "heap-23-20260101T000000Z-dd.json")),
			read(22, art("snapshot", "snap-missing")),
			read(23, art("sample", strings.Repeat("a", 128))),
			read(24, art("sample", strings.Repeat("a", 129))),
			read(25, art("sample", "-leading-dash")),
			read(26, art("Sample", "empty.txt")),
			read(27, "spectra://artifact/sample/empty.txt?x=1"),
			read(28, "spectra://artifact//empty.txt"),
			read(29, art("heap", "heap-24-20260101T000000Z-ee.json")),
			read(30, art("heap", "heap-25-20260101T000000Z-ff.json")),
			read(31, art("heap", "heap-26-20260101T000000Z-gg.json")),
		),
		Host:  host,
		Setup: ctProtoSetup(host, ctProtoArtifactFiles(), ctProtoArtifactLinks(), nil, ""),
	}

	complete := func(id int, ref, name, value, ctxArgs string) string {
		return ctProtoComplete(id, ref, name, value, ctxArgs)
	}
	ctMCPToolSpecs["completion-artifacts"] = ctMCPSpec{
		Requests: ctMCPSession(
			complete(1, ctProtoTemplateRef, "id", "", `{"kind":"sample"}`),
			complete(2, ctProtoTemplateRef, "id", "sample-2", `{"kind":"sample"}`),
			complete(3, ctProtoTemplateRef, "id", "s", `{"kind":"sample"}`),
			complete(4, ctProtoTemplateRef, "id", "", `{"kind":"flamegraph"}`),
			complete(5, ctProtoTemplateRef, "id", "flame-20-20260101T000000Z-d", `{"kind":"flamegraph"}`),
			complete(6, ctProtoTemplateRef, "id", "", `{"kind":"heap"}`),
			complete(7, ctProtoTemplateRef, "id", "", `{"kind":"../x"}`),
			complete(8, ctProtoTemplateRef, "id", "", `{"kind":"snapshot"}`),
			complete(9, ctProtoTemplateRef, "id", "", `{"other":"sample"}`),
			complete(10, ctProtoTemplateRef, "id", "", `{"kind":""}`),
			complete(11, ctProtoTemplateRef, "kind", "", `{"kind":"sample"}`),
			complete(12, ctProtoTemplateRef, "kind", "h", ""),
			complete(13, ctProtoTemplateRef, "id", "", `{"kind":"sample"}`),
		),
		Host:  host,
		Setup: ctProtoSetup(host, ctProtoArtifactFiles(), ctProtoArtifactLinks(), nil, ""),
	}

	// A store with only a kind directory missing, and one that does not exist.
	noStore := &ctProtoHost{ArtifactDir: "/art", Home: "/home/user"}
	ctMCPToolSpecs["resources-artifacts-empty-store"] = ctMCPSpec{
		Requests: ctMCPSession(
			read(1, art("sample", "x.txt")),
			complete(2, ctProtoTemplateRef, "id", "", `{"kind":"sample"}`),
			complete(3, ctProtoTemplateRef, "id", "", `{"kind":"heap"}`),
		),
		Host:  noStore,
		Setup: ctProtoSetup(noStore, map[string]string{"flamegraph/keep.txt": "k"}, nil, nil, ""),
	}

	ctProtoPidCases()
	ctProtoDirCases()
	ctProtoSnapshotCases()
	ctProtoLiveCases()
}

func ctProtoPidCases() {
	procs := map[int]string{
		1: "init", 7: "gradle-daemon", 100: "launchd", 1234: "java", 1299: "zsh", 12: "kthreadd", 4242: "Java", 20: "svc",
	}
	host := &ctProtoHost{Home: "/home/user"}
	ctMCPToolSpecs["completion-pids"] = ctMCPSpec{
		Requests: ctMCPSession(
			ctProtoComplete(1, ctProtoTriageRef, "pid", "", ""),
			ctProtoComplete(2, ctProtoTriageRef, "pid", "12", ""),
			ctProtoComplete(3, ctProtoTriageRef, "pid", "gradle", ""),
			ctProtoComplete(4, ctProtoTriageRef, "pid", "JAVA", ""),
			ctProtoComplete(5, ctProtoTriageRef, "pid", "nomatch", ""),
			ctProtoComplete(6, ctProtoTriageRef, "pid", "+1", ""),
			ctProtoComplete(7, ctProtoTriageRef, "pid", "-1", ""),
			ctProtoComplete(8, ctProtoTriageRef, "pid", "007", ""),
			ctProtoComplete(9, `{"type":"ref/prompt","name":"baseline-diff-review"}`, "pid", "4", ""),
			ctProtoComplete(10, `{"type":"ref/prompt","name":"unknown"}`, "pid", "1", ""),
			ctProtoComplete(11, ctProtoTriageRef, "no_such_arg", "1", ""),
		),
		Host:  host,
		Setup: ctProtoSetup(host, nil, nil, ctProtoProcTree(procs), ""),
	}
	many := map[int]string{}
	for pid := 100; pid < 190; pid++ {
		many[pid] = fmt.Sprintf("worker%d", pid)
	}
	many[2] = "needle"
	ctMCPToolSpecs["completion-pids-capped"] = ctMCPSpec{
		Requests: ctMCPSession(
			ctProtoComplete(1, ctProtoTriageRef, "pid", "1", ""),
			ctProtoComplete(2, ctProtoTriageRef, "pid", "", ""),
			ctProtoComplete(3, ctProtoTriageRef, "pid", "worker15", ""),
			ctProtoComplete(4, ctProtoTriageRef, "pid", "needle", ""),
		),
		Host:  host,
		Setup: ctProtoSetup(host, nil, nil, ctProtoProcTree(many), ""),
	}
	jvmRef := `{"type":"ref/prompt","name":"jvm-memory-debug"}`
	ctMCPToolSpecs["completion-jvms"] = ctMCPSpec{
		Requests: ctMCPSession(
			ctProtoComplete(1, jvmRef, "pid", "", ""),
			ctProtoComplete(2, jvmRef, "pid", "2", ""),
			ctProtoComplete(3, jvmRef, "pid", "gradle", ""),
			ctProtoComplete(4, jvmRef, "pid", "zzz", ""),
			ctProtoComplete(5, ctProtoTriageRef, "pid", "2", ""),
		),
		Host: host,
		Setup: ctProtoSetup(host, nil, nil, ctProtoProcTree(map[int]string{20: "java", 99: "other"}),
			"20 svc.App\n2048 org.gradle.launcher.daemon.bootstrap.GradleDaemon\n31 \n"),
	}
}

func ctProtoDirCases() {
	tree := map[string]string{
		"home/projects/":      "",
		"home/proj2/":         "",
		"home/.config/":       "",
		"home/.cache/":        "",
		"home/file.txt":       "x",
		"home/docs/readme":    "r",
		"work/alpha/":         "",
		"work/alps/":          "",
		"work/beta/":          "",
		"work/.hid/":          "",
		"work/.hidden-dir/x/": "",
		"work/alfile":         "x",
		"work/Alder/":         "",
		"work/a b/":           "",
		"work/ünï/":           "",
		"work/ünï2/":          "",
		"work/sub/one/":       "",
		"work/sub/two/":       "",
		"work/sub/three.txt":  "t",
		"empty/":              "",
	}
	for i := 0; i < 60; i++ {
		tree[fmt.Sprintf("many/d%02d/", i)] = ""
	}
	host := &ctProtoHost{Home: ctProtoDir + "/home"}
	dirs := func(id int, name, value string) string {
		return ctProtoComplete(id, ctProtoTriageRef, name, value, "")
	}
	d := ctProtoDir
	ctMCPToolSpecs["completion-dirs"] = ctMCPSpec{
		Requests: ctMCPSession(
			dirs(1, "roots", d+"/work/al"),
			dirs(2, "under", d+"/work/"),
			dirs(3, "roots", d+"/work/."),
			dirs(4, "roots", d+"/work/.hid"),
			dirs(5, "roots", d+"/work/A"),
			dirs(6, "roots", d+"/work/a "),
			dirs(7, "roots", d+"/work/ü"),
			dirs(8, "roots", d+"/work/sub/"),
			dirs(9, "roots", d+"/work/sub/t"),
			dirs(10, "roots", d+"/work/nomatch"),
			dirs(11, "roots", d+"/nodir/x"),
			dirs(12, "roots", d+"/empty/"),
			dirs(13, "roots", d+"//work//al"),
			dirs(14, "roots", d+"/work/../work/al"),
			dirs(15, "roots", "relative/path"),
			dirs(16, "roots", ""),
			dirs(17, "under", "~"),
			dirs(18, "under", "~/pro"),
			dirs(19, "under", "~/"),
			dirs(20, "roots", "~/.c"),
			dirs(21, "roots", "~user"),
			dirs(22, "roots", d+"/many/"),
			dirs(23, "roots", d+"/many/d1"),
			dirs(24, "roots", "/"+strings.Repeat("x", 300)),
			dirs(25, "roots", d+"/work/sub/three.txt"),
			dirs(26, "roots", d+"/home/file.txt/"),
		),
		Host: host,
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, srv *Server) {
			ctProtoFixed(t, tree)
			t.Setenv("HOME", host.Home)
			files := map[string]string{}
			for name, content := range tree {
				if !strings.HasSuffix(name, "/") {
					files["tmp/spectra-mcp-contract/"+name] = content
				} else {
					files["tmp/spectra-mcp-contract/"+name+".keep"] = ""
				}
			}
			ctProtoRoot(t, c, files, nil)
			srv.eofWait = 200 * time.Millisecond
		},
	}
	// No home directory: ~ and the empty prefix complete nothing.
	ctMCPToolSpecs["completion-dirs-no-home"] = ctMCPSpec{
		Requests: ctMCPSession(
			dirs(1, "roots", ""),
			dirs(2, "roots", "~/x"),
			dirs(3, "under", d+"/work/al"),
		),
		Host: &ctProtoHost{},
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, srv *Server) {
			ctProtoFixed(t, map[string]string{"work/alpha/": ""})
			t.Setenv("HOME", "")
			ctProtoRoot(t, c, map[string]string{"tmp/spectra-mcp-contract/work/alpha/.keep": ""}, nil)
			srv.eofWait = 200 * time.Millisecond
		},
	}
}

func ctProtoSnapshotCases() {
	home := ctProtoDir + "/snaphome"
	host := &ctProtoHost{ArtifactDir: "/art", Home: home}
	snaps := []snapshot.Snapshot{
		{ID: "snap-20261118-a", Kind: snapshot.KindLive, TakenAt: time.Date(2026, 11, 18, 9, 0, 0, 0, time.UTC), Host: snapshot.HostInfo{MachineUUID: "uuid-1", Hostname: "host-1", OSName: "macOS", CPUCores: 8, Architecture: "arm64"}},
		{ID: "snap-20261119-b", Kind: snapshot.KindBaseline, Tag: "release", TakenAt: time.Date(2026, 11, 19, 9, 0, 0, 0, time.UTC), Host: snapshot.HostInfo{MachineUUID: "uuid-1", Hostname: "host-1", OSName: "macOS", CPUCores: 8, Architecture: "arm64"}},
		{ID: "snap-20261120-c", Kind: snapshot.KindLive, TakenAt: time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC), Host: snapshot.HostInfo{Hostname: "host-2", OSName: "Linux", CPUCores: 4, Architecture: "amd64"}},
		{ID: "other-1", Kind: snapshot.KindLive, TakenAt: time.Date(2026, 11, 17, 9, 0, 0, 0, time.UTC), Host: snapshot.HostInfo{MachineUUID: "uuid-3", Hostname: "<h&>"}},
	}
	bulk := []snapshot.Snapshot{}
	for i := 0; i < 120; i++ {
		bulk = append(bulk, snapshot.Snapshot{ID: fmt.Sprintf("bulk-%03d", i), Kind: snapshot.KindLive, TakenAt: time.Date(2026, 11, 1, 0, 0, i, 0, time.UTC), Host: snapshot.HostInfo{MachineUUID: "uuid-b", Hostname: "bulk"}})
	}
	diffRef := `{"type":"ref/prompt","name":"baseline-diff-review"}`
	snapSetup := func(host *ctProtoHost, snaps []snapshot.Snapshot) func(*testing.T, contracttest.Case, *Collectors, *Server) {
		return func(t *testing.T, c contracttest.Case, cols *Collectors, srv *Server) {
			ctProtoFixed(t, nil)
			t.Setenv("HOME", home)
			var rows []ctProtoSnapshot
			for _, s := range snaps {
				if err := saveSnapshot(context.Background(), s); err != nil {
					t.Fatal(err)
				}
				in := store.FromSnapshot(s)
				rows = append(rows, ctProtoSnapshot{ID: s.ID, MachineUUID: in.MachineUUID, TakenAt: s.TakenAt.Format(time.RFC3339Nano), Kind: string(s.Kind), JSON: string(in.SnapshotJSON)})
			}
			host.Snapshots = rows
			// The snapshot listing is read in the background under a 150 ms budget, so a slow
			// host (a loaded macOS runner opening 124 stored snapshots) would answer the first
			// completion from an empty listing. Warm it first; a later refresh that overruns its
			// budget answers from this one, which is the same store.
			ctProtoWarmSnapshotIDs(t, srv)
			dir := ctProtoStore(t, ctProtoArtifactFiles(), nil)
			srv.SetArtifactDir(dir)
			ctProtoRoot(t, c, map[string]string{"art/sample/keep": "k"}, nil)
			srv.eofWait = 200 * time.Millisecond
		}
	}
	ctMCPToolSpecs["completion-snapshots"] = ctMCPSpec{
		Requests: ctMCPSession(
			ctProtoComplete(1, diffRef, "id_a", "", ""),
			ctProtoComplete(2, diffRef, "id_a", "snap-2026111", ""),
			ctProtoComplete(3, diffRef, "id_b", "snap-20261120", ""),
			ctProtoComplete(4, diffRef, "id_b", "other", ""),
			ctProtoComplete(5, diffRef, "id_a", "nomatch", ""),
			ctProtoComplete(6, diffRef, "id_a", "bulk-", ""),
			ctProtoComplete(7, ctProtoTemplateRef, "id", "snap-", `{"kind":"snapshot"}`),
			ctProtoComplete(8, ctProtoTemplateRef, "id", "o", `{"kind":"snapshot"}`),
			ctProtoComplete(9, ctProtoTriageRef, "id_a", "snap-20261119", ""),
		),
		Host:  host,
		Setup: snapSetup(host, append(snaps[:len(snaps):len(snaps)], bulk...)),
	}
	readHost := &ctProtoHost{ArtifactDir: "/art", Home: home}
	ctMCPToolSpecs["resources-artifacts-snapshot"] = ctMCPSpec{
		Requests: ctMCPSession(
			ctProtoReq(1, "resources/read", `{"uri":"spectra://artifact/snapshot/snap-20261119-b"}`),
			ctProtoReq(2, "resources/read", `{"uri":"spectra://artifact/snapshot/other-1"}`),
			ctProtoReq(3, "resources/read", `{"uri":"spectra://artifact/snapshot/snap-nope"}`),
			ctProtoReq(4, "resources/read", `{"uri":"spectra://artifact/snapshot/.."}`),
			ctProtoReq(5, "resources/read", `{"uri":"spectra://artifact/snapshot/other-1/x"}`),
		),
		Host:  readHost,
		Setup: snapSetup(readHost, snaps),
	}
}

// ctProtoMeta is the _meta of a sessionless request (2026-07-28).
const ctProtoMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"contract","version":"0"}}`

// ctProtoSessionless is a sessionless request: params holds the members before _meta.
func ctProtoSessionless(id int, method, members string) string {
	if members != "" {
		members += ","
	}
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":{%s%s}}`, id, method, members, ctProtoMeta)
}

// ctProtoCancel cancels request id.
func ctProtoCancel(id int) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":%d,"reason":"done"}}`, id)
}

func ctProtoAlert(id, key, title, detail string) string {
	a := hostwatch.Alert{ID: id, Key: key, Severity: "warn", Title: title, Detail: detail, State: "firing", FiredAt: time.Date(2026, 11, 20, 11, 30, 0, 123000000, time.UTC)}
	raw, err := json.Marshal(a)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func ctProtoLiveCases() {
	calm := &ctProtoSample{At: "2026-11-20T11:59:30.5Z", NCPU: 8, Load1: 1.234, Load5: 1.1, Load15: 0.987, MemoryPressure: "normal", SwapUsedMB: 12.3456, MemFreePct: 41.999, DataFreeGB: 120.005, Thermal: false}
	busy := &ctProtoSample{At: "2026-11-20T11:59:45Z", NCPU: 4, Load1: 7.5, Load5: 6.25, Load15: 3, MemoryPressure: "warn", SwapUsedMB: 2048, MemFreePct: 3.14159, DataFreeGB: 0.5, Thermal: true}
	read := func(id int, uri string) string {
		return ctProtoReq(id, "resources/read", fmt.Sprintf(`{"uri":%q}`, uri))
	}
	sub := func(id int, method, uri string) string { return ctProtoReq(id, method, fmt.Sprintf(`{"uri":%q}`, uri)) }
	const alerts, health = "spectra://alerts/firing", "spectra://host/health"
	liveSession := func(host *ctProtoHost, lines ...string) ctMCPSpec {
		return ctMCPSpec{Requests: ctMCPSession(lines...), Host: host, Setup: ctProtoSetup(host, nil, nil, nil, "")}
	}
	for name, sample := range map[string]*ctProtoSample{"calm": calm, "busy": busy} {
		host := &ctProtoHost{Sample: sample}
		ctMCPToolSpecs["resources-live-nodaemon-"+name] = liveSession(host,
			read(1, alerts),
			read(2, health),
			sub(3, "resources/subscribe", alerts),
			sub(4, "resources/subscribe", health),
			read(5, alerts),
			read(6, health),
			sub(7, "resources/unsubscribe", health),
			read(8, health),
			sub(9, "resources/unsubscribe", alerts),
			read(10, alerts),
		)
	}
	noSample := &ctProtoHost{}
	ctMCPToolSpecs["resources-live-nodaemon-nosample"] = liveSession(noSample, read(1, alerts), read(2, health), sub(3, "resources/subscribe", health), read(4, health))
	for name, sample := range map[string]*ctProtoSample{"calm": calm, "busy": busy} {
		host := &ctProtoHost{Daemon: &ctProtoDaemon{Sample: *sample, Alerts: []string{
			ctProtoAlert("a1", "cpu.high", "High load", "load 7.5 on 4 CPUs <hot> & \"loud\""),
			ctProtoAlert("a2", "mem.low", "Memory low", "free 3%"),
		}}}
		ctMCPToolSpecs["resources-live-daemon-"+name] = liveSession(host,
			read(1, alerts),
			read(2, health),
			sub(3, "resources/subscribe", alerts),
			sub(4, "resources/subscribe", health),
			read(5, alerts),
			read(6, health),
		)
	}
	noAlerts := &ctProtoHost{Daemon: &ctProtoDaemon{Sample: *calm}}
	ctMCPToolSpecs["resources-live-daemon-noalerts"] = liveSession(noAlerts, read(1, alerts), read(2, health))

	ctProtoUpdateCases(calm, busy)

	// subscriptions/listen.
	listenHost := &ctProtoHost{Sample: calm}
	listen := func(id int, members string) string { return ctProtoReq(id, "subscriptions/listen", members) }
	withExtra := func(extra map[string]int) *ctProtoHost {
		h := *listenHost
		h.Extra = extra
		return &h
	}
	listenSpec := func(extra map[string]int, requests ...string) ctMCPSpec {
		spec := liveSession(withExtra(extra), requests...)
		spec.Extra = extra
		return spec
	}
	both := `{"notifications":{"resourceSubscriptions":["spectra://capabilities","spectra://workflows/debugging"]}}`
	live := `{"notifications":{"resourceSubscriptions":["spectra://alerts/firing","spectra://host/health"],"toolsListChanged":true}}`
	ctMCPToolSpecs["listen-legacy"] = listenSpec(nil,
		listen(1, both),
		ctProtoCancel(1),
		ctProtoReq(2, "ping", ""),
		listen(3, live),
		sub(4, "resources/unsubscribe", alerts),
		ctProtoCancel(3),
		ctProtoReq(5, "ping", ""),
	)
	emptyA := listen(1, `{"notifications":{}}`)
	emptyB := listen(2, `{"notifications":{"toolsListChanged":true,"promptsListChanged":true,"resourcesListChanged":true}}`)
	emptyC := listen(3, `{"notifications":{"resourceSubscriptions":[]}}`)
	ctMCPToolSpecs["listen-empty"] = listenSpec(map[string]int{emptyA: 1, emptyB: 1, emptyC: 1}, emptyA, emptyB, emptyC, ctProtoReq(4, "ping", ""))
	ctMCPToolSpecs["listen-errors"] = listenSpec(nil,
		ctProtoReq(1, "subscriptions/listen", ""),
		ctProtoReq(2, "subscriptions/listen", "null"),
		listen(3, `{}`),
		listen(4, `{"notifications":null}`),
		listen(5, `{"notifications":5}`),
		listen(6, `{"notifications":[]}`),
		listen(7, `{"notifications":{"toolsListChanged":"yes"}}`),
		listen(8, `{"notifications":{"resourceSubscriptions":"spectra://capabilities"}}`),
		listen(9, `{"notifications":{"resourceSubscriptions":["spectra://capabilities",5]}}`),
		listen(10, `{"notifications":{"resourceSubscriptions":["spectra://capabilities","spectra://nope"]}}`),
		listen(11, `{"notifications":{"resourceSubscriptions":[""]}}`),
		listen(12, `[]`),
		listen(13, `{"notifications":{"resourceSubscriptions":["spectra://capabilities"]},"_meta":5}`),
		ctProtoReq(14, "ping", ""),
	)
	sessionlessLive := `"notifications":{"resourceSubscriptions":["spectra://capabilities","spectra://host/health"]}`
	sA := ctProtoSessionless(1, "subscriptions/listen", sessionlessLive)
	sB := ctProtoSessionless(2, "subscriptions/listen", `"notifications":{}`)
	sC := ctProtoSessionless(4, "subscriptions/listen", `"notifications":{"resourceSubscriptions":["spectra://nope"]}`)
	sessionless := ctMCPSpec{
		Requests: []string{
			sA,
			ctProtoCancel(1),
			sB,
			ctProtoSessionless(3, "resources/list", ""),
			sC,
			ctProtoSessionless(5, "subscriptions/listen", ""),
			ctProtoSessionless(6, "resources/subscribe", `"uri":"spectra://capabilities"`),
			ctProtoSessionless(7, "resources/read", `"uri":"spectra://capabilities"`),
			ctProtoSessionless(8, "prompts/get", `"name":"incident-triage","arguments":{"target":"x"}`),
			ctProtoSessionless(9, "prompts/list", ""),
			ctProtoSessionless(10, "resources/templates/list", ""),
			ctProtoSessionless(11, "completion/complete", `"ref":{"type":"ref/resource","uri":"spectra://artifact/{kind}/{id}"},"argument":{"name":"kind","value":"h"}`),
			ctProtoSessionless(12, "resources/read", `"uri":"spectra://nope"`),
		},
		Extra: map[string]int{sB: 1},
		Host:  withExtra(map[string]int{sB: 1}),
		Setup: ctProtoSetup(listenHost, nil, nil, nil, ""),
	}
	ctMCPToolSpecs["listen-sessionless"] = sessionless
	req2026 := ctMCPSpec{
		Requests: []string{
			ctMCPInit("2026-07-28"), ctMCPInitialized,
			listen(1, both),
			sub(2, "resources/subscribe", "spectra://capabilities"),
			ctProtoCancel(1),
			ctProtoReq(3, "ping", ""),
			listen(4, `{"notifications":{}}`),
		},
		Extra: map[string]int{listen(4, `{"notifications":{}}`): 1},
		Host:  withExtra(map[string]int{listen(4, `{"notifications":{}}`): 1}),
		Setup: ctProtoSetup(listenHost, nil, nil, nil, ""),
	}
	ctMCPToolSpecs["listen-2026-07-28"] = req2026
	// A listen that is never cancelled ends with the input: its reply is dropped.
	ctMCPToolSpecs["listen-open-at-eof"] = listenSpec(nil, listen(1, both), ctProtoReq(2, "ping", ""))
}

// ctProtoUpdateCases records the notifications a subscriber receives: the
// daemon's stream is driven by "#event" and "#sample <name>" directives, each
// followed by the one notification it causes.
func ctProtoUpdateCases(calm, busy *ctProtoSample) {
	const alerts, health = "spectra://alerts/firing", "spectra://host/health"
	sub := func(id int, method, uri string) string { return ctProtoReq(id, method, fmt.Sprintf(`{"uri":%q}`, uri)) }
	alertList := []string{ctProtoAlert("a1", "cpu.high", "High load", "load 7.5")}
	newCase := func(requests []string, notified ...string) ctMCPSpec {
		f := newFakeStream()
		host := &ctProtoHost{Daemon: &ctProtoDaemon{Sample: *calm, Alerts: alertList}, Samples: map[string]ctProtoSample{"calm": *calm, "busy": *busy}, Extra: map[string]int{}}
		hooks := map[string]func(*testing.T){
			"#event":       func(*testing.T) { f.events <- hostwatch.Event{Type: "fired", Alert: hostwatch.Alert{ID: "a2"}} },
			"#event quiet": func(*testing.T) { f.events <- hostwatch.Event{Type: "fired", Alert: hostwatch.Alert{ID: "a3"}} },
			"#sample calm": func(*testing.T) { f.samples <- ctProtoSampleFrom(*calm) },
			"#sample busy": func(*testing.T) { f.samples <- ctProtoSampleFrom(*busy) },
		}
		for _, n := range notified {
			host.Extra[n] = 1
		}
		return ctMCPSpec{Requests: requests, Hooks: hooks, Extra: host.Extra, Host: host, Setup: ctProtoSetupStream(host, nil, nil, nil, "", f)}
	}
	live := func(id int, uri string) string { return sub(id, "resources/subscribe", uri) }
	body := func(init ...string) []string {
		return append(init,
			live(1, alerts),
			"#event",
			live(2, health),
			"#sample calm",
			"#sample busy",
			sub(3, "resources/unsubscribe", alerts),
			"#event quiet",
			ctProtoReq(4, "ping", ""),
			sub(5, "resources/unsubscribe", health),
			live(6, "spectra://capabilities"),
		)
	}
	for _, version := range []string{"2025-11-25", "2026-07-28"} {
		ctMCPToolSpecs["subscribe-updates-"+version] = newCase(body(ctMCPInit(version), ctMCPInitialized), "#event", "#sample busy")
	}
	// A listen stream carries them, stamped with its request id.
	listenMembers := `{"notifications":{"resourceSubscriptions":["spectra://alerts/firing","spectra://host/health"]}}`
	listenLine := ctProtoReq(9, "subscriptions/listen", listenMembers)
	spec := newCase([]string{
		ctMCPInit("2026-07-28"), ctMCPInitialized,
		listenLine,
		"#event",
		"#sample calm",
		"#sample busy",
		live(2, alerts),
		"#event",
		ctProtoCancel(9),
		ctProtoReq(3, "ping", ""),
	}, "#event", "#sample busy")
	ctMCPToolSpecs["listen-updates"] = spec
}

// ctProtoWarmSnapshotIDs loads the snapshot completion listing and waits for it, so no case
// depends on how fast the host reads its store within completionBudget.
func ctProtoWarmSnapshotIDs(t *testing.T, srv *Server) {
	t.Helper()
	l := &srv.completions.snapshots
	l.warm(context.Background(), srv.completionClock(), loadSnapshotIDs)
	l.mu.Lock()
	done := l.done
	l.mu.Unlock()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the snapshot listing did not load")
	}
}
