package mcp

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/daemonclient"
	"github.com/kaeawc/spectra/internal/metrics"
	"github.com/kaeawc/spectra/internal/store"
)

// The history cases (contract/cases/mcp/tool-history-*) are the tools that read what the daemon
// recorded: `metrics` from the local database and `process operation=history` from the daemon.
// The database is seeded from seed.json; the daemon is a canned answer in case.json's host.

type ctHistProc struct {
	PID         int     `json:"pid"`
	MinuteAt    string  `json:"minute_at"`
	AvgRSSKiB   int64   `json:"avg_rss_kib"`
	MaxRSSKiB   int64   `json:"max_rss_kib"`
	AvgCPUPct   float64 `json:"avg_cpu_pct"`
	MaxCPUPct   float64 `json:"max_cpu_pct"`
	SampleCount int     `json:"sample_count"`
}

type ctHistChurn struct {
	MinuteAt     string `json:"minute_at"`
	AppPath      string `json:"app_path"`
	Spawns       int    `json:"spawns"`
	Exits        int    `json:"exits"`
	FailedSpawns int    `json:"failed_spawns"`
}

type ctHistSeed struct {
	Process []ctHistProc  `json:"process"`
	Churn   []ctHistChurn `json:"churn"`
}

// ctHistHost is what the Rust replay needs beside the seed: $HOME, and the daemon's answer.
type ctHistHost struct {
	Home   string        `json:"home"`
	Daemon *ctHistDaemon `json:"daemon,omitempty"`
}

// ctHistDaemon is a daemon that answers process.history with Reply (the `result` or `error`
// member of the JSON-RPC reply), or no daemon at all.
type ctHistDaemon struct {
	Up    bool   `json:"up"`
	Reply string `json:"reply,omitempty"`
}

func ctHistMinute(t *testing.T, s string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

func ctHistSeedData() *ctHistSeed {
	seed := &ctHistSeed{}
	base := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		seed.Process = append(seed.Process, ctHistProc{
			PID: 100, MinuteAt: base.Add(time.Duration(i) * time.Minute).Format(time.RFC3339),
			AvgRSSKiB: 400_000 + int64(i)*1024, MaxRSSKiB: 410_000 + int64(i)*2048,
			AvgCPUPct: 100.0 / 3 * float64(i+1) / 4, MaxCPUPct: 0.1 + 0.2, SampleCount: 6 + i,
		})
	}
	for i := 0; i < 3; i++ {
		seed.Process = append(seed.Process, ctHistProc{
			PID: 200, MinuteAt: base.Add(time.Duration(i)*time.Minute + time.Second*0).Format(time.RFC3339),
			AvgRSSKiB: 12_000, MaxRSSKiB: 12_500, AvgCPUPct: 0, MaxCPUPct: 1e-7, SampleCount: 1,
		})
	}
	// More rows than the default cap of 60.
	for i := 0; i < 65; i++ {
		seed.Process = append(seed.Process, ctHistProc{
			PID: 300, MinuteAt: base.Add(time.Duration(i) * time.Minute).Format(time.RFC3339),
			AvgRSSKiB: 1000 + int64(i), MaxRSSKiB: 2000, AvgCPUPct: 2.5, MaxCPUPct: 5, SampleCount: 3,
		})
	}
	for i, app := range []string{"/Applications/Slack.app", "/Applications/Xcode.app", "/Applications/<Tool & Co>.app"} {
		for j := 0; j < 3; j++ {
			seed.Churn = append(seed.Churn, ctHistChurn{
				MinuteAt: base.Add(time.Duration(j) * time.Minute).Format(time.RFC3339), AppPath: app,
				Spawns: i + j, Exits: j, FailedSpawns: i,
			})
		}
	}
	return seed
}

func ctHistWriteSeed(t *testing.T, c contracttest.Case, home string, seed *ctHistSeed) {
	t.Helper()
	b, err := json.MarshalIndent(seed, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	ctAppsCaseFile(t, c, "seed.json", append(b, '\n'))
	db, err := store.Open(filepath.Join(home, ".spectra", "spectra.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var procs []store.ProcessMetricRow
	for _, r := range seed.Process {
		procs = append(procs, store.ProcessMetricRow{PID: r.PID, MinuteAt: ctHistMinute(t, r.MinuteAt), AvgRSSKiB: r.AvgRSSKiB, MaxRSSKiB: r.MaxRSSKiB,
			AvgCPUPct: r.AvgCPUPct, MaxCPUPct: r.MaxCPUPct, SampleCount: r.SampleCount})
	}
	if err := db.SaveProcessMetrics(context.Background(), procs); err != nil {
		t.Fatal(err)
	}
	var churn []store.AppChurnRow
	for _, r := range seed.Churn {
		churn = append(churn, store.AppChurnRow{MinuteAt: ctHistMinute(t, r.MinuteAt), AppPath: r.AppPath, Spawns: r.Spawns, Exits: r.Exits, FailedSpawns: r.FailedSpawns})
	}
	if err := db.SaveAppChurn(context.Background(), churn); err != nil {
		t.Fatal(err)
	}
}

// ctHistWatch is a daemon whose process.history answers rows or err.
type ctHistWatch struct {
	fakeWatch
	rows []metrics.Sample
	err  error
}

func (w ctHistWatch) ProcessHistory(context.Context, int, int) ([]metrics.Sample, error) {
	return w.rows, w.err
}

func ctHistReply(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func init() {
	home := "/Users/user"
	metricsReqs := ctMCPSession(
		ctMCPCall(1, "metrics", `{}`),
		ctMCPCall(2, "metrics", `{"operation":"process","pid":100}`),
		ctMCPCall(3, "metrics", `{"operation":"process","pid":100,"limit":2}`),
		ctMCPCall(4, "metrics", `{"operation":"process","pid":999}`),
		ctMCPCall(5, "metrics", `{"pid":300,"limit":-5}`),
		ctMCPCall(6, "metrics", `{"pid":300,"limit":3}`),
		ctMCPCall(7, "metrics", `{"operation":"churn"}`),
		ctMCPCall(8, "metrics", `{"operation":"churn","app_path":"/Applications/Slack.app","limit":1}`),
		ctMCPCall(9, "metrics", `{"operation":"churn","app_path":"/Applications/<Tool & Co>.app"}`),
		ctMCPCall(10, "metrics", `{"operation":"churn","app_path":"/Applications/Nope.app"}`),
		ctMCPCall(11, "metrics", `{"operation":"bogus"}`),
		ctMCPCall(12, "metrics", `{"pid":"x"}`),
		ctMCPCall(13, "metrics", `{"limit":1.5}`),
		ctMCPCall(14, "metrics", `[1]`),
		ctMCPCall(15, "metrics", `null`),
	)
	ctMCPAddTool("tool-history-metrics", ctMCPSpec{
		Requests: metricsReqs,
		Host:     &ctHistHost{Home: home},
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, srv *Server) {
			scratch := t.TempDir()
			t.Setenv("HOME", scratch)
			ctHistWriteSeed(t, c, scratch, ctHistSeedData())
		},
	})
	// An empty database answers `null` rows, and no home is an error before the operation is read.
	ctMCPAddTool("tool-history-metrics-empty", ctMCPSpec{
		Requests: ctMCPSession(
			ctMCPCall(1, "metrics", `{}`),
			ctMCPCall(2, "metrics", `{"operation":"churn"}`),
			ctMCPCall(3, "metrics", `{"operation":"bogus"}`),
		),
		Host: &ctHistHost{Home: home},
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, srv *Server) {
			t.Setenv("HOME", t.TempDir())
		},
	})
	ctMCPAddTool("tool-history-metrics-nohome", ctMCPSpec{
		Requests: ctMCPSession(
			ctMCPCall(1, "metrics", `{}`),
			ctMCPCall(2, "metrics", `{"operation":"bogus"}`),
		),
		Host: &ctHistHost{},
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, srv *Server) {
			t.Setenv("HOME", "")
		},
	})

	historyReqs := ctMCPSession(
		ctMCPCall(1, "process", `{"operation":"history","pid":42}`),
		ctMCPCall(2, "process", `{"operation":"history","pid":42,"limit":5}`),
		ctMCPCall(3, "process", `{"operation":"history"}`),
		ctMCPCall(4, "process", `{"operation":"history","pid":-1}`),
	)
	samples := []metrics.Sample{
		{TakenAt: time.Date(2026, 11, 20, 11, 58, 0, 0, time.UTC), PID: 42, RSSKiB: 1024, CPUPct: 12.5, VSizeKiB: 4096},
		{TakenAt: time.Date(2026, 11, 20, 12, 59, 0, 123456789, time.FixedZone("", 3600)), PID: 42, RSSKiB: 2048, CPUPct: 0.1 + 0.2, VSizeKiB: 8192},
	}
	daemonCase := func(name string, reqs []string, rows []metrics.Sample, err error, reply string) {
		ctMCPAddTool("tool-history-"+name, ctMCPSpec{
			Requests: reqs,
			Host:     &ctHistHost{Home: home, Daemon: &ctHistDaemon{Up: true, Reply: reply}},
			Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, srv *Server) {
				srv.SetDaemonConnector(func(context.Context) (daemonWatchClient, bool) { return ctHistWatch{rows: rows, err: err}, true })
			},
		})
	}
	daemonCase("process-history", historyReqs, samples, nil, `{"result":`+ctHistReply(samples)+`}`)
	daemonCase("process-history-empty", historyReqs[:3], []metrics.Sample{}, nil, `{"result":[]}`)
	daemonCase("process-history-null", historyReqs[:3], nil, nil, `{"result":null}`)
	daemonCase("process-history-rpc-error", historyReqs[:3], nil, &daemonclient.RPCError{Code: -32000, Message: "history <unavailable> & more"},
		`{"error":{"code":-32000,"message":"history <unavailable> & more"}}`)
	ctMCPAddTool("tool-history-process-history-no-daemon", ctMCPSpec{
		Requests: historyReqs,
		Host:     &ctHistHost{Home: home, Daemon: &ctHistDaemon{}},
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, srv *Server) {
			srv.SetDaemonConnector(func(context.Context) (daemonWatchClient, bool) { return nil, false })
		},
	})
}
