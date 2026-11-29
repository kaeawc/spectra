package hostwatch

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/daemon"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/idgen"
	"github.com/kaeawc/spectra/internal/jsonrpc"
	"github.com/kaeawc/spectra/internal/metrics"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/store"
)

// A daemon-watch case scripts one host-watch service: steps feed it ps output
// and /proc files, probes and clock moves, and requests ask its RPC methods.
// The expected stdout is every response line (and notification line) the Go
// daemon wrote, in order. The Rust daemon replays the same steps
// (crates/daemon/tests/contract_watch.rs) and must write the same bytes.

const ctWDefaultStart = "2026-11-28T10:00:00Z"

type ctWProc struct {
	PID   int    `json:"pid"`
	PPID  int    `json:"ppid"`
	UID   int    `json:"uid"`
	Comm  string `json:"comm"`
	Start string `json:"start,omitempty"`
}

type ctWMemory struct {
	Pressure string  `json:"pressure"`
	SwapMB   float64 `json:"swap_mb"`
	FreePct  float64 `json:"free_pct"`
}

// ctWStep is one step. Script fields (ps, proc, load...) replace what the
// service's host answers from then on; absent ones keep their last value.
type ctWStep struct {
	Op string `json:"op"`
	// MS moves the clock before the step runs.
	MS int64 `json:"ms,omitempty"`

	PS      *string               `json:"ps,omitempty"`
	PSArgs  *string               `json:"ps_args,omitempty"`
	Etime   *string               `json:"etime,omitempty"`
	Threads *string               `json:"threads,omitempty"`
	Pmset   *string               `json:"pmset,omitempty"`
	Sample  *string               `json:"sample,omitempty"`
	Proc    map[string]string     `json:"proc,omitempty"`
	Load    *[3]float64           `json:"load,omitempty"`
	Memory  *ctWMemory            `json:"memory,omitempty"`
	Limits  map[string]LimitUsage `json:"limits,omitempty"`
	Disk    *float64              `json:"disk,omitempty"`
	CPU     *int64                `json:"cpu_nanos,omitempty"`

	// spawn: the process table of the probe.
	Procs []ctWProc         `json:"procs,omitempty"`
	Argv  map[string]string `json:"argv,omitempty"`
	Cwds  map[string]string `json:"cwds,omitempty"`

	// request.
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`

	// subscribe: whether the stream carries samples.
	Samples bool `json:"samples,omitempty"`
}

type ctWInput struct {
	OS         string    `json:"os"`
	NCPU       int       `json:"ncpu"`
	NProcLimit int       `json:"nproc_limit"`
	Start      string    `json:"start"`
	IntervalMS int64     `json:"interval_ms"`
	UID        int       `json:"uid"`
	ConfigYAML string    `json:"config_yaml,omitempty"`
	OriginMax  int       `json:"origin_max_records,omitempty"`
	Steps      []ctWStep `json:"steps"`
}

// ctWScript is what the scripted host answers right now.
type ctWScript struct {
	mu      sync.Mutex
	ps      *string
	psArgs  *string
	etime   *string
	threads *string
	pmset   *string
	sample  *string
	proc    map[string]string
	load    *[3]float64
	memory  *ctWMemory
	limits  map[string]LimitUsage
	disk    *float64
	cpu     *int64
}

func (s *ctWScript) apply(st ctWStep) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.PS != nil {
		s.ps = st.PS
	}
	if st.PSArgs != nil {
		s.psArgs = st.PSArgs
	}
	if st.Etime != nil {
		s.etime = st.Etime
	}
	if st.Threads != nil {
		s.threads = st.Threads
	}
	if st.Pmset != nil {
		s.pmset = st.Pmset
	}
	if st.Sample != nil {
		s.sample = st.Sample
	}
	if st.Proc != nil {
		s.proc = st.Proc
	}
	if st.Load != nil {
		s.load = st.Load
	}
	if st.Memory != nil {
		s.memory = st.Memory
	}
	if st.Limits != nil {
		s.limits = st.Limits
	}
	if st.Disk != nil {
		s.disk = st.Disk
	}
	if st.CPU != nil {
		s.cpu = st.CPU
	}
}

func (s *ctWScript) Run(_ context.Context, cmd proc.Cmd) (proc.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := func(text *string) (proc.Result, error) {
		if text == nil {
			return proc.Result{ExitCode: 1, Stderr: []byte("not scripted")}, nil
		}
		return proc.Result{Stdout: []byte(*text)}, nil
	}
	a := cmd.Args
	switch cmd.Name {
	case "ps":
		switch {
		case len(a) == 2 && (a[0] == "-eo" || a[0] == "-Ao") && a[1] == "pid=,ppid=,rss=,%cpu=,comm=":
			return out(s.ps)
		case len(a) == 2 && (a[0] == "-eo" || a[0] == "-Ao") && a[1] == "pid=,ppid=,%cpu=,etime=,comm=":
			return out(s.etime)
		case len(a) == 4 && a[0] == "-o" && a[1] == "pid=,args=" && a[2] == "-p":
			return out(s.psArgs)
		case len(a) > 0 && a[0] == "-L":
			return out(s.threads)
		}
	case "pmset":
		return out(s.pmset)
	case "sample":
		if s.sample == nil {
			return proc.Result{ExitCode: 1, Stderr: []byte("sample: requires root")}, nil
		}
		for i := 0; i+1 < len(a); i++ {
			if a[i] == "-file" {
				if err := os.WriteFile(a[i+1], []byte(*s.sample), 0o600); err != nil {
					return proc.Result{ExitCode: -1}, err
				}
				return proc.Result{Stdout: []byte("Sampling process...\n")}, nil
			}
		}
	}
	return proc.Result{ExitCode: -1}, errors.New("unexpected " + cmd.Name + " " + strings.Join(a, " "))
}

func (s *ctWScript) read(path string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if text, ok := s.proc[path]; ok {
		return []byte(text), nil
	}
	return nil, os.ErrNotExist
}

// ctWBackend is a scripted spawn backend.
type ctWBackend struct {
	mu                   sync.Mutex
	rows                 []SpawnProcess
	argv, cwds           map[int]string
	uidLimit, totalLimit int
}

func (b *ctWBackend) List() ([]SpawnProcess, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]SpawnProcess(nil), b.rows...), nil
}

func (b *ctWBackend) Argv(pid int) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.argv[pid], nil
}

func (b *ctWBackend) Limits() (int, int) { return b.uidLimit, b.totalLimit }

func (b *ctWBackend) Cwds(_ context.Context, pids []int) map[int]string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[int]string{}
	for _, p := range pids {
		if d, ok := b.cwds[p]; ok {
			out[p] = d
		}
	}
	return out
}

func ctWInts(m map[string]string) map[int]string {
	out := map[int]string{}
	for k, v := range m {
		var n int
		_, _ = fmt.Sscan(k, &n)
		out[n] = v
	}
	return out
}

// ctWIdleStore counts the writes in flight so a step can wait for the spawn
// persister, which writes asynchronously.
type ctWIdleStore struct {
	*store.DB
	busy atomic.Int32
}

func (s *ctWIdleStore) UpsertAlert(ctx context.Context, row store.AlertRow) error {
	s.busy.Add(1)
	defer s.busy.Add(-1)
	return s.DB.UpsertAlert(ctx, row)
}

func (s *ctWIdleStore) SaveHostSample(ctx context.Context, at time.Time, data []byte) error {
	s.busy.Add(1)
	defer s.busy.Add(-1)
	return s.DB.SaveHostSample(ctx, at, data)
}

// settle waits until the spawn persister has nothing queued or in flight.
func (s *ctWIdleStore) settle(svc *Service) {
	idle := 0
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		svc.spawnPersistMu.Lock()
		queued := 0
		if svc.spawnPersistQueue != nil {
			queued = len(svc.spawnPersistQueue)
		}
		svc.spawnPersistMu.Unlock()
		if queued == 0 && s.busy.Load() == 0 {
			if idle++; idle >= 6 {
				return
			}
			continue
		}
		idle = 0
	}
}

type ctWConn struct {
	conn net.Conn
	r    *bufio.Reader
}

func ctWDial(t *testing.T, socket string) *ctWConn {
	t.Helper()
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &ctWConn{conn: conn, r: bufio.NewReader(conn)}
}

func (c *ctWConn) call(t *testing.T, id int, method string, params json.RawMessage) []byte {
	t.Helper()
	line := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q`, id, method)
	if len(params) > 0 {
		line += `,"params":` + string(params)
	}
	line += "}\n"
	if _, err := c.conn.Write([]byte(line)); err != nil {
		t.Fatal(err)
	}
	for {
		msg, err := jsonrpc.ReadMessage(c.r)
		if err != nil {
			t.Fatal(err)
		}
		var head struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(msg, &head) == nil && head.Method == "" && string(head.ID) == fmt.Sprint(id) {
			return append(msg, '\n')
		}
	}
}

// drain reads every line until the connection has been idle for a while.
func (c *ctWConn) drain(t *testing.T) []byte {
	t.Helper()
	var out bytes.Buffer
	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		msg, err := jsonrpc.ReadMessage(c.r)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				_ = c.conn.SetReadDeadline(time.Time{})
				return out.Bytes()
			}
			t.Fatal(err)
		}
		out.Write(msg)
		out.WriteByte('\n')
	}
}

func ctWRun(t *testing.T, name string, in ctWInput) {
	t.Helper()
	c := contracttest.New(t, "daemon-watch", name)
	origLocal := time.Local
	time.Local = time.FixedZone("TEST", -21600)
	defer func() { time.Local = origLocal }()
	if in.Start == "" {
		in.Start = ctWDefaultStart
	}
	if in.IntervalMS == 0 {
		in.IntervalMS = 15000
	}
	if in.UID == 0 {
		in.UID = 501
	}
	c.Input(t, in)
	start, err := time.Parse(time.RFC3339, in.Start)
	if err != nil {
		t.Fatal(err)
	}
	kind := hostos.Linux
	if in.OS == "darwin" {
		kind = hostos.Darwin
	}
	clk := clock.NewFake(start)
	script := &ctWScript{}
	db, err := store.Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	st := &ctWIdleStore{DB: db}
	metricsRing := metrics.NewCollector()
	cfg := DefaultConfig()
	if in.ConfigYAML != "" {
		cfg, _ = LoadConfig("watch.yml", func(string) ([]byte, error) { return []byte(in.ConfigYAML), nil })
	}
	backend := &ctWBackend{uidLimit: 10666, totalLimit: 99999, argv: map[int]string{}, cwds: map[int]string{}}
	var svc *Service
	collector := &Collector{
		OS: kind, Runner: script, Clock: clk, ReadFile: script.read, Metrics: metricsRing,
		NCPU: func() int { return in.NCPU },
		Disk: func() (float64, error) {
			script.mu.Lock()
			defer script.mu.Unlock()
			if script.disk == nil {
				return 0, errors.New("no disk")
			}
			return *script.disk, nil
		},
		CPUTime: func() (time.Duration, error) {
			script.mu.Lock()
			defer script.mu.Unlock()
			if script.cpu == nil {
				return 0, errors.New("no cpu time")
			}
			return time.Duration(*script.cpu), nil
		},
	}
	if kind == hostos.Darwin {
		collector.Load = func() ([3]float64, error) {
			script.mu.Lock()
			defer script.mu.Unlock()
			if script.load == nil {
				return [3]float64{}, errors.New("no load")
			}
			return *script.load, nil
		}
		collector.Memory = func() (string, float64, float64, error) {
			script.mu.Lock()
			defer script.mu.Unlock()
			if script.memory == nil {
				return "unknown", 0, 0, errors.New("no memory")
			}
			return script.memory.Pressure, script.memory.SwapMB, script.memory.FreePct, nil
		}
		collector.Limits = func(int) map[string]LimitUsage {
			script.mu.Lock()
			defer script.mu.Unlock()
			if script.limits == nil {
				return nil
			}
			out := map[string]LimitUsage{}
			for k, v := range script.limits {
				out[k] = v
			}
			return out
		}
	} else {
		// The Linux defaults, except the process limit per user, which is this
		// host's RLIMIT_NPROC.
		collector.Limits = func(n int) map[string]LimitUsage {
			uidCount := 0
			svc.mu.RLock()
			if svc.current.Spawn != nil {
				uidCount = svc.current.Spawn.ProcsUID
			}
			svc.mu.RUnlock()
			m := platformLimits(kind, script.read, n, uidCount)
			if p, ok := m["procs_per_uid"]; ok {
				m["procs_per_uid"] = usage(p.Current, in.NProcLimit)
			}
			return m
		}
	}
	svc = NewService(ServiceOptions{
		Store: st, Metrics: metricsRing, Collector: collector, Config: cfg, ConfigSet: true,
		Interval: time.Duration(in.IntervalMS) * time.Millisecond, Clock: clk, IDs: idgen.NewSequence("a"),
		SpawnBackend: backend, UID: func() int { return in.UID }, OriginMaxRecords: in.OriginMax,
		Runner: script, OS: kind, ReadFile: script.read,
	})
	t.Cleanup(svc.stopSpawnPersister)

	dir, err := os.MkdirTemp("/tmp", "spw-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	paths := daemon.Paths{Dir: dir, Socket: filepath.Join(dir, "daemon.sock"), Lock: filepath.Join(dir, "daemon.lock"), PID: filepath.Join(dir, "daemon.pid")}
	server := daemon.New(daemon.Options{Paths: paths, Version: "dev"})
	RegisterMethods(server, svc)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	var conn *ctWConn
	for i := 0; i < 200 && conn == nil; i++ {
		if raw, err := net.Dial("unix", paths.Socket); err == nil {
			_ = raw.Close()
			conn = ctWDial(t, paths.Socket)
		} else {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if conn == nil {
		t.Fatal("server did not start")
	}
	var sub *ctWConn
	var out bytes.Buffer
	nextID := 0
	for i, step := range in.Steps {
		if step.MS != 0 {
			clk.Advance(time.Duration(step.MS) * time.Millisecond)
		}
		script.apply(step)
		bgctx := context.Background()
		switch step.Op {
		case "tick":
			if err := svc.Tick(bgctx); err != nil {
				t.Fatalf("step %d tick: %v", i, err)
			}
		case "sustained":
			svc.TickSustained(bgctx, clk.Now().UTC())
		case "spawn":
			backend.mu.Lock()
			backend.rows = nil
			for _, p := range step.Procs {
				row := SpawnProcess{PID: p.PID, PPID: p.PPID, UID: p.UID, Comm: p.Comm}
				if p.Start != "" {
					at, err := time.Parse(time.RFC3339Nano, p.Start)
					if err != nil {
						t.Fatal(err)
					}
					row.Start = at
				}
				backend.rows = append(backend.rows, row)
			}
			if step.Argv != nil {
				backend.argv = ctWInts(step.Argv)
			}
			if step.Cwds != nil {
				backend.cwds = ctWInts(step.Cwds)
			}
			backend.mu.Unlock()
			if err := svc.TickSpawn(bgctx); err != nil {
				t.Fatalf("step %d spawn: %v", i, err)
			}
			st.settle(svc)
		case "request":
			nextID++
			out.Write(conn.call(t, nextID, step.Method, step.Params))
		case "subscribe":
			sub = ctWDial(t, paths.Socket)
			params, _ := json.Marshal(map[string]bool{"samples": step.Samples})
			out.Write(sub.call(t, 1, "alerts.subscribe", params))
		case "drain":
			out.Write(sub.drain(t))
		case "advance", "script":
		default:
			t.Fatalf("step %d: unknown op %q", i, step.Op)
		}
	}
	c.Expect(t, out.Bytes(), 0)
}
