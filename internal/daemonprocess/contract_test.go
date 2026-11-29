package daemonprocess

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
	"sync"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/classify"
	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/daemon"
	"github.com/kaeawc/spectra/internal/jsonrpc"
	"github.com/kaeawc/spectra/internal/process"
)

// A daemon-process case scripts the collector and the classifier behind
// process.list and process.subscribe, moves the clock by hand and asks the
// methods over a real socket. The expected stdout is every response and
// notification line the Go daemon wrote, in order. The Rust daemon replays the
// same steps (crates/daemon/tests/contract_process.rs) and must write the same
// bytes.

const ctProcDefaultStart = "2026-11-28T10:00:00Z"

// ctProcOutcome is what one collection (or classification) does: wait for a
// gate, then answer, fail or panic.
type ctProcOutcome struct {
	// Procs are the rows a collection returns.
	Procs []json.RawMessage `json:"procs,omitempty"`
	// Apply is the classification a classification writes onto the rows
	// (Only of them, or all when zero).
	Apply *ctProcApply `json:"apply,omitempty"`
	Only  int          `json:"only,omitempty"`
	Error string       `json:"error,omitempty"`
	Panic string       `json:"panic,omitempty"`
	Block string       `json:"block,omitempty"`
	// OnCancel, for a classification, waits for its context to end and
	// returns that error after writing Apply.
	OnCancel bool `json:"on_cancel,omitempty"`
}

type ctProcApply struct {
	Role     classify.Role    `json:"role,omitempty"`
	Runtime  classify.Runtime `json:"runtime,omitempty"`
	App      *classify.App    `json:"app,omitempty"`
	Evidence []string         `json:"evidence,omitempty"`
}

type ctProcStep struct {
	Op string `json:"op"`
	// collector and classifier: the outcomes of the next runs, in order.
	Outcomes []ctProcOutcome `json:"outcomes,omitempty"`
	MS       int64           `json:"ms,omitempty"`
	Method   string          `json:"method,omitempty"`
	Params   json.RawMessage `json:"params,omitempty"`
	Gate     string          `json:"gate,omitempty"`
	// subscribe: which variant the stream carries.
	Classify bool `json:"classify,omitempty"`
}

type ctProcInput struct {
	Start string `json:"start"`
	// Zero fields keep the service's defaults.
	TimeoutMS      int64        `json:"timeout_ms,omitempty"`
	AnswerWithinMS int64        `json:"answer_within_ms,omitempty"`
	GraceMS        int64        `json:"grace_ms,omitempty"`
	IntervalMS     int64        `json:"interval_ms,omitempty"`
	Steps          []ctProcStep `json:"steps"`
}

type ctProcScript struct {
	mu       sync.Mutex
	collect  []ctProcOutcome
	classify []ctProcOutcome
	gates    map[string]chan struct{}
}

func (s *ctProcScript) gate(name string) chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.gates[name]
	if !ok {
		g = make(chan struct{})
		s.gates[name] = g
	}
	return g
}

func (s *ctProcScript) next(queue *[]ctProcOutcome) ctProcOutcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(*queue) == 0 {
		return ctProcOutcome{Error: "unscripted run"}
	}
	o := (*queue)[0]
	*queue = (*queue)[1:]
	return o
}

func (s *ctProcScript) collector() CollectFunc {
	return func(ctx context.Context) ([]process.Info, error) {
		o := s.next(&s.collect)
		if o.Block != "" {
			select {
			case <-s.gate(o.Block):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		switch {
		case o.Panic != "":
			panic(o.Panic)
		case o.Error != "":
			return nil, errors.New(o.Error)
		}
		var rows []process.Info
		for _, raw := range o.Procs {
			var p process.Info
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			rows = append(rows, p)
		}
		return rows, nil
	}
}

func (s *ctProcScript) classifier() ClassifyFunc {
	return func(ctx context.Context, rows []process.Info) error {
		o := s.next(&s.classify)
		if o.Block != "" {
			select {
			case <-s.gate(o.Block):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		switch {
		case o.Panic != "":
			panic(o.Panic)
		}
		if a := o.Apply; a != nil {
			for i := range rows {
				if o.Only > 0 && i >= o.Only {
					break
				}
				rows[i].Role, rows[i].Runtime, rows[i].App, rows[i].Evidence = a.Role, a.Runtime, a.App, a.Evidence
			}
		}
		if o.OnCancel {
			<-ctx.Done()
			return ctx.Err()
		}
		if o.Error != "" {
			return errors.New(o.Error)
		}
		return nil
	}
}

type ctProcConn struct {
	conn net.Conn
	r    *bufio.Reader
}

func (c *ctProcConn) call(t *testing.T, id int, method string, params json.RawMessage) []byte {
	t.Helper()
	line := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q`, id, method)
	if len(params) > 0 {
		line += `,"params":` + string(params)
	}
	if _, err := c.conn.Write([]byte(line + "}\n")); err != nil {
		t.Fatal(err)
	}
	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(20 * time.Second))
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
func (c *ctProcConn) drain(t *testing.T) []byte {
	t.Helper()
	var out bytes.Buffer
	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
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

func ctProcDial(t *testing.T, socket string) *ctProcConn {
	t.Helper()
	for i := 0; i < 200; i++ {
		if raw, err := net.Dial("unix", socket); err == nil {
			t.Cleanup(func() { _ = raw.Close() })
			return &ctProcConn{conn: raw, r: bufio.NewReader(raw)}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("server did not start")
	return nil
}

func ctProcRun(t *testing.T, name string, in ctProcInput) {
	t.Helper()
	c := contracttest.New(t, "daemon-process", name)
	if in.Start == "" {
		in.Start = ctProcDefaultStart
	}
	c.Input(t, in)
	start, err := time.Parse(time.RFC3339, in.Start)
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(start)
	script := &ctProcScript{gates: map[string]chan struct{}{}}
	ms := func(v int64) time.Duration { return time.Duration(v) * time.Millisecond }
	svc := NewService(Options{
		Collect: script.collector(), Classify: script.classifier(), Clock: clk,
		Timeout: ms(in.TimeoutMS), AnswerWithin: ms(in.AnswerWithinMS), Interval: ms(in.IntervalMS),
	})
	if in.GraceMS > 0 {
		svc.grace = ms(in.GraceMS)
	}

	dir, err := os.MkdirTemp("/tmp", "spdp-")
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
	t.Cleanup(func() {
		script.mu.Lock()
		for _, g := range script.gates {
			select {
			case <-g:
			default:
				close(g)
			}
		}
		script.mu.Unlock()
		cancel()
		<-done
	})
	conn := ctProcDial(t, paths.Socket)
	var sub *ctProcConn
	var out bytes.Buffer
	nextID := 0
	for i, step := range in.Steps {
		switch step.Op {
		case "collector":
			script.mu.Lock()
			script.collect = append([]ctProcOutcome(nil), step.Outcomes...)
			script.mu.Unlock()
		case "classifier":
			script.mu.Lock()
			script.classify = append([]ctProcOutcome(nil), step.Outcomes...)
			script.mu.Unlock()
		case "advance":
			clk.Advance(ms(step.MS))
		case "release":
			g := script.gate(step.Gate)
			select {
			case <-g:
			default:
				close(g)
			}
		case "settle":
			// Waits until no collection or classification is in flight.
			deadline := time.Now().Add(10 * time.Second)
			for {
				svc.mu.Lock()
				busy := svc.plain.inflight != nil || svc.classed.inflight != nil
				svc.mu.Unlock()
				if !busy {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("step %d: still collecting", i)
				}
				time.Sleep(2 * time.Millisecond)
			}
		case "request":
			nextID++
			out.Write(conn.call(t, nextID, step.Method, step.Params))
		case "subscribe":
			sub = ctProcDial(t, paths.Socket)
			params, _ := json.Marshal(map[string]bool{"classify": step.Classify})
			out.Write(sub.call(t, 1, MethodSubscribe, params))
		case "drain":
			out.Write(sub.drain(t))
		default:
			t.Fatalf("step %d: unknown op %q", i, step.Op)
		}
	}
	c.Expect(t, out.Bytes(), 0)
}
