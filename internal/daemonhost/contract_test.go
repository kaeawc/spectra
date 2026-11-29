package daemonhost

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/daemon"
	"github.com/kaeawc/spectra/internal/hostload"
	"github.com/kaeawc/spectra/internal/idle"
	"github.com/kaeawc/spectra/internal/jsonrpc"
)

// A daemon-host case scripts the collectors behind the host-facts methods and
// asks the daemon's RPC methods, with the clock moved by hand. The expected
// stdout is every response line the Go daemon wrote, in order. The Rust daemon
// replays the same steps (crates/daemon/tests/contract_host.rs) and must write
// the same bytes.

const ctHostDefaultStart = "2026-11-28T10:00:00Z"

// ctHostOutcome is what one collection does: wait for a gate, then answer with
// JSON, fail with an error, or panic.
type ctHostOutcome struct {
	JSON  string `json:"json,omitempty"`
	Error string `json:"error,omitempty"`
	Panic string `json:"panic,omitempty"`
	// Block holds the collection until the gate of that name is released (or
	// its context ends, which fails it).
	Block string `json:"block,omitempty"`
}

type ctHostStep struct {
	Op string `json:"op"`
	// collector: the outcomes the method's next collections take, in order.
	Method   string          `json:"method,omitempty"`
	Outcomes []ctHostOutcome `json:"outcomes,omitempty"`
	// advance: moves the clock.
	MS int64 `json:"ms,omitempty"`
	// request.
	Params json.RawMessage `json:"params,omitempty"`
	// release: opens a gate.
	Gate string `json:"gate,omitempty"`
}

type ctHostInput struct {
	Start string `json:"start"`
	// TimeoutMS and AnswerWithinMS override the service's defaults.
	TimeoutMS      int64        `json:"timeout_ms,omitempty"`
	AnswerWithinMS int64        `json:"answer_within_ms,omitempty"`
	Steps          []ctHostStep `json:"steps"`
}

// ctHostScript is what the scripted collectors do right now.
type ctHostScript struct {
	mu    sync.Mutex
	queue map[string][]ctHostOutcome
	gates map[string]chan struct{}
}

func (s *ctHostScript) gate(name string) chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.gates[name]
	if !ok {
		g = make(chan struct{})
		s.gates[name] = g
	}
	return g
}

func (s *ctHostScript) collector(method string) CollectFunc {
	return func(ctx context.Context) (any, error) {
		s.mu.Lock()
		var o ctHostOutcome
		if q := s.queue[method]; len(q) > 0 {
			o, s.queue[method] = q[0], q[1:]
		} else {
			o = ctHostOutcome{Error: "unscripted collection"}
		}
		s.mu.Unlock()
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
			return nil, fmt.Errorf("%s", o.Error)
		}
		return json.RawMessage(o.JSON), nil
	}
}

type ctHostConn struct {
	conn net.Conn
	r    *bufio.Reader
}

func (c *ctHostConn) call(t *testing.T, id int, method string, params json.RawMessage) []byte {
	t.Helper()
	line := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q`, id, method)
	if len(params) > 0 {
		line += `,"params":` + string(params)
	}
	if _, err := c.conn.Write([]byte(line + "}\n")); err != nil {
		t.Fatal(err)
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	msg, err := jsonrpc.ReadMessage(c.r)
	if err != nil {
		t.Fatal(err)
	}
	return append(msg, '\n')
}

func ctHostRun(t *testing.T, name string, in ctHostInput) {
	t.Helper()
	c := contracttest.New(t, "daemon-host", name)
	if in.Start == "" {
		in.Start = ctHostDefaultStart
	}
	c.Input(t, in)
	start, err := time.Parse(time.RFC3339, in.Start)
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(start)
	script := &ctHostScript{queue: map[string][]ctHostOutcome{}, gates: map[string]chan struct{}{}}
	svc := NewService(Options{
		Memory:       script.collector(MethodMemory),
		Thermal:      script.collector(MethodThermal),
		Power:        script.collector(MethodPower),
		Network:      script.collector(MethodNetwork),
		Whatswrong:   script.collector(MethodWhatswrong),
		Clock:        clk,
		Timeout:      time.Duration(in.TimeoutMS) * time.Millisecond,
		AnswerWithin: time.Duration(in.AnswerWithinMS) * time.Millisecond,
	})
	// A rejected report call never reaches the host.
	reports := &Reports{
		Load: func() hostload.ReportDeps {
			t.Error("load deps were read for a call the daemon should reject")
			return hostload.ReportDeps{}
		},
		Idle: func() idle.ReportDeps {
			t.Error("idle deps were read for a call the daemon should reject")
			return idle.ReportDeps{}
		},
	}

	dir, err := os.MkdirTemp("/tmp", "spdh-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	paths := daemon.Paths{Dir: dir, Socket: filepath.Join(dir, "daemon.sock"), Lock: filepath.Join(dir, "daemon.lock"), PID: filepath.Join(dir, "daemon.pid")}
	server := daemon.New(daemon.Options{Paths: paths, Version: "dev"})
	RegisterMethods(server, svc)
	RegisterReports(server, reports)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Run(ctx) }()
	t.Cleanup(func() {
		// Let any collection still blocked on a gate finish.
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
	var conn *ctHostConn
	for i := 0; i < 200 && conn == nil; i++ {
		if raw, err := net.Dial("unix", paths.Socket); err == nil {
			conn = &ctHostConn{conn: raw, r: bufio.NewReader(raw)}
			t.Cleanup(func() { _ = raw.Close() })
		} else {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if conn == nil {
		t.Fatal("server did not start")
	}
	var out bytes.Buffer
	nextID := 0
	for i, step := range in.Steps {
		switch step.Op {
		case "collector":
			script.mu.Lock()
			script.queue[step.Method] = append([]ctHostOutcome(nil), step.Outcomes...)
			script.mu.Unlock()
		case "advance":
			clk.Advance(time.Duration(step.MS) * time.Millisecond)
		case "release":
			g := script.gate(step.Gate)
			select {
			case <-g:
			default:
				close(g)
			}
		case "settle":
			m := svc.methods[step.Method]
			deadline := time.Now().Add(10 * time.Second)
			for {
				m.mu.Lock()
				busy := m.inflight != nil
				m.mu.Unlock()
				if !busy {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("step %d: %s still collecting", i, step.Method)
				}
				time.Sleep(2 * time.Millisecond)
			}
		case "request":
			nextID++
			out.Write(conn.call(t, nextID, step.Method, step.Params))
		default:
			t.Fatalf("step %d: unknown op %q", i, step.Op)
		}
	}
	c.Expect(t, out.Bytes(), 0)
}
