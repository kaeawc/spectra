package daemonjvm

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

	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/daemon"
	"github.com/kaeawc/spectra/internal/jsonrpc"
	"github.com/kaeawc/spectra/internal/jvm"
	"github.com/kaeawc/spectra/internal/rules"
	"github.com/kaeawc/spectra/internal/snapshot"
)

// A daemon-jvm case scripts the JVM list and the JDK tools behind the daemon's
// JVM methods, moves the clock by hand and asks the methods over a real
// socket. The expected stdout is every response line the Go daemon wrote. The
// Rust daemon replays the same steps (crates/daemon/tests/contract_jvm.rs) and
// must write the same bytes.

const ctJVMDefaultStart = "2026-11-28T10:00:00Z"

// ctJVMList is what one jvm.list collection does.
type ctJVMList struct {
	// PIDs are the JVMs it finds; ReplyJSON, filled in when the case is
	// recorded, is how they encode.
	PIDs        []int  `json:"pids,omitempty"`
	ReplyJSON   string `json:"reply_json,omitempty"`
	Unavailable bool   `json:"unavailable,omitempty"`
	Panic       string `json:"panic,omitempty"`
	// Block holds the collection until its context ends, then returns what
	// it has (a partial list).
	Block bool `json:"block,omitempty"`
}

type ctJVMStep struct {
	Op string `json:"op"`
	// list: the outcomes of the next collections.
	List   []ctJVMList     `json:"list,omitempty"`
	MS     int64           `json:"ms,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
}

type ctJVMInput struct {
	Start             string `json:"start"`
	ListTimeoutMS     int64  `json:"list_timeout_ms,omitempty"`
	ReadTimeoutMS     int64  `json:"read_timeout_ms,omitempty"`
	FindingsTimeoutMS int64  `json:"findings_timeout_ms,omitempty"`
	// Snapshot is what the snapshot behind jvm.findings does: "two" has two
	// JVMs (12 and 123) and an empty rule catalog, "warn" has none and two
	// warnings, "block" waits for its context to end, "panic" panics.
	Snapshot string `json:"snapshot,omitempty"`
	// Tool is how the JDK tool behind a read behaves: "block" waits for its
	// context to end, "panic" panics; empty fails at once.
	Tool  string      `json:"tool,omitempty"`
	Steps []ctJVMStep `json:"steps"`
}

func ctJVMRun(t *testing.T, name string, in ctJVMInput) {
	t.Helper()
	c := contracttest.New(t, "daemon-jvm", name)
	if in.Start == "" {
		in.Start = ctJVMDefaultStart
	}
	for i := range in.Steps {
		for j := range in.Steps[i].List {
			l := &in.Steps[i].List[j]
			infos := []jvm.Info{}
			for _, p := range l.PIDs {
				infos = append(infos, jvm.Info{PID: p})
			}
			b, err := json.Marshal(infos)
			if err != nil {
				t.Fatal(err)
			}
			l.ReplyJSON = string(b)
		}
	}
	c.Input(t, in)
	start, err := time.Parse(time.RFC3339, in.Start)
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(start)
	var mu sync.Mutex
	var queue []ctJVMList
	list := func(ctx context.Context) ([]jvm.Info, bool) {
		mu.Lock()
		var o ctJVMList
		if len(queue) > 0 {
			o, queue = queue[0], queue[1:]
		}
		mu.Unlock()
		if o.Panic != "" {
			panic(o.Panic)
		}
		if o.Block {
			<-ctx.Done()
		}
		var infos []jvm.Info
		for _, p := range o.PIDs {
			infos = append(infos, jvm.Info{PID: p})
		}
		return infos, !o.Unavailable
	}
	runner := func(ctx context.Context) jvm.CmdRunner {
		return func(string, ...string) ([]byte, error) {
			switch in.Tool {
			case "block":
				<-ctx.Done()
				return nil, ctx.Err()
			case "panic":
				panic("boom")
			}
			return nil, errors.New("no such process")
		}
	}
	ms := func(v int64) time.Duration { return time.Duration(v) * time.Millisecond }
	snap := func(ctx context.Context) snapshot.Snapshot {
		switch in.Snapshot {
		case "block":
			<-ctx.Done()
		case "panic":
			panic("boom")
		case "warn":
			return snapshot.Snapshot{Warnings: []string{"jvm: jps not found in PATH", "toolchain: no JDKs"}}
		}
		return snapshot.Snapshot{JVMs: []jvm.Info{{PID: 12}, {PID: 123}}}
	}
	svc := NewService(Options{
		List: list, Runner: runner, Clock: clk, ListTimeout: ms(in.ListTimeoutMS), ReadTimeout: ms(in.ReadTimeoutMS),
		Snapshot: snap, Catalog: []rules.Rule{}, FindingsTimeout: ms(in.FindingsTimeoutMS),
	})

	dir, err := os.MkdirTemp("/tmp", "spdj-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	paths := daemon.Paths{Dir: dir, Socket: filepath.Join(dir, "daemon.sock"), Lock: filepath.Join(dir, "daemon.lock"), PID: filepath.Join(dir, "daemon.pid")}
	server := daemon.New(daemon.Options{Paths: paths, Version: "dev"})
	server.Register(MethodList, svc.listRPC)
	server.Register(MethodFindings, svc.findingsRPC)
	RegisterReadMethods(server, svc)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	var conn net.Conn
	for i := 0; i < 200 && conn == nil; i++ {
		if raw, err := net.Dial("unix", paths.Socket); err == nil {
			conn = raw
			t.Cleanup(func() { _ = raw.Close() })
		} else {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if conn == nil {
		t.Fatal("server did not start")
	}
	r := bufio.NewReader(conn)
	var out bytes.Buffer
	nextID := 0
	for i, step := range in.Steps {
		switch step.Op {
		case "list":
			mu.Lock()
			queue = append([]ctJVMList(nil), step.List...)
			mu.Unlock()
		case "advance":
			clk.Advance(ms(step.MS))
		case "request":
			nextID++
			line := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q`, nextID, step.Method)
			if len(step.Params) > 0 {
				line += `,"params":` + string(step.Params)
			}
			if _, err := conn.Write([]byte(line + "}\n")); err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
			msg, err := jsonrpc.ReadMessage(r)
			if err != nil {
				t.Fatal(err)
			}
			out.Write(msg)
			out.WriteByte('\n')
		default:
			t.Fatalf("step %d: unknown op %q", i, step.Op)
		}
	}
	c.Expect(t, out.Bytes(), 0)
}
