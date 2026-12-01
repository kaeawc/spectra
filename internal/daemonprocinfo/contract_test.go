package daemonprocinfo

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

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/daemon"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/jsonrpc"
	"github.com/kaeawc/spectra/internal/logquery"
	"github.com/kaeawc/spectra/internal/owner"
	"github.com/kaeawc/spectra/internal/process"
)

// A daemon-procinfo case asks the lineage, owner, services and logs methods
// over a real socket and records every response line. Work behind them is
// scripted: a lineage collection that finds nothing, an owner lookup that
// fails, panics or never ends. The host-dependent half (the macOS gate, the
// grep and window checks, which the Rust daemon makes in the CLI's collectors)
// is recorded as daemon-procinfo-host with the real services and a stated OS.
// The Rust daemon replays the cases (crates/daemon/tests/contract_procinfo.rs
// and crates/cli/tests/contract_procinfo.rs) and must write the same bytes.

// ctInfoOutcome is what the scripted work of a method does.
type ctInfoOutcome struct {
	// Missing, for lineage, collects no rows, so the pid is not found.
	Missing bool   `json:"missing,omitempty"`
	Error   string `json:"error,omitempty"`
	Panic   string `json:"panic,omitempty"`
	// Block holds the work until its context ends.
	Block bool `json:"block,omitempty"`
}

type ctInfoRequest struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type ctInfoInput struct {
	// TimeoutMS bounds the lineage, services and logs calls.
	TimeoutMS int64 `json:"timeout_ms,omitempty"`
	// OS is the host the service gates on (daemon-procinfo-host).
	OS string `json:"os,omitempty"`
	// Work is the outcome of each method's scripted work, by method name.
	Work     map[string]ctInfoOutcome `json:"work,omitempty"`
	Requests []ctInfoRequest          `json:"requests"`
}

func ctInfoRun(t *testing.T, kind, name string, in ctInfoInput) {
	t.Helper()
	c := contracttest.New(t, kind, name)
	c.Input(t, in)
	var mu sync.Mutex
	work := func(method string, ctx context.Context) (ctInfoOutcome, error) {
		mu.Lock()
		o := in.Work[method]
		mu.Unlock()
		switch {
		case o.Panic != "":
			panic(o.Panic)
		case o.Block:
			<-ctx.Done()
			return o, ctx.Err()
		case o.Error != "":
			return o, errors.New(o.Error)
		}
		return o, nil
	}
	opts := Options{LineageTimeout: time.Duration(in.TimeoutMS) * time.Millisecond, ServicesTimeout: time.Duration(in.TimeoutMS) * time.Millisecond, LogsTimeout: time.Duration(in.TimeoutMS) * time.Millisecond}
	switch in.OS {
	case "linux":
		opts.OS = hostos.Linux
		defer hostos.SetForTest(hostos.Linux)()
	case "darwin":
		opts.OS = hostos.Darwin
		defer hostos.SetForTest(hostos.Darwin)()
	default:
		opts.OS = hostos.Darwin
	}
	opts.Processes = process.CollectorFunc(func(ctx context.Context, _ process.CollectOptions) []process.Info {
		o, _ := work(MethodLineage, ctx)
		if o.Missing {
			return []process.Info{{PID: 1, Command: "launchd"}}
		}
		return []process.Info{{PID: 1, Command: "launchd"}, {PID: 2, PPID: 1, Command: "child"}}
	})
	opts.OwnerFind = func(ctx context.Context, _ owner.Target) (owner.Result, error) {
		_, err := work(MethodOwner, ctx)
		return owner.Result{}, err
	}
	opts.OwnerUnder = func(int) owner.UnderFunc {
		return func(ctx context.Context, _ []string) (owner.UnderResult, error) {
			_, err := work(MethodOwner+" under", ctx)
			return owner.UnderResult{}, err
		}
	}
	opts.Logs = logquery.Query{OS: opts.OS}
	svc := NewService(opts)

	dir, err := os.MkdirTemp("/tmp", "spdi-")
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
	for i, req := range in.Requests {
		line := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q`, i+1, req.Method)
		if len(req.Params) > 0 {
			line += `,"params":` + string(req.Params)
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
	}
	c.Expect(t, out.Bytes(), 0)
}
