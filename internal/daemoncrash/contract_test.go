package daemoncrash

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
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/crashquery"
	"github.com/kaeawc/spectra/internal/daemon"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/jsonrpc"
)

// A daemon-crash case asks the crash and symbolicate methods over a real
// socket and records every response line. The work behind them is scripted: a
// reports directory that blocks or panics, an inspect that cannot read, an atos
// that never answers. daemon-crash-host cases use the real services on a
// stated OS and record what they answer before touching the host: the
// default reports directory and the macOS gate with the unsupported report it
// carries. The Rust daemon replays them (crates/daemon/tests/contract_crash.rs
// and crates/cli/tests/contract_crash.rs) and must write the same bytes.

type ctCrashRequest struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type ctCrashInput struct {
	// TimeoutMS bounds every call.
	TimeoutMS int64 `json:"timeout_ms,omitempty"`
	// OS is the host the real services gate on (daemon-crash-host).
	OS string `json:"os,omitempty"`
	// NoHome clears the home directory the default reports directory is under.
	NoHome bool `json:"no_home,omitempty"`
	// Work is what the scripted work of every method does: "block" waits for
	// its context to end, "panic" panics, "error" fails with a message.
	Work     string           `json:"work,omitempty"`
	Requests []ctCrashRequest `json:"requests"`
}

func ctCrashRun(t *testing.T, kind, name string, in ctCrashInput) {
	t.Helper()
	c := contracttest.New(t, kind, name)
	c.Input(t, in)
	ms := time.Duration(in.TimeoutMS) * time.Millisecond
	opts := Options{SweepTimeout: ms, InspectTimeout: ms, SymbolicateTimeout: ms}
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
	work := func(ctx context.Context) error {
		switch in.Work {
		case "block":
			<-ctx.Done()
			return ctx.Err()
		case "panic":
			panic("boom")
		case "error":
			return errors.New("scripted failure")
		}
		return nil
	}
	opts.Source = func(string) crashquery.Source {
		return crashquery.Source{
			List: func(ctx context.Context) ([]string, error) { return nil, work(ctx) },
			Read: func(string) ([]byte, error) { return nil, errors.New("no such file") },
		}
	}
	opts.Read = func(string) ([]byte, error) { return nil, errors.New("no such file") }
	opts.Symbolicate = func(ctx context.Context, _ string, _ ...string) ([]byte, error) { return nil, work(ctx) }
	opts.Home = "/Users/me"
	svc := NewService(opts)
	if in.NoHome {
		svc.opts.Home = ""
	}

	dir, err := os.MkdirTemp("/tmp", "spdc-")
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
