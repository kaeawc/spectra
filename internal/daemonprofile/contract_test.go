package daemonprofile

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/daemon"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/jsonrpc"
)

// A daemon-profile case asks the profile.* methods over a real socket and
// records every response line: the parameter checks, the unsupported answer
// off macOS, and the errors of unknown jobs. A case starts no job: job ids
// are random and a capture's timing is real, so the lifecycle is covered by
// each build's own tests. The Rust daemon replays the cases
// (crates/daemon/tests/contract_profile.rs) and must write the same bytes.

type ctProfRequest struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type ctProfInput struct {
	// OS is the platform the captures are gated on: "darwin" or "linux".
	OS       string          `json:"os"`
	Requests []ctProfRequest `json:"requests"`
}

func ctProfRun(t *testing.T, name string, in ctProfInput) {
	t.Helper()
	c := contracttest.New(t, "daemon-profile", name)
	c.Input(t, in)
	kind := hostos.Darwin
	if in.OS == "linux" {
		kind = hostos.Linux
	}
	svc := NewService(Options{OS: kind, CreatePerm: 0o644})
	t.Cleanup(func() { svc.Close(5 * time.Second) })

	dir, err := os.MkdirTemp("/tmp", "spdv-")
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
