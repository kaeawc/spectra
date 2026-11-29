package daemoninventory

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
	"github.com/kaeawc/spectra/internal/daemon"
	"github.com/kaeawc/spectra/internal/jsonrpc"
	"github.com/kaeawc/spectra/internal/snapshot"
	"github.com/kaeawc/spectra/internal/store"
	"github.com/kaeawc/spectra/internal/toolchain"
)

// A daemon-inventory case asks toolchain.current and snapshot.list over a real
// socket and records every response line: the parameter checks, the list over
// scripted stored rows (filtered by kind, an array when empty), a store that
// fails, and a toolchain collection that never ends. The Rust daemon replays
// the cases (crates/daemon/tests/contract_inventory.rs) and must write the
// same bytes. timeline.report and snapshot.diff are not recorded: their
// commands are not ported.

// ctInvRow is one stored snapshot row.
type ctInvRow struct {
	ID          string `json:"id"`
	MachineUUID string `json:"machine_uuid,omitempty"`
	TakenAt     string `json:"taken_at"`
	Kind        string `json:"kind"`
	Tag         string `json:"tag,omitempty"`
	Name        string `json:"name,omitempty"`
	SpectraVer  string `json:"spectra_ver,omitempty"`
	AppCount    int    `json:"app_count,omitempty"`
}

type ctInvRequest struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type ctInvInput struct {
	TimeoutMS int64 `json:"timeout_ms,omitempty"`
	// Rows are what the store holds; StoreError makes it fail instead.
	Rows       []ctInvRow `json:"rows,omitempty"`
	StoreError string     `json:"store_error,omitempty"`
	// Toolchain is how a toolchain collection behaves: "block" waits for its
	// context to end; empty finds nothing.
	Toolchain string         `json:"toolchain,omitempty"`
	Requests  []ctInvRequest `json:"requests"`
}

type ctInvReader struct {
	rows []store.SnapshotRow
	err  error
}

func (r ctInvReader) ListSnapshots(context.Context, string) ([]store.SnapshotRow, error) {
	return r.rows, r.err
}

func (ctInvReader) GetSnapshot(context.Context, string) (store.SnapshotRow, error) {
	return store.SnapshotRow{}, store.ErrNotFound
}

func (ctInvReader) GetSnapshotJSON(context.Context, string) ([]byte, error) {
	return nil, store.ErrNotFound
}

func (ctInvReader) MostRecentSnapshotOlderThan(context.Context, time.Time) (*snapshot.Snapshot, error) {
	return nil, store.ErrNotFound
}

func ctInvRun(t *testing.T, name string, in ctInvInput) {
	t.Helper()
	c := contracttest.New(t, "daemon-inventory", name)
	c.Input(t, in)
	var rows []store.SnapshotRow
	for _, r := range in.Rows {
		at, err := time.Parse(time.RFC3339, r.TakenAt)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, store.SnapshotRow{ID: r.ID, MachineUUID: r.MachineUUID, TakenAt: at, Kind: r.Kind, Tag: r.Tag, Name: r.Name, SpectraVer: r.SpectraVer, AppCount: r.AppCount})
	}
	reader := ctInvReader{rows: rows}
	if in.StoreError != "" {
		reader.err = errors.New(in.StoreError)
	}
	ms := time.Duration(in.TimeoutMS) * time.Millisecond
	svc := NewService(Options{
		Snapshots: reader,
		Toolchain: func(ctx context.Context) toolchain.CollectOptions {
			return toolchain.CollectOptions{CmdRunner: func(string, ...string) ([]byte, error) {
				if in.Toolchain == "block" {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return nil, errors.New("not found")
			}}
		},
		ToolchainTimeout: ms, SnapshotListTimeout: ms,
	})

	dir, err := os.MkdirTemp("/tmp", "spdv-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	paths := daemon.Paths{Dir: dir, Socket: filepath.Join(dir, "daemon.sock"), Lock: filepath.Join(dir, "daemon.lock"), PID: filepath.Join(dir, "daemon.pid")}
	server := daemon.New(daemon.Options{Paths: paths, Version: "dev"})
	server.Register(MethodToolchain, svc.toolchainRPC)
	server.Register(MethodSnapshotList, svc.snapshotListRPC)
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
