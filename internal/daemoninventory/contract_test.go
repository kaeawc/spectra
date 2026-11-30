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

	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/daemon"
	"github.com/kaeawc/spectra/internal/jsonrpc"
	"github.com/kaeawc/spectra/internal/snapshot"
	"github.com/kaeawc/spectra/internal/store"
	"github.com/kaeawc/spectra/internal/timeline"
	"github.com/kaeawc/spectra/internal/toolchain"
)

// A daemon-inventory case asks toolchain.current and snapshot.list over a real
// socket and records every response line: the parameter checks, the list over
// scripted stored rows (filtered by kind, an array when empty), a store that
// fails, and a toolchain collection that never ends. The Rust daemon replays
// the cases (crates/daemon/tests/contract_inventory.rs) and must write the
// same bytes. timeline.report runs over scripted sources at a fixed clock, and
// snapshot.diff over stored snapshots and a scripted live capture, so the
// deadline, the parameter checks and the failure texts are Go's.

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
	Toolchain string `json:"toolchain,omitempty"`
	// Now is the daemon's clock, an RFC 3339 time; Sources are what a timeline
	// reads.
	Now     string        `json:"now,omitempty"`
	Sources []ctInvSource `json:"sources,omitempty"`
	// Snapshots are the stored snapshots' JSON by id; a row without one has no
	// JSON blob. Live is the snapshot a "live" operand captures, or the string
	// "block" for a capture that waits for its context to end.
	Snapshots map[string]json.RawMessage `json:"snapshots,omitempty"`
	Live      json.RawMessage            `json:"live,omitempty"`
	Requests  []ctInvRequest             `json:"requests"`
}

// ctInvSource is a timeline source: its events, or the error it fails with.
type ctInvSource struct {
	Name   string       `json:"name"`
	Events []ctInvEvent `json:"events,omitempty"`
	Error  string       `json:"error,omitempty"`
	// Block makes the source wait for its context to end.
	Block bool `json:"block,omitempty"`
}

type ctInvEvent struct {
	Time     string `json:"time"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
}

type ctInvTimelineSource struct {
	name   string
	events []timeline.Event
	err    error
	block  bool
}

func (s ctInvTimelineSource) Name() string { return s.name }

func (s ctInvTimelineSource) Events(ctx context.Context, _ time.Time) ([]timeline.Event, error) {
	if s.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return s.events, s.err
}

type ctInvReader struct {
	rows  []store.SnapshotRow
	err   error
	snaps map[string]json.RawMessage
}

func (r ctInvReader) ListSnapshots(context.Context, string) ([]store.SnapshotRow, error) {
	return r.rows, r.err
}

func (r ctInvReader) GetSnapshot(_ context.Context, id string) (store.SnapshotRow, error) {
	for _, row := range r.rows {
		if row.ID == id {
			return row, nil
		}
	}
	return store.SnapshotRow{}, store.ErrNotFound
}

// GetSnapshotJSON answers like the store: not found for an id it has no row
// for, nil for a row saved without a blob.
func (r ctInvReader) GetSnapshotJSON(ctx context.Context, id string) ([]byte, error) {
	if _, err := r.GetSnapshot(ctx, id); err != nil {
		return nil, err
	}
	return r.snaps[id], nil
}

// MostRecentSnapshotOlderThan is the newest row at or before cutoff that has a
// JSON blob.
func (r ctInvReader) MostRecentSnapshotOlderThan(_ context.Context, cutoff time.Time) (*snapshot.Snapshot, error) {
	var best *store.SnapshotRow
	for i, row := range r.rows {
		if len(r.snaps[row.ID]) == 0 || row.TakenAt.After(cutoff) {
			continue
		}
		if best == nil || row.TakenAt.After(best.TakenAt) {
			best = &r.rows[i]
		}
	}
	if best == nil {
		return nil, store.ErrNotFound
	}
	var snap snapshot.Snapshot
	if err := json.Unmarshal(r.snaps[best.ID], &snap); err != nil {
		return nil, err
	}
	return &snap, nil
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
	reader := ctInvReader{rows: rows, snaps: in.Snapshots}
	if in.StoreError != "" {
		reader.err = errors.New(in.StoreError)
	}
	ms := time.Duration(in.TimeoutMS) * time.Millisecond
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	if in.Now != "" {
		var err error
		if now, err = time.Parse(time.RFC3339, in.Now); err != nil {
			t.Fatal(err)
		}
	}
	var sources []timeline.Source
	for _, src := range in.Sources {
		cs := ctInvTimelineSource{name: src.Name, block: src.Block}
		if src.Error != "" {
			cs.err = errors.New(src.Error)
		}
		for _, e := range src.Events {
			at, err := time.Parse(time.RFC3339, e.Time)
			if err != nil {
				t.Fatal(err)
			}
			cs.events = append(cs.events, timeline.Event{Time: at, Source: src.Name, Severity: timeline.Severity(e.Severity), Summary: e.Summary})
		}
		sources = append(sources, cs)
	}
	svc := NewService(Options{
		Snapshots:       reader,
		Clock:           clock.NewFake(now),
		TimelineSources: func() []timeline.Source { return sources },
		Live: func(ctx context.Context) *snapshot.Snapshot {
			if string(in.Live) == `"block"` {
				<-ctx.Done()
				return &snapshot.Snapshot{}
			}
			var snap snapshot.Snapshot
			if len(in.Live) > 0 {
				if err := json.Unmarshal(in.Live, &snap); err != nil {
					t.Error(err)
				}
			}
			return &snap
		},
		Toolchain: func(ctx context.Context) toolchain.CollectOptions {
			return toolchain.CollectOptions{CmdRunner: func(string, ...string) ([]byte, error) {
				if in.Toolchain == "block" {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return nil, errors.New("not found")
			}}
		},
		ToolchainTimeout: ms, TimelineTimeout: ms, SnapshotListTimeout: ms, SnapshotDiffTimeout: ms,
	})

	dir, err := os.MkdirTemp("/tmp", "spdv-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	paths := daemon.Paths{Dir: dir, Socket: filepath.Join(dir, "daemon.sock"), Lock: filepath.Join(dir, "daemon.lock"), PID: filepath.Join(dir, "daemon.pid")}
	server := daemon.New(daemon.Options{Paths: paths, Version: "dev"})
	server.Register(MethodToolchain, svc.toolchainRPC)
	server.Register(MethodTimeline, svc.timelineRPC)
	server.Register(MethodSnapshotList, svc.snapshotListRPC)
	server.Register(MethodSnapshotDiff, svc.snapshotDiffRPC)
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
