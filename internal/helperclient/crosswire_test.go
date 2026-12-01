package helperclient

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/helper"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
)

// The cross-wire test runs the Go client against the Rust helper and the
// Rust client against the Go helper, over sockets in a short /tmp directory,
// as the invoking user. Both helpers serve the same scripted commands and an
// empty launchd world (crates/helper/examples/crosswire.rs is the Rust side),
// so every method's request and response crosses the wire in both directions.
// It needs the Rust harness: SPECTRA_HELPER_CROSSWIRE=target/.../crosswire.

// xwCommands are the scripted commands, by command line (the Rust side's
// script).
var xwCommands = map[string]string{
	"powermetrics --samplers cpu_power,gpu_power,network,disk -n 1 -i 250 --format plist":                                               "<plist><dict/></plist>\n",
	"powermetrics --samplers tasks,cpu_power,gpu_power,ane_power -n 1 -i 500 --format plist":                                            "<plist><dict><key>tasks</key><array/></dict></plist>\n",
	`sqlite3 /Library/Application Support/com.apple.TCC/TCC.db SELECT service, auth_value FROM access WHERE client="com.example.App-1"`: "kTCCServiceCamera|2\n",
	"ps -axwwo pid=,ppid=,rss=,vsz=,uid=,user=,command=":                                                                                "    1     0  1000  2000     0 root /sbin/launchd\n",
	"pfctl -s rules": "block drop all\npass out all\n",
}

func xwRun(name string, args ...string) ([]byte, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	out, ok := xwCommands[line]
	if !ok {
		return nil, fmt.Errorf("unscripted command %s", line)
	}
	return []byte(out), nil
}

// xwEmptyFS is a launchd world with nothing in it.
type xwEmptyFS struct{}

func xwMissing(op, p string) error { return &fs.PathError{Op: op, Path: p, Err: fs.ErrNotExist} }

func (xwEmptyFS) Lstat(p string) (helper.FileMeta, error) {
	return helper.FileMeta{}, xwMissing("lstat", p)
}
func (xwEmptyFS) ReadDir(p string) ([]string, error) { return nil, xwMissing("readdir", p) }
func (xwEmptyFS) OpenNoFollow(p string) (io.ReadCloser, helper.FileMeta, error) {
	return nil, helper.FileMeta{}, xwMissing("open", p)
}
func (xwEmptyFS) EvalSymlinks(p string) (string, error) { return "", xwMissing("evalsymlinks", p) }

// xwLine is one call's outcome as both clients print it.
func xwLine(t *testing.T, call string, result any, err error) string {
	t.Helper()
	m := map[string]any{"call": call}
	if err != nil {
		m["error"] = err.Error()
	} else {
		m["result"] = result
	}
	b, merr := json.Marshal(m)
	if merr != nil {
		t.Fatal(merr)
	}
	return string(b)
}

func xwCalls(t *testing.T, c *Client) []string {
	t.Helper()
	var lines []string
	add := func(call string, result any, err error) { lines = append(lines, xwLine(t, call, result, err)) }
	add("available", c.Available(), nil)
	r, err := c.Health()
	add("health", r, err)
	r, err = c.PowermetricsSample(250)
	add("powermetrics_sample", r, err)
	tasks, err := c.PowermetricsTasks(0)
	add("powermetrics_tasks", string(tasks), err)
	r, err = c.TCCSystemQuery("com.example.App-1")
	add("tcc_ok", r, err)
	r, err = c.TCCSystemQuery("x'; --")
	add("tcc_invalid", r, err)
	r, err = c.ProcessTree()
	add("process_tree", r, err)
	r, err = c.FirewallRules()
	add("firewall_rules", r, err)
	r, err = c.FSUsageStart(0, "filesys", 0)
	add("fs_usage_no_pid", r, err)
	r, err = c.FSUsageStart(42, "bad", 0)
	add("fs_usage_bad_mode", r, err)
	r, err = c.FSUsageStop("fsu-9")
	add("fs_usage_stop_unknown", r, err)
	r, err = c.NetCaptureStart("en0;rm", 0, 0, "", "", 0)
	add("net_capture_bad", r, err)
	r, err = c.NetCaptureStop("netcap-9")
	add("net_capture_stop_unknown", r, err)
	p, err := c.LaunchdSystemPrepare("com.example.agentd", "disable")
	add("launchd_prepare", p, err)
	p, err = c.LaunchdSystemPrepare("../x", "disable")
	add("launchd_prepare_invalid", p, err)
	ch, err := c.LaunchdSystemChange("disable", "bogus")
	add("launchd_change_bogus", ch, err)
	ch, err = c.LaunchdSystemChange("kickstart", "x")
	add("launchd_change_unknown_action", ch, err)
	return lines
}

// xwSame compares two runs line by line as JSON values.
func xwSame(t *testing.T, what string, want, got []string) {
	t.Helper()
	if len(want) != len(got) {
		t.Fatalf("%s: %d lines, want %d:\n%s", what, len(got), len(want), strings.Join(got, "\n"))
	}
	for i := range want {
		var w, g any
		if err := json.Unmarshal([]byte(want[i]), &w); err != nil {
			t.Fatalf("%s: line %d: %v", what, i, err)
		}
		if err := json.Unmarshal([]byte(got[i]), &g); err != nil {
			t.Fatalf("%s: line %d: %v: %s", what, i, err, got[i])
		}
		if !reflect.DeepEqual(w, g) {
			t.Errorf("%s: line %d differs\n  go:   %s\n  rust: %s", what, i, want[i], got[i])
		}
	}
}

func xwGoHelper(t *testing.T, sock string) {
	t.Helper()
	d := helper.NewDispatcher()
	helper.RegisterAllWith(d, xwRun, helper.LaunchdOptions{
		OS: hostos.Darwin, Runner: proc.NewFake(), FS: xwEmptyFS{},
		IsAdmin: func(context.Context, uint32) (bool, error) { return true, nil },
	})
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = d.ServeListener(ln) }()
}

func TestCrossWireWithRustHelper(t *testing.T) {
	bin := os.Getenv("SPECTRA_HELPER_CROSSWIRE")
	if bin == "" {
		t.Skip("set SPECTRA_HELPER_CROSSWIRE to the Rust crosswire harness (cargo build -p kae-spectra-helper --example crosswire)")
	}
	dir, err := os.MkdirTemp("/tmp", "hxw") // short: macOS caps socket paths at 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	goSock, rustSock := filepath.Join(dir, "go.sock"), filepath.Join(dir, "rs.sock")
	xwGoHelper(t, goSock)
	want := xwCalls(t, NewWithPath(goSock))

	// The Rust helper, killed by its own pid.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	srv := exec.CommandContext(ctx, bin, "serve", rustSock) // #nosec G204 -- the test's own harness binary
	srv.Stderr = os.Stderr
	out, err := srv.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Process.Kill(); _ = srv.Wait() })
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("rust helper did not start: %q, %v", line, err)
	}
	xwSame(t, "go client -> rust helper", want, xwCalls(t, NewWithPath(rustSock)))

	// The Rust client against the Go helper.
	cl := exec.CommandContext(ctx, bin, "call", goSock) // #nosec G204 -- the test's own harness binary
	cl.Stderr = os.Stderr
	got, err := cl.Output()
	if err != nil {
		t.Fatalf("rust client: %v", err)
	}
	xwSame(t, "rust client -> go helper", want, strings.Split(strings.TrimSpace(string(got)), "\n"))
}
