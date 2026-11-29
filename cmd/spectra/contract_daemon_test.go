package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/daemon"
	"github.com/kaeawc/spectra/internal/daemonclient"
	"github.com/kaeawc/spectra/internal/jsonrpc"
	"github.com/kaeawc/spectra/internal/proc"
)

// The daemon cases run `spectra daemon` through dispatch with recorded deps:
// the service files are written to a log instead of the disk, launchctl and
// systemctl answer from a script (calls.json), signals and spawns are logged
// instead of sent, the lock probe answers from a script, and a "running
// daemon" is a client over net.Pipe whose far end answers each method with a
// canned reply. Every mkdir, write, remove, launchctl/systemctl call, signal
// and spawn is written in order to mutations.json. Nothing is installed,
// signalled or started, and no real daemon is contacted.

const (
	ctDaemonExe  = "/usr/local/bin/spectra"
	ctDaemonUID  = 501
	ctDaemonPID  = 4242
	ctDaemonLine = "2026-11-28T10:00:00.123456-06:00"
)

// ctDaemonProbe is one scripted answer of the lock probe.
type ctDaemonProbe struct {
	Running bool   `json:"running"`
	PID     int    `json:"pid"`
	Error   string `json:"error,omitempty"`
}

// ctDaemonScenario is one recorded daemon command.
type ctDaemonScenario struct {
	name string
	goos string
	args []string
	// env is the environment DefaultPaths reads; HOME is $HOME ("" unset).
	env map[string]string
	// version is the client's version (main.version); "" leaves "dev".
	version     string
	exe, exeErr string
	// tools answers launchctl and systemctl by command line; unscripted
	// calls exit 0.
	tools    map[string]proc.Result
	mkdirErr map[string]string
	writeErr string
	// removeErr fails Remove; removeMissing makes it a not-exist error.
	removeErr     string
	removeMissing bool
	// files are what readFile returns by path; readErr fails it.
	files   map[string]string
	readErr map[string]string
	// pidGone makes the pid file vanish once SIGTERM is sent.
	pidGone bool
	// probes answer the lock probe in order; the last one repeats.
	probes []ctDaemonProbe
	// discover answers in order (true: a daemon answers); the last repeats.
	discover []bool
	// replies answer by method, as the JSON object after "id" (result or
	// error); a method without one gets method-not-found.
	replies map[string]json.RawMessage
	// signalErr fails a signal ("signal 0", "terminated") with an errno name.
	signalErr map[string]string
	// spawnErr fails ensureRunning; otherwise it returns a canned client.
	spawnErr string
}

var ctDaemonErrnos = map[string]syscall.Errno{"ESRCH": syscall.ESRCH, "EPERM": syscall.EPERM, "EIO": syscall.EIO}

// ctDaemonStatus is a canned daemon.status reply.
func ctDaemonStatus(version, socket string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"result":{"protocol":"spectra-daemon/1","version":%q,"pid":%d,"started_at":%q,"uptime_seconds":12.5,"socket":%q,"methods":["daemon.profile","daemon.shutdown","daemon.status"]}}`, version, ctDaemonPID, ctDaemonLine, socket))
}

// ctDaemonClient is a client whose daemon is a goroutine answering replies.
func ctDaemonClient(t *testing.T, replies map[string]json.RawMessage) *daemonclient.Client {
	t.Helper()
	near, far := net.Pipe()
	go func() {
		defer far.Close()
		r := bufio.NewReader(far)
		for {
			line, err := jsonrpc.ReadMessage(r)
			if err != nil {
				return
			}
			var req struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			if json.Unmarshal(line, &req) != nil {
				return
			}
			body := replies[req.Method]
			if body == nil {
				body = json.RawMessage(`{"error":{"code":-32601,"message":"method not found"}}`)
			}
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(body, &obj); err != nil {
				t.Errorf("reply for %s: %v", req.Method, err)
				return
			}
			obj["jsonrpc"], obj["id"] = json.RawMessage(`"2.0"`), req.ID
			out, _ := json.Marshal(obj)
			if _, err := far.Write(append(out, '\n')); err != nil {
				return
			}
		}
	}()
	return daemonclient.NewClient(near)
}

func ctDaemonNext[T any](list []T, i *int) T {
	var zero T
	if len(list) == 0 {
		return zero
	}
	v := list[min(*i, len(list)-1)]
	*i++
	return v
}

func ctDaemonRun(t *testing.T, sc ctDaemonScenario) {
	t.Helper()
	c := contracttest.New(t, "daemon", sc.name)
	defer withContractLocal(t)()
	t.Setenv("SPECTRA_DEBUG", "")
	if sc.goos == "" {
		sc.goos = "darwin"
	}
	env := sc.env
	if env == nil {
		env = map[string]string{"HOME": ctUnHome}
	}
	exe := sc.exe
	if exe == "" && sc.exeErr == "" {
		exe = ctDaemonExe
	}
	clientVersion := sc.version
	if clientVersion == "" {
		clientVersion = "dev"
	}
	oldVersion := version
	version = clientVersion
	defer func() { version = oldVersion }()

	var log []ctMutation
	fake := proc.NewFake()
	for _, k := range ctSorted(sc.tools) {
		f := strings.Fields(k)
		fake.OnExact(f[0], f[1:], proc.Response{Result: sc.tools[k]})
	}
	fake.On(func(proc.Cmd) bool { return true }, proc.Response{})
	rec := &contracttest.Recorder{Inner: fake}
	tool := func(name string, args []string) proc.Result {
		log = append(log, ctMutation{Op: "run", Name: name, Args: append([]string{}, args...)})
		res, err := rec.Run(context.Background(), proc.Cmd{Name: name, Args: args})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	exitErr := func(code int) error {
		if code == 0 {
			return nil
		}
		return fmt.Errorf("exit status %d", code)
	}
	home := func() (string, error) {
		if env["HOME"] == "" {
			return "", errors.New("$HOME is not defined")
		}
		return env["HOME"], nil
	}
	termSent := false
	var probes, discovers int
	orig := daemonDepsFor
	defer func() { daemonDepsFor = orig }()
	daemonDepsFor = func() daemonDeps {
		return daemonDeps{
			paths: func() (daemon.Paths, error) {
				return daemon.DefaultPaths(func(k string) string { return env[k] }, home, sc.goos)
			},
			executable: func() (string, error) {
				if sc.exeErr != "" {
					return "", errors.New(sc.exeErr)
				}
				return exe, nil
			},
			home: home,
			goos: sc.goos,
			uid:  func() int { return ctDaemonUID },
			mkdirAll: func(p string, perm os.FileMode) error {
				m := ctMutation{Op: "mkdir_all", Path: p, Mode: fmt.Sprintf("%#o", perm), Error: sc.mkdirErr[p]}
				log = append(log, m)
				if m.Error != "" {
					return errors.New(m.Error)
				}
				return nil
			},
			writeFile: func(p string, b []byte, perm os.FileMode) error {
				log = append(log, ctMutation{Op: "write", Path: p, Mode: fmt.Sprintf("%#o", perm), Data: string(b), Error: sc.writeErr})
				if sc.writeErr != "" {
					return errors.New(sc.writeErr)
				}
				return nil
			},
			remove: func(p string) error {
				var err error
				switch {
				case sc.removeMissing:
					err = &fs.PathError{Op: "remove", Path: p, Err: syscall.ENOENT}
				case sc.removeErr != "":
					err = errors.New(sc.removeErr)
				}
				m := ctMutation{Op: "remove", Path: p}
				if err != nil {
					m.Error = err.Error()
				}
				log = append(log, m)
				return err
			},
			readFile: func(p string) ([]byte, error) {
				if e := sc.readErr[p]; e != "" {
					return nil, errors.New(e)
				}
				if strings.HasSuffix(p, "daemon.pid") && termSent && sc.pidGone {
					return nil, &fs.PathError{Op: "open", Path: p, Err: syscall.ENOENT}
				}
				if data, ok := sc.files[p]; ok {
					return []byte(data), nil
				}
				return nil, &fs.PathError{Op: "open", Path: p, Err: syscall.ENOENT}
			},
			run: func(name string, args ...string) error {
				res := tool(name, args)
				_, _ = os.Stdout.Write(res.Stdout)
				_, _ = os.Stderr.Write(res.Stderr)
				return exitErr(res.ExitCode)
			},
			output: func(name string, args ...string) ([]byte, error) {
				res := tool(name, args)
				return append(append([]byte{}, res.Stdout...), res.Stderr...), exitErr(res.ExitCode)
			},
			signal: func(pid int, sig os.Signal) error {
				m := ctMutation{Op: "signal", Args: []string{strconv.Itoa(pid), sig.String()}}
				var err error
				if name := sc.signalErr[sig.String()]; name != "" {
					err = ctDaemonErrnos[name]
					m.Error = err.Error()
				}
				log = append(log, m)
				if err == nil && sig == daemonTermSignal {
					termSent = true
				}
				return err
			},
			sleep: func(time.Duration) {},
			probe: func(daemon.Paths) (bool, int, error) {
				p := ctDaemonNext(sc.probes, &probes)
				if p.Error != "" {
					return false, 0, errors.New(p.Error)
				}
				return p.Running, p.PID, nil
			},
			discover: func(daemon.Paths) (*daemonclient.Client, bool) {
				if !ctDaemonNext(sc.discover, &discovers) {
					return nil, false
				}
				return ctDaemonClient(t, sc.replies), true
			},
			ensureRunning: func(_ context.Context, p daemon.Paths, opts daemonclient.SpawnOptions) (*daemonclient.Client, error) {
				log = append(log, ctMutation{Op: "spawn", Name: opts.Exe, Args: append([]string{}, opts.Args...), Path: opts.LogPath, Error: sc.spawnErr})
				if sc.spawnErr != "" {
					return nil, errors.New(sc.spawnErr)
				}
				return ctDaemonClient(t, sc.replies), nil
			},
		}
	}
	c.Input(t, map[string]any{
		"args": sc.args, "goos": sc.goos, "uid": ctDaemonUID, "env": env, "version": clientVersion, "exe": exe, "exe_error": sc.exeErr,
		"mkdir_errors": sc.mkdirErr, "write_error": sc.writeErr, "remove_error": sc.removeErr, "remove_missing": sc.removeMissing,
		"files": sc.files, "read_errors": sc.readErr, "pid_gone": sc.pidGone, "probes": sc.probes, "discover": sc.discover,
		"replies": sc.replies, "signal_errors": sc.signalErr, "spawn_error": sc.spawnErr,
	})
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(sc.args) })
	rec.Save(t, c)
	mb, err := jsonIndent(log)
	if err != nil {
		t.Fatal(err)
	}
	caseFile(t, c, "mutations.json", mb)
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
}

// TestContractDaemonCases records `spectra daemon`: usage and flag errors
// (run's included; run itself is never started), paths errors, status in
// text and JSON (running, starting, socketless, stale, version and protocol
// mismatches, RPC errors), stop by RPC, by signal (every liveness answer,
// timeouts, unknown PIDs), start (already running, spawned with and without
// --assess-gatekeeper, failures), install/uninstall on launchd and systemd
// (every tool and file failure), print-plist with escaping, logs tails and
// profile replies, on darwin and linux. Replayed by
// crates/cli/tests/contract.rs.
func TestContractDaemonCases(t *testing.T) {
	sock := ctUnHome + "/.spectra/daemon.sock"
	pid := ctUnHome + "/.spectra/daemon.pid"
	plist := ctUnHome + "/Library/LaunchAgents/dev.spectra.daemon.plist"
	log := ctUnHome + "/Library/Logs/Spectra/daemon.jsonl"
	linuxHome := "/home/user"
	linuxEnv := map[string]string{"HOME": linuxHome, "XDG_RUNTIME_DIR": "/run/user/1000"}
	linuxSock := "/run/user/1000/spectra/daemon.sock"
	status := map[string]json.RawMessage{"daemon.status": ctDaemonStatus("dev", sock)}
	running := []bool{true}
	stopped := []bool{false}
	probe := func(p ...ctDaemonProbe) []ctDaemonProbe { return p }
	shutdown := json.RawMessage(`{"result":{"ok":true}}`)
	profile := json.RawMessage(`{"result":{"kind":"heap","path":"/Users/user/.spectra/profiles/heap-20261128T160000.000Z-1.pprof","heap_alloc_bytes":1048576,"heap_inuse_bytes":1625292,"heap_objects":9000,"sys_bytes":8388608,"num_gc":3,"num_goroutine":12}}`)
	pidFile := map[string]string{pid: "1234\n"}
	scenarios := []ctDaemonScenario{
		{name: "usage-none", args: []string{"daemon"}},
		{name: "usage-unknown", args: []string{"daemon", "bogus"}},
		{name: "stop-extra-args", args: []string{"daemon", "stop", "now"}},
		{name: "uninstall-extra-args", args: []string{"daemon", "uninstall", "--force"}},
		{name: "start-extra-args", args: []string{"daemon", "start", "extra"}},
		{name: "install-flag-unknown", args: []string{"daemon", "install", "--bogus"}},
		{name: "install-flag-help", args: []string{"daemon", "install", "-h"}},
		{name: "print-plist-extra-args", args: []string{"daemon", "print-plist", "--assess-gatekeeper", "x"}},
		{name: "paths-no-home", args: []string{"daemon", "status"}, env: map[string]string{}},
		{name: "paths-too-long", args: []string{"daemon", "status"}, env: map[string]string{"HOME": ctUnHome, "SPECTRA_DAEMON_DIR": "/tmp/" + strings.Repeat("d", 100)}},
		{name: "linux-paths-no-home-state", goos: "linux", args: []string{"daemon", "status"}, env: map[string]string{"SPECTRA_DAEMON_DIR": "/run/sd", "XDG_STATE_HOME": "/state"}, discover: running, replies: map[string]json.RawMessage{"daemon.status": ctDaemonStatus("dev", "/run/sd/daemon.sock")}},
		{name: "run-extra-args", args: []string{"daemon", "run", "extra"}},
		{name: "run-negative-idle", args: []string{"daemon", "run", "--idle-timeout", "-1s"}},
		{name: "run-zero-watch-interval", args: []string{"daemon", "run", "--watch-interval=0s"}},
		{name: "run-flag-unknown", args: []string{"daemon", "run", "--bogus"}},
		{name: "run-flag-help", args: []string{"daemon", "run", "-help"}},
		{name: "run-bad-duration", args: []string{"daemon", "run", "--idle-timeout", "soon"}},

		{name: "status-not-running", args: []string{"daemon", "status"}, discover: stopped},
		{name: "status-starting", args: []string{"daemon", "status"}, discover: stopped, probes: probe(ctDaemonProbe{Running: true})},
		{name: "status-socket-unavailable", args: []string{"daemon", "status"}, discover: stopped, probes: probe(ctDaemonProbe{Running: true, PID: 1234})},
		{name: "status-probe-error", args: []string{"daemon", "status"}, discover: stopped, probes: probe(ctDaemonProbe{Error: "daemon: invalid locked pid file"})},
		{name: "status-text", args: []string{"daemon", "status"}, discover: running, replies: status},
		{name: "status-json", args: []string{"daemon", "status", "--json"}, discover: running, replies: status},
		{name: "status-json-escaped", args: []string{"daemon", "status", "-json"}, discover: running, replies: map[string]json.RawMessage{"daemon.status": ctDaemonStatus("v1.2.0 <beta & co>", sock)}},
		{name: "status-release-match", args: []string{"daemon", "status"}, version: "v0.2.0", discover: running, replies: map[string]json.RawMessage{"daemon.status": ctDaemonStatus("v0.2.0", sock)}},
		{name: "status-version-mismatch", args: []string{"daemon", "status"}, version: "v0.3.0", discover: running, replies: map[string]json.RawMessage{"daemon.status": ctDaemonStatus("v0.2.0", sock)}},
		{name: "status-dev-daemon-release-client", args: []string{"daemon", "status", "--json"}, version: "v0.3.0", discover: running, replies: map[string]json.RawMessage{"daemon.status": ctDaemonStatus("dev+abc123.dirty", sock)}},
		{name: "status-protocol-mismatch", args: []string{"daemon", "status"}, discover: running, replies: map[string]json.RawMessage{"daemon.status": json.RawMessage(`{"result":{"protocol":"spectra-daemon/2","version":"dev","pid":1}}`)}},
		{name: "status-rpc-error", args: []string{"daemon", "status"}, discover: running, replies: map[string]json.RawMessage{"daemon.status": json.RawMessage(`{"error":{"code":-32603,"message":"boom"}}`)}},
		{name: "status-flag-unknown", args: []string{"daemon", "status", "--bogus"}},
		{name: "status-extra-args", args: []string{"daemon", "status", "x"}},
		{name: "linux-status-json", goos: "linux", env: linuxEnv, args: []string{"daemon", "status", "--json"}, discover: running, replies: map[string]json.RawMessage{"daemon.status": ctDaemonStatus("dev", linuxSock)}},
		{name: "linux-status-not-running", goos: "linux", env: linuxEnv, args: []string{"daemon", "status"}, discover: stopped},

		{name: "stop-rpc", args: []string{"daemon", "stop"}, discover: running, replies: map[string]json.RawMessage{"daemon.shutdown": shutdown}},
		{name: "stop-refused", args: []string{"daemon", "stop"}, discover: running, replies: map[string]json.RawMessage{"daemon.shutdown": json.RawMessage(`{"result":{"ok":false}}`)}},
		{name: "stop-rpc-error", args: []string{"daemon", "stop"}, discover: running, replies: map[string]json.RawMessage{"daemon.shutdown": json.RawMessage(`{"error":{"code":-32601,"message":"method not found"}}`)}},
		{name: "stop-stale", args: []string{"daemon", "stop"}, discover: stopped},
		{name: "stop-probe-error", args: []string{"daemon", "stop"}, discover: stopped, probes: probe(ctDaemonProbe{Error: "daemon: open lock: open " + ctUnHome + "/.spectra/daemon.lock: permission denied"})},
		{name: "stop-pid", args: []string{"daemon", "stop"}, discover: stopped, probes: probe(ctDaemonProbe{Running: true, PID: 1234}), files: pidFile, pidGone: true},
		{name: "stop-pid-gone", args: []string{"daemon", "stop"}, discover: stopped, probes: probe(ctDaemonProbe{Running: true, PID: 1234}), signalErr: map[string]string{"signal 0": "ESRCH"}},
		{name: "stop-pid-eperm", args: []string{"daemon", "stop"}, discover: stopped, probes: probe(ctDaemonProbe{Running: true, PID: 1234}), signalErr: map[string]string{"signal 0": "EPERM"}},
		{name: "stop-pid-eio", args: []string{"daemon", "stop"}, discover: stopped, probes: probe(ctDaemonProbe{Running: true, PID: 1234}), signalErr: map[string]string{"signal 0": "EIO"}},
		{name: "stop-term-fails", args: []string{"daemon", "stop"}, discover: stopped, probes: probe(ctDaemonProbe{Running: true, PID: 1234}), signalErr: map[string]string{"terminated": "EPERM"}},
		{name: "stop-pid-timeout", args: []string{"daemon", "stop"}, discover: stopped, probes: probe(ctDaemonProbe{Running: true, PID: 1234}), files: pidFile},
		{name: "stop-unknown-pid-stops", args: []string{"daemon", "stop"}, discover: stopped, probes: probe(ctDaemonProbe{Running: true}, ctDaemonProbe{})},
		{name: "stop-unknown-pid-then-pid", args: []string{"daemon", "stop"}, discover: stopped, probes: probe(ctDaemonProbe{Running: true}, ctDaemonProbe{Running: true}, ctDaemonProbe{Running: true, PID: 1234}), files: pidFile, pidGone: true},
		{name: "stop-unknown-pid-then-socket", args: []string{"daemon", "stop"}, discover: []bool{false, false, true}, probes: probe(ctDaemonProbe{Running: true}), replies: map[string]json.RawMessage{"daemon.shutdown": shutdown}},
		{name: "stop-unknown-pid-probe-error", args: []string{"daemon", "stop"}, discover: stopped, probes: probe(ctDaemonProbe{Running: true}, ctDaemonProbe{Error: "daemon: invalid locked pid file"})},
		{name: "stop-unknown-pid-timeout", args: []string{"daemon", "stop"}, discover: stopped, probes: probe(ctDaemonProbe{Running: true})},
		{name: "linux-stop-pid", goos: "linux", env: linuxEnv, args: []string{"daemon", "stop"}, discover: stopped, probes: probe(ctDaemonProbe{Running: true, PID: 1234}), files: map[string]string{"/run/user/1000/spectra/daemon.pid": "1234\n"}, pidGone: true},

		{name: "start-already-running", args: []string{"daemon", "start"}, discover: running, replies: status},
		{name: "start-already-running-status-error", args: []string{"daemon", "start"}, discover: running, replies: map[string]json.RawMessage{"daemon.status": json.RawMessage(`{"error":{"code":-32603,"message":"busy"}}`)}},
		{name: "start-spawned", args: []string{"daemon", "start"}, discover: stopped, replies: status},
		{name: "start-spawned-assess-gatekeeper", args: []string{"daemon", "start", "--assess-gatekeeper"}, discover: stopped, replies: status},
		{name: "start-spawn-fails", args: []string{"daemon", "start"}, discover: stopped, spawnErr: "daemon spawn: timed out waiting for " + sock},
		{name: "start-exe-fails", args: []string{"daemon", "start"}, discover: stopped, exeErr: "readlink /proc/self/exe: no such file or directory"},
		{name: "start-spawned-status-error", args: []string{"daemon", "start"}, discover: stopped, replies: map[string]json.RawMessage{"daemon.status": json.RawMessage(`{"error":{"code":-32603,"message":"not ready"}}`)}},
		{name: "linux-start-spawned", goos: "linux", env: linuxEnv, args: []string{"daemon", "start"}, discover: stopped, replies: map[string]json.RawMessage{"daemon.status": ctDaemonStatus("dev", linuxSock)}},

		{name: "install", args: []string{"daemon", "install"}, tools: map[string]proc.Result{
			"launchctl print gui/501/dev.spectra.daemon": {ExitCode: 113, Stderr: []byte("Could not find service \"dev.spectra.daemon\" in domain for user gui: 501\n")},
		}},
		{name: "install-loaded", args: []string{"daemon", "install"}, tools: map[string]proc.Result{
			"launchctl print gui/501/dev.spectra.daemon": {Stdout: []byte("gui/501/dev.spectra.daemon = {\n}\n")},
			"launchctl bootout gui/501 " + plist:         {ExitCode: 5, Stderr: []byte("Boot-out failed: 5: Input/output error\n")},
			"launchctl bootstrap gui/501 " + plist:       {Stdout: []byte("bootstrapped\n")},
		}},
		{name: "install-assess-gatekeeper", args: []string{"daemon", "install", "--assess-gatekeeper"}, tools: map[string]proc.Result{
			"launchctl print gui/501/dev.spectra.daemon": {ExitCode: 113},
		}},
		{name: "install-bootstrap-fails", args: []string{"daemon", "install"}, tools: map[string]proc.Result{
			"launchctl print gui/501/dev.spectra.daemon": {ExitCode: 113},
			"launchctl bootstrap gui/501 " + plist:       {ExitCode: 5, Stderr: []byte("Bootstrap failed: 5: Input/output error\n")},
		}},
		{name: "install-mkdir-fails", args: []string{"daemon", "install"}, mkdirErr: map[string]string{ctUnHome + "/Library/LaunchAgents": "mkdir " + ctUnHome + "/Library/LaunchAgents: permission denied"}},
		{name: "install-logdir-fails", args: []string{"daemon", "install"}, mkdirErr: map[string]string{ctUnHome + "/Library/Logs/Spectra": "mkdir " + ctUnHome + "/Library/Logs/Spectra: not a directory"}},
		{name: "install-write-fails", args: []string{"daemon", "install"}, writeErr: "write tempfile: write " + plist + ": no space left on device"},
		{name: "install-exe-fails", args: []string{"daemon", "install"}, exeErr: "executable not found"},
		{name: "install-escaped", args: []string{"daemon", "install"}, exe: "/Users/user/Apps & <Tools>/spectra \"dev\" 'x'", tools: map[string]proc.Result{"launchctl print gui/501/dev.spectra.daemon": {ExitCode: 113}}},
		{name: "linux-install", goos: "linux", env: linuxEnv, args: []string{"daemon", "install"}},
		{name: "linux-install-assess-gatekeeper", goos: "linux", env: linuxEnv, args: []string{"daemon", "install", "--assess-gatekeeper"}},
		{name: "linux-install-escaped", goos: "linux", env: linuxEnv, args: []string{"daemon", "install"}, exe: `/opt/Spectra % "Tools"\spectra`},
		{name: "linux-install-reload-fails", goos: "linux", env: linuxEnv, args: []string{"daemon", "install"}, tools: map[string]proc.Result{
			"systemctl --user daemon-reload": {ExitCode: 1, Stderr: []byte("Failed to connect to bus: No medium found\n")},
		}},
		{name: "linux-install-enable-fails", goos: "linux", env: linuxEnv, args: []string{"daemon", "install"}, tools: map[string]proc.Result{
			"systemctl --user enable --now spectra-daemon.service": {ExitCode: 1, Stderr: []byte("Failed to enable unit\n")},
		}},
		{name: "uninstall", args: []string{"daemon", "uninstall"}},
		{name: "uninstall-not-loaded", args: []string{"daemon", "uninstall"}, removeMissing: true, tools: map[string]proc.Result{
			"launchctl bootout gui/501 " + plist: {ExitCode: 3, Stderr: []byte("Boot-out failed: 3: No such process\n")},
		}},
		{name: "uninstall-remove-fails", args: []string{"daemon", "uninstall"}, removeErr: "remove " + plist + ": operation not permitted"},
		{name: "linux-uninstall", goos: "linux", env: linuxEnv, args: []string{"daemon", "uninstall"}},
		{name: "linux-uninstall-reload-fails", goos: "linux", env: linuxEnv, args: []string{"daemon", "uninstall"}, removeMissing: true, tools: map[string]proc.Result{
			"systemctl --user daemon-reload": {ExitCode: 1},
		}},
		{name: "print-plist", args: []string{"daemon", "print-plist"}},
		{name: "print-plist-assess-gatekeeper", args: []string{"daemon", "print-plist", "-assess-gatekeeper"}},
		{name: "print-plist-escaped", args: []string{"daemon", "print-plist"}, exe: "/Users/user/Apps & <Tools>/spectra\t\"dev\"", env: map[string]string{"HOME": "/Users/o'brien"}},
		{name: "print-plist-exe-fails", args: []string{"daemon", "print-plist"}, exeErr: "executable not found"},
		{name: "linux-print-plist", goos: "linux", env: linuxEnv, args: []string{"daemon", "print-plist"}},

		{name: "logs", args: []string{"daemon", "logs"}, files: map[string]string{log: "{\"msg\":\"a\"}\n{\"msg\":\"b\"}\n{\"msg\":\"c\"}\n"}},
		{name: "logs-tail", args: []string{"daemon", "logs", "-n", "2"}, files: map[string]string{log: "a\nb\nc\n"}},
		{name: "logs-zero", args: []string{"daemon", "logs", "-n=0"}, files: map[string]string{log: "a\nb\n"}},
		{name: "logs-empty", args: []string{"daemon", "logs"}, files: map[string]string{log: ""}},
		{name: "logs-no-trailing-newline", args: []string{"daemon", "logs", "-n", "1"}, files: map[string]string{log: "a\n\nb"}},
		{name: "logs-missing", args: []string{"daemon", "logs"}},
		{name: "logs-negative", args: []string{"daemon", "logs", "-n", "-1"}},
		{name: "logs-flag-unknown", args: []string{"daemon", "logs", "--follow"}},
		{name: "logs-env-override", args: []string{"daemon", "logs"}, env: map[string]string{"HOME": ctUnHome, "SPECTRA_DAEMON_LOG": "/var/tmp/d.jsonl"}, files: map[string]string{"/var/tmp/d.jsonl": "x\n"}},
		{name: "linux-logs", goos: "linux", env: linuxEnv, args: []string{"daemon", "logs"}, files: map[string]string{linuxHome + "/.local/state/spectra/daemon.jsonl": "l1\nl2\n"}},

		{name: "profile", args: []string{"daemon", "profile"}, discover: running, replies: map[string]json.RawMessage{"daemon.profile": profile}},
		{name: "profile-json", args: []string{"daemon", "profile", "--json", "--kind", "heap"}, discover: running, replies: map[string]json.RawMessage{"daemon.profile": profile}},
		{name: "profile-cpu-json", args: []string{"daemon", "profile", "--kind=cpu", "--seconds", "5", "--json"}, discover: running, replies: map[string]json.RawMessage{"daemon.profile": json.RawMessage(`{"result":{"kind":"cpu","path":"/p/cpu.pprof","seconds":5,"heap_alloc_bytes":1,"heap_inuse_bytes":0,"heap_objects":2,"sys_bytes":3,"num_gc":0,"num_goroutine":1}}`)}},
		{name: "profile-invalid", args: []string{"daemon", "profile", "--kind", "bogus"}, discover: running, replies: map[string]json.RawMessage{"daemon.profile": json.RawMessage(`{"error":{"code":-32602,"message":"daemon.profile: kind must be heap, allocs, goroutine or cpu"}}`)}},
		{name: "profile-rust-daemon", args: []string{"daemon", "profile"}, discover: running, replies: map[string]json.RawMessage{"daemon.profile": json.RawMessage(`{"error":{"code":-32603,"message":"daemon.profile: runtime profiles are not available in the Rust build"}}`)}},
		{name: "profile-not-running", args: []string{"daemon", "profile"}, discover: stopped},
		{name: "profile-extra-args", args: []string{"daemon", "profile", "extra"}},
		{name: "profile-bad-seconds", args: []string{"daemon", "profile", "--seconds", "x"}},
	}
	for _, sc := range scenarios {
		ctDaemonRun(t, sc)
	}
}
