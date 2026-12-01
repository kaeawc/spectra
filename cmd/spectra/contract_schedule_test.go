package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
)

// The schedule cases run `spectra schedule` through dispatch with recorded
// deps: the plist and its folders are written to a log instead of the disk,
// and launchctl answers from a script (recorded in calls.json). Every
// mkdir, write, remove and launchctl call is written in order to
// mutations.json. Nothing is installed.

const ctSchedExe = "/usr/local/bin/spectra"

// ctSchedScenario is one recorded schedule command.
type ctSchedScenario struct {
	name string
	os   hostos.Kind
	args []string
	// home is $HOME; "-" leaves it unset.
	home string
	// exe is os.Executable's answer; exeErr its failure.
	exe, exeErr string
	// launchctl answers by command line (after "launchctl "); unscripted
	// calls exit 0.
	launchctl map[string]proc.Result
	// mkdirErr fails MkdirAll of the path with the text.
	mkdirErr map[string]string
	writeErr string
	// removeErr fails Remove; removeMissing makes it a not-exist error.
	removeErr     string
	removeMissing bool
}

func contractScheduleRun(t *testing.T, sc ctSchedScenario) {
	t.Helper()
	c := contracttest.New(t, "schedule", sc.name)
	defer withContractLocal(t)()
	if sc.os == 0 {
		sc.os = hostos.Darwin
	}
	defer withContractHostOS(sc.os)()
	t.Setenv("SPECTRA_DEBUG", "")
	home := sc.home
	if home == "" {
		home = ctUnHome
	}
	if home == "-" {
		home = ""
	}
	exe := sc.exe
	if exe == "" && sc.exeErr == "" {
		exe = ctSchedExe
	}
	var log []ctMutation
	fake := proc.NewFake()
	for _, k := range ctSorted(sc.launchctl) {
		fake.OnExact("launchctl", strings.Fields(k), proc.Response{Result: sc.launchctl[k]})
	}
	fake.On(func(proc.Cmd) bool { return true }, proc.Response{})
	rec := &contracttest.Recorder{Inner: fake}
	launch := func(args []string) proc.Result {
		log = append(log, ctMutation{Op: "run", Name: "launchctl", Args: append([]string{}, args...)})
		res, err := rec.Run(context.Background(), proc.Cmd{Name: "launchctl", Args: args})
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
	orig := scheduleDeps
	defer func() { scheduleDeps = orig }()
	scheduleDeps = func() scheduleAgentDeps {
		return scheduleAgentDeps{
			executable: func() (string, error) {
				if sc.exeErr != "" {
					return "", errors.New(sc.exeErr)
				}
				return exe, nil
			},
			homeDir: func() (string, error) {
				if home == "" {
					return "", errors.New("$HOME is not defined")
				}
				return home, nil
			},
			uid: func() string { return "501" },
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
			run: func(args ...string) error {
				res := launch(args)
				_, _ = os.Stdout.Write(res.Stdout)
				_, _ = os.Stderr.Write(res.Stderr)
				return exitErr(res.ExitCode)
			},
			output: func(args ...string) ([]byte, error) {
				res := launch(args)
				return append(append([]byte{}, res.Stdout...), res.Stderr...), exitErr(res.ExitCode)
			},
		}
	}
	env := map[string]string{}
	if home != "" {
		env["HOME"] = home
	}
	c.Input(t, map[string]any{
		"args": sc.args, "os": sc.os.String(), "uid": 501, "env": env, "exe": exe, "exe_error": sc.exeErr,
		"mkdir_errors": sc.mkdirErr, "write_error": sc.writeErr, "remove_error": sc.removeErr, "remove_missing": sc.removeMissing,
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

// TestContractScheduleCases records `spectra schedule`: install (loaded and
// --no-load, every failure), uninstall, status (loaded, not loaded, a real
// launchctl error), print-plist (with an executable path that needs XML
// escaping), interval and flag errors, a missing $HOME and the Linux refusal.
// Replayed by crates/cli/tests/contract.rs.
func TestContractScheduleCases(t *testing.T) {
	plist := ctUnHome + "/Library/LaunchAgents/dev.spectra.snapshot.plist"
	bootstrap := "bootstrap gui/501 " + plist
	scenarios := []ctSchedScenario{
		{name: "install", args: []string{"schedule", "install"}},
		{name: "install-interval", args: []string{"schedule", "install", "--interval", "30m"}},
		{name: "install-no-load", args: []string{"schedule", "install", "--interval=90m", "-no-load"}},
		{name: "install-launchctl-output", args: []string{"schedule", "install"}, launchctl: map[string]proc.Result{
			"bootout gui/501 " + plist: {ExitCode: 5, Stderr: []byte("Boot-out failed: 5: Input/output error\n")},
			bootstrap:                  {Stdout: []byte("bootstrapped\n")},
		}},
		{name: "install-bootstrap-fails", args: []string{"schedule", "install"}, launchctl: map[string]proc.Result{
			bootstrap: {ExitCode: 5, Stderr: []byte("Bootstrap failed: 5: Input/output error\n")},
		}},
		{name: "install-mkdir-fails", args: []string{"schedule", "install"}, mkdirErr: map[string]string{
			ctUnHome + "/Library/LaunchAgents": "mkdir " + ctUnHome + "/Library/LaunchAgents: permission denied",
		}},
		{name: "install-logdir-fails", args: []string{"schedule", "install"}, mkdirErr: map[string]string{
			ctUnHome + "/Library/Logs/Spectra": "mkdir " + ctUnHome + "/Library/Logs/Spectra: not a directory",
		}},
		{name: "install-write-fails", args: []string{"schedule", "install"}, writeErr: "write tempfile: write " + plist + ": no space left on device"},
		{name: "install-exe-fails", args: []string{"schedule", "install"}, exeErr: "readlink /proc/self/exe: no such file or directory"},
		{name: "install-no-home", args: []string{"schedule", "install"}, home: "-"},
		{name: "install-short-interval", args: []string{"schedule", "install", "--interval", "10s"}},
		{name: "install-fractional-interval", args: []string{"schedule", "install", "--interval", "1m500ms"}},
		{name: "install-bad-interval", args: []string{"schedule", "install", "--interval", "soon"}},
		{name: "install-flag-unknown", args: []string{"schedule", "install", "--bogus"}},
		{name: "install-flag-help", args: []string{"schedule", "install", "-h"}},
		{name: "install-extra-args", args: []string{"schedule", "install", "--no-load", "extra"}},
		{name: "uninstall", args: []string{"schedule", "uninstall"}},
		{name: "uninstall-missing", args: []string{"schedule", "uninstall", "ignored"}, removeMissing: true},
		{name: "uninstall-remove-fails", args: []string{"schedule", "uninstall"}, removeErr: "remove " + plist + ": operation not permitted"},
		{name: "uninstall-no-home", args: []string{"schedule", "uninstall"}, home: "-"},
		{name: "status-loaded", args: []string{"schedule", "status"}, launchctl: map[string]proc.Result{
			"print gui/501/dev.spectra.snapshot": {Stdout: []byte("gui/501/dev.spectra.snapshot = {\n\tstate = waiting\n}\n")},
		}},
		{name: "status-not-loaded", args: []string{"schedule", "status"}, launchctl: map[string]proc.Result{
			"print gui/501/dev.spectra.snapshot": {ExitCode: 113, Stderr: []byte("Could not find service \"dev.spectra.snapshot\" in domain for user gui: 501\n")},
		}},
		{name: "status-error", args: []string{"schedule", "status"}, launchctl: map[string]proc.Result{
			"print gui/501/dev.spectra.snapshot": {ExitCode: 5, Stdout: []byte("Operation not permitted\n")},
		}},
		{name: "print-plist", args: []string{"schedule", "print-plist"}},
		{name: "print-plist-interval", args: []string{"schedule", "print-plist", "--interval", "15m"}},
		{name: "print-plist-escaped", args: []string{"schedule", "print-plist"}, exe: "/Users/user/Apps & <Tools>/spectra \"dev\"", home: "/Users/o'brien"},
		{name: "print-plist-exe-fails", args: []string{"schedule", "print-plist"}, exeErr: "executable not found"},
		{name: "print-plist-no-home", args: []string{"schedule", "print-plist"}, home: "-"},
		{name: "print-plist-short", args: []string{"schedule", "print-plist", "--interval", "59s"}},
		{name: "usage-none", args: []string{"schedule"}},
		{name: "usage-unknown", args: []string{"schedule", "bogus"}},
		{name: "linux-install", os: hostos.Linux, args: []string{"schedule", "install"}},
		{name: "linux-json", os: hostos.Linux, args: []string{"schedule", "status", "--json"}},
	}
	for _, sc := range scenarios {
		contractScheduleRun(t, sc)
	}
}

// jsonIndent is json.MarshalIndent with a trailing newline, as the case files
// are written.
func jsonIndent(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	return append(b, '\n'), err
}
