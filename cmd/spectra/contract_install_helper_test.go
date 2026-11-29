package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/helper"
	"github.com/kaeawc/spectra/internal/hostos"
)

// The install-helper cases run `spectra install-helper` through dispatch
// with a recorded host: the executable path, stat, the environment, the
// codesign checks and every sudo command answer from case.json, temp files
// are named, never written, and the helper client's answers are scripted.
// Every check, sudo command, temp write and cleanup is logged in order to
// mutations.json, so the replay checks the plist and unit text and the exact
// commands install, uninstall and status would run. Nothing runs as root.

const ctInstallHelperExe = "/usr/local/bin/spectra"

type ctInstallHelperStatus struct {
	Available   bool            `json:"available"`
	Health      json.RawMessage `json:"health"`
	HealthError string          `json:"health_error"`
}

type ctInstallHelperInput struct {
	Args        []string              `json:"args"`
	GOOS        string                `json:"goos"`
	Exe         string                `json:"exe"`
	ExeError    string                `json:"exe_error"`
	Env         map[string]string     `json:"env"`
	StatErrors  map[string]string     `json:"stat_errors"`
	RootErrors  map[string]string     `json:"root_errors"`
	CheckOut    map[string]string     `json:"check_out"`
	CheckErrors map[string]string     `json:"check_errors"`
	TempError   string                `json:"temp_error"`
	Status      ctInstallHelperStatus `json:"status"`
}

type ctInstallHelperScenario struct {
	name string
	in   ctInstallHelperInput
}

type ctInstallHelperClient struct {
	status ctInstallHelperStatus
}

func (c ctInstallHelperClient) Available() bool { return c.status.Available }

func (c ctInstallHelperClient) Health() (map[string]any, error) {
	if c.status.HealthError != "" {
		return nil, errors.New(c.status.HealthError)
	}
	var m map[string]any
	if len(c.status.Health) > 0 {
		if err := json.Unmarshal(c.status.Health, &m); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func ctInstallHelperDeps(in ctInstallHelperInput, log *[]ctMutation) helperInstallDeps {
	errOf := func(m map[string]string, key string) error {
		if e, ok := m[key]; ok {
			return errors.New(e)
		}
		return nil
	}
	temps := 0
	return helperInstallDeps{
		executable: func() (string, error) {
			if in.ExeError != "" {
				return "", errors.New(in.ExeError)
			}
			return in.Exe, nil
		},
		stat: func(p string) (os.FileInfo, error) { return nil, errOf(in.StatErrors, p) },
		getenv: func(k string) string {
			return in.Env[k]
		},
		runCheck: func(name string, args ...string) (string, error) {
			key := strings.Join(append([]string{name}, args...), " ")
			*log = append(*log, ctMutation{Op: "check", Name: name, Args: args})
			return in.CheckOut[key], errOf(in.CheckErrors, key)
		},
		runRoot: func(name string, args ...string) error {
			key := strings.Join(append([]string{name}, args...), " ")
			m := ctMutation{Op: "run", Name: name, Args: args}
			err := errOf(in.RootErrors, key)
			if err != nil {
				m.Error = err.Error()
			}
			*log = append(*log, m)
			return err
		},
		writeTemp: func(pattern, content string) (string, func(), error) {
			if in.TempError != "" {
				*log = append(*log, ctMutation{Op: "write", Path: pattern, Error: in.TempError})
				return "", nil, errors.New(in.TempError)
			}
			temps++
			path := fmt.Sprintf("/tmp/%s%d", strings.TrimSuffix(pattern, "*"), temps)
			*log = append(*log, ctMutation{Op: "write", Path: path, Data: content})
			return path, func() { *log = append(*log, ctMutation{Op: "remove", Path: path}) }, nil
		},
		client: func() helperStatusClient { return ctInstallHelperClient{status: in.Status} },
	}
}

func ctInstallHelperRecord(t *testing.T, sc ctInstallHelperScenario) {
	t.Helper()
	in := sc.in
	if in.Exe == "" && in.ExeError == "" {
		in.Exe = ctInstallHelperExe
	}
	if in.GOOS == "" {
		in.GOOS = "darwin"
	}
	var log []ctMutation
	origDeps, origLinux, origOS := newHelperInstallDeps, newHelperInstallDepsLinux, helperInstallOS
	defer func() { newHelperInstallDeps, newHelperInstallDepsLinux, helperInstallOS = origDeps, origLinux, origOS }()
	deps := func() helperInstallDeps { return ctInstallHelperDeps(in, &log) }
	newHelperInstallDeps, newHelperInstallDepsLinux = deps, deps
	goos := hostos.Darwin
	if in.GOOS == "linux" {
		goos = hostos.Linux
	}
	helperInstallOS = func() hostos.Kind { return goos }
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(append([]string{"install-helper"}, in.Args...)) })
	c := contracttest.New(t, "install-helper", sc.name)
	c.Input(t, in)
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
	ctInstallHelperMutations(t, c, log)
}

func ctInstallHelperMutations(t *testing.T, c contracttest.Case, log []ctMutation) {
	t.Helper()
	b, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	caseFile(t, c, "mutations.json", append(b, '\n'))
}

func TestContractInstallHelperCases(t *testing.T) {
	helperSrc := "/usr/local/bin/spectra-helper"
	devID := "Executable=" + helperSrc + "\nAuthority=Developer ID Application: Example, Inc. (ABCDE12345)\nTeamIdentifier=ABCDE12345\n"
	check := "codesign -dv --verbose=4 " + helperSrc
	strict := "codesign --verify --strict --verbose=2 " + helperSrc
	alice := map[string]string{"SUDO_USER": "alice", "USER": "root"}
	healthy := ctInstallHelperStatus{Available: true, Health: json.RawMessage(`{"ok":true,"helper":true}`)}
	scenarios := []ctInstallHelperScenario{
		{"install", ctInstallHelperInput{Env: alice, StatErrors: map[string]string{helper.DenylistPath: "stat: no such file or directory"}}},
		{"install-denylist-exists", ctInstallHelperInput{Env: alice}},
		{"install-creates-group", ctInstallHelperInput{Env: alice, RootErrors: map[string]string{"dseditgroup -o read _spectra": "exit status 56"}}},
		{"install-user-fallback", ctInstallHelperInput{Env: map[string]string{"USER": "bob"}}},
		{"install-root-user-skips-group-edit", ctInstallHelperInput{Env: map[string]string{"SUDO_USER": "root"}}},
		{"install-no-user", ctInstallHelperInput{}},
		{"install-missing-binary", ctInstallHelperInput{StatErrors: map[string]string{helperSrc: "stat " + helperSrc + ": no such file or directory"}}},
		{"install-exe-fails", ctInstallHelperInput{Exe: "", ExeError: "executable not found"}},
		{"install-require-signed", ctInstallHelperInput{Args: []string{"--require-signed"}, Env: alice, CheckOut: map[string]string{check: devID}}},
		{"install-require-signed-env", ctInstallHelperInput{Env: map[string]string{"USER": "alice", "SPECTRA_REQUIRE_SIGNED_HELPER": " Yes "}, CheckOut: map[string]string{check: devID}}},
		{"install-require-signed-env-off", ctInstallHelperInput{Env: map[string]string{"USER": "alice", "SPECTRA_REQUIRE_SIGNED_HELPER": "0"}}},
		{"install-require-signed-not-developer-id", ctInstallHelperInput{Args: []string{"-require-signed"}, CheckOut: map[string]string{check: "Authority=Apple Development: Example\n"}}},
		{"install-require-signed-unsigned", ctInstallHelperInput{Args: []string{"--require-signed"}, CheckOut: map[string]string{check: helperSrc + ": code object is not signed at all\n"}, CheckErrors: map[string]string{check: "exit status 1"}}},
		{"install-require-signed-strict-fails", ctInstallHelperInput{Args: []string{"--require-signed=true"}, CheckOut: map[string]string{check: devID, strict: helperSrc + ": a sealed resource is missing or invalid\n"}, CheckErrors: map[string]string{strict: "exit status 1"}}},
		{"install-copy-fails", ctInstallHelperInput{Env: alice, RootErrors: map[string]string{"cp " + helperSrc + " /Library/PrivilegedHelperTools/spectra-helper": "exit status 1"}}},
		{"install-temp-fails", ctInstallHelperInput{Env: alice, TempError: "open /tmp/spectra-helper-1: permission denied"}},
		{"install-load-fails", ctInstallHelperInput{Env: alice, RootErrors: map[string]string{"launchctl load -w /Library/LaunchDaemons/dev.spectra.helper.plist": "exit status 5"}}},
		{"install-flag-unknown", ctInstallHelperInput{Args: []string{"--bogus"}}},
		{"install-flag-help", ctInstallHelperInput{Args: []string{"-h"}}},
		{"install-extra-args-ignored", ctInstallHelperInput{Args: []string{"extra"}, Env: alice}},
		{"status-running", ctInstallHelperInput{Args: []string{"--status"}, Status: healthy}},
		{"status-word", ctInstallHelperInput{Args: []string{"status"}, Status: ctInstallHelperStatus{Available: true, Health: json.RawMessage(`{"ok":true,"helper":true,"version":"v1.2.3","n":1000000,"nested":{"b":[1,"x",null]}}`)}}},
		{"status-not-running", ctInstallHelperInput{Args: []string{"--status"}}},
		{"status-health-fails", ctInstallHelperInput{Args: []string{"--status"}, Status: ctInstallHelperStatus{Available: true, HealthError: "helper error -32001: rate limit exceeded"}}},
		{"status-flag-unknown", ctInstallHelperInput{Args: []string{"--status", "--json"}}},
		{"uninstall", ctInstallHelperInput{Args: []string{"uninstall"}}},
		{"uninstall-unload-fails", ctInstallHelperInput{Args: []string{"uninstall"}, RootErrors: map[string]string{"launchctl unload -w /Library/LaunchDaemons/dev.spectra.helper.plist": "exit status 113"}}},
		{"uninstall-flag-unknown", ctInstallHelperInput{Args: []string{"uninstall", "-x"}}},
		{"linux-install", ctInstallHelperInput{GOOS: "linux", Env: alice}},
		{"linux-install-root-user", ctInstallHelperInput{GOOS: "linux", Env: map[string]string{"USER": "root"}}},
		{"linux-install-require-signed-ignored", ctInstallHelperInput{GOOS: "linux", Args: []string{"--require-signed"}, Env: alice}},
		{"linux-install-require-signed-env-ignored", ctInstallHelperInput{GOOS: "linux", Env: map[string]string{"USER": "alice", "SPECTRA_REQUIRE_SIGNED_HELPER": "on"}}},
		{"linux-install-missing-binary", ctInstallHelperInput{GOOS: "linux", StatErrors: map[string]string{helperSrc: "stat: no such file or directory"}}},
		{"linux-install-enable-fails", ctInstallHelperInput{GOOS: "linux", Env: alice, RootErrors: map[string]string{"systemctl enable --now spectra-helper.service": "exit status 1"}}},
		{"linux-install-group-fails", ctInstallHelperInput{GOOS: "linux", RootErrors: map[string]string{"groupadd -f spectra": "exit status 10"}}},
		{"linux-install-flag-unknown", ctInstallHelperInput{GOOS: "linux", Args: []string{"--nope"}}},
		{"linux-uninstall", ctInstallHelperInput{GOOS: "linux", Args: []string{"uninstall"}}},
		{"linux-uninstall-fails", ctInstallHelperInput{GOOS: "linux", Args: []string{"uninstall"}, RootErrors: map[string]string{"systemctl daemon-reload": "exit status 1"}}},
		{"linux-status-running", ctInstallHelperInput{GOOS: "linux", Args: []string{"--status"}, Status: healthy}},
		{"linux-status-not-running", ctInstallHelperInput{GOOS: "linux", Args: []string{"status"}}},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) { ctInstallHelperRecord(t, sc) })
	}
}
