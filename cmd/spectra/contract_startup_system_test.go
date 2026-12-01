package main

import (
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/helper"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/startup"
)

// ctStartupSystemPlan is the helper's plan for disabling com.example.daemon.
func ctStartupSystemPlan(action string) helper.LaunchdPrepareResult {
	verb := []string{"/bin/launchctl", "disable", "system/com.example.daemon"}
	second := []string{"/bin/launchctl", "bootout", "system/com.example.daemon"}
	if action == "enable" {
		verb[1] = "enable"
		second = []string{"/bin/launchctl", "bootstrap", "system", "/Library/LaunchDaemons/com.example.daemon.plist"}
	}
	return helper.LaunchdPrepareResult{
		Label: "com.example.daemon", Action: action, Token: "tok-0123456789abcdef", ExpiresAt: "2026-11-23T10:05:00Z",
		Target: &helper.LaunchdTarget{
			PlistPath: "/Library/LaunchDaemons/com.example.daemon.plist", PlistSHA256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
			Program: "/Applications/Widget.app/Contents/MacOS/daemon", BundlePath: "/Applications/Widget.app", BundleID: "com.example.widget", TeamID: "ABCDE12345",
		},
		Before:  &helper.LaunchdState{Loaded: true, Running: true, PID: 9},
		Planned: [][]string{verb, second},
	}
}

// ctStartupSystemDone is the change the plan ran.
func ctStartupSystemDone(action string) helper.LaunchdChangeResult {
	p := ctStartupSystemPlan(action)
	res := helper.LaunchdChangeResult{
		Action: action, Label: p.Label, Domain: "system", Via: "spectra-helper", Target: p.Target, Before: p.Before, Outcome: helper.OutcomeOK,
		Commands: []startup.Command{{Argv: p.Planned[0]}, {Argv: p.Planned[1]}},
		After:    &helper.LaunchdState{Disabled: true},
	}
	if action == "enable" {
		res.After = &helper.LaunchdState{Loaded: true}
	}
	return res
}

// ctStartupSystemTree is the part of the startup cases' launchd world a
// system-scope change reads: the system daemons, a global agent and a user
// agent, without apps or a BTM store.
func ctStartupSystemTree() *ctTree {
	tree := newCtTree("/")
	tree.text(contractMacHome+"/Library/LaunchAgents/com.example.agent.plist", ctJob("com.example.agent", `<key>Program</key><string>/opt/bin/agent</string><key>RunAtLoad</key><true/>`))
	tree.text("/Library/LaunchAgents/com.example.global.plist", ctJob("com.example.global", `<key>Program</key><string>/opt/g</string><key>RunAtLoad</key><true/>`))
	tree.text("/Library/LaunchDaemons/com.example.daemon.plist", ctJob("com.example.daemon", `<key>Program</key><string>/opt/bin/daemon</string><key>RunAtLoad</key><true/>`))
	tree.text("/Library/LaunchDaemons/com.example.vpnd.plist", ctJob("com.example.vpnd", `<key>Program</key><string>/Library/PrivilegedHelperTools/com.example.vpnd</string><key>KeepAlive</key><true/>`))
	return tree
}

// ctStartupSystemScenario is one recorded system-scope change.
type ctStartupSystemScenario struct {
	name   string
	args   []string
	helper []ctHelperExchange
	tty    bool
	stdin  string
}

// TestContractStartupSystemCases records `spectra startup disable|enable
// --scope system` through the helper client: the plan, the prompt on a
// terminal (yes, no, end of input), --yes, no terminal, JSON with the plan on
// stderr, every helper refusal and outcome, rate limits and errors at either
// step, and the sudo-commands fallback without a helper or with one too old.
// The launchd world is the startup cases'. Replayed by
// crates/cli/tests/contract.rs.
func TestContractStartupSystemCases(t *testing.T) {
	disable := []string{"startup", "disable", "com.example.daemon", "--scope", "system"}
	enable := []string{"startup", "enable", "--scope=system", "com.example.daemon"}
	with := func(base []string, more ...string) []string { return append(append([]string{}, base...), more...) }
	plan, done := ctHelperOK(t, ctStartupSystemPlan("disable")), ctHelperOK(t, ctStartupSystemDone("disable"))
	enPlan, enDone := ctHelperOK(t, ctStartupSystemPlan("enable")), ctHelperOK(t, ctStartupSystemDone("enable"))
	change := func(f func(*helper.LaunchdChangeResult)) ctHelperExchange {
		res := ctStartupSystemDone("disable")
		f(&res)
		return ctHelperOK(t, res)
	}
	refusedPlan := ctHelperOK(t, helper.LaunchdPrepareResult{
		Label: "com.example.daemon", Action: "disable", Refused: true, Reason: helper.ReasonManaged,
		Message:   "com.example.daemon is installed by a configuration profile; change it in the profile instead",
		Suggested: []string{"sudo launchctl disable system/com.example.daemon"},
	})
	scenarios := []ctStartupSystemScenario{
		{name: "yes-disable-text", args: with(disable, "--yes"), helper: []ctHelperExchange{plan, done}},
		{name: "yes-enable-json", args: with(enable, "--yes", "--json"), helper: []ctHelperExchange{enPlan, enDone}},
		{name: "tty-yes", args: disable, helper: []ctHelperExchange{plan, done}, tty: true, stdin: " Yes \n"},
		{name: "tty-y-json", args: with(disable, "--json"), helper: []ctHelperExchange{plan, done}, tty: true, stdin: "y"},
		{name: "tty-no", args: disable, helper: []ctHelperExchange{plan}, tty: true, stdin: "n\n"},
		{name: "tty-eof", args: with(disable, "--json"), helper: []ctHelperExchange{plan}, tty: true},
		{name: "no-tty", args: disable, helper: []ctHelperExchange{plan}},
		{name: "prepare-refused-text", args: with(disable, "--yes"), helper: []ctHelperExchange{refusedPlan}},
		{name: "prepare-refused-json", args: with(disable, "--json"), helper: []ctHelperExchange{refusedPlan}},
		{name: "prepare-rate-limited", args: with(disable, "--yes"), helper: []ctHelperExchange{ctHelperRateLimited}},
		{name: "prepare-error", args: with(disable, "--yes"), helper: []ctHelperExchange{ctHelperFail("other", 0, "helper: read header: EOF")}},
		{name: "prepare-no-result", args: with(disable, "--yes"), helper: []ctHelperExchange{{}}},
		{name: "prepare-null", args: with(disable, "--yes"), helper: []ctHelperExchange{ctHelperRaw(`null`), ctHelperOK(t, helper.LaunchdChangeResult{Commands: []startup.Command{}})}},
		{name: "prepare-bad-type", args: with(disable, "--yes"), helper: []ctHelperExchange{ctHelperRaw(`{"label":7}`)}},
		{name: "change-bad-type", args: with(disable, "--yes"), helper: []ctHelperExchange{plan, ctHelperRaw(`{"commands":"x"}`)}},
		{name: "change-commands-null", args: with(disable, "--yes"), helper: []ctHelperExchange{plan, change(func(r *helper.LaunchdChangeResult) { r.Commands = nil })}},
		{name: "change-commands-null-json", args: with(disable, "--yes", "--json"), helper: []ctHelperExchange{plan, change(func(r *helper.LaunchdChangeResult) { r.Commands = nil })}},
		{name: "change-refused", args: with(disable, "--yes"), helper: []ctHelperExchange{plan, ctHelperOK(t, helper.LaunchdChangeResult{
			Action: "disable", Label: "com.example.daemon", Domain: "system", Via: "spectra-helper", Refused: true, Reason: helper.ReasonTokenExpired,
			Message: "the confirmation token expired; run the command again", Commands: []startup.Command{}, Outcome: helper.OutcomeRefused,
		})}},
		{name: "change-refused-json", args: with(disable, "--yes", "--json"), helper: []ctHelperExchange{plan, ctHelperOK(t, helper.LaunchdChangeResult{
			Action: "disable", Label: "com.example.daemon", Domain: "system", Via: "spectra-helper", Refused: true, Reason: helper.ReasonTargetChanged,
			Message: "the daemon changed since it was verified", Suggested: []string{"sudo launchctl disable system/com.example.daemon"}, Commands: []startup.Command{}, Outcome: helper.OutcomeRefused,
		})}},
		{name: "change-mismatch", args: with(disable, "--yes"), helper: []ctHelperExchange{plan, change(func(r *helper.LaunchdChangeResult) {
			r.Mismatch, r.Outcome, r.After = "still loaded", helper.OutcomeMismatch, &helper.LaunchdState{Disabled: true, Loaded: true, Running: true}
		})}},
		{name: "change-outcome-mismatch-json", args: with(disable, "--yes", "--json"), helper: []ctHelperExchange{plan, change(func(r *helper.LaunchdChangeResult) { r.Outcome = helper.OutcomeMismatch })}},
		{name: "change-error", args: with(disable, "--yes"), helper: []ctHelperExchange{plan, change(func(r *helper.LaunchdChangeResult) {
			r.Outcome, r.Message = helper.OutcomeError, "launchctl bootout exited 5"
			r.Commands[1].ExitCode, r.Commands[1].Stderr = 5, "Boot-out failed: 5: Input/output error"
			r.After = &helper.LaunchdState{Disabled: true, Loaded: true}
		})}},
		{name: "change-pending-skipped", args: with(enable, "--yes"), helper: []ctHelperExchange{enPlan, ctHelperOK(t, helper.LaunchdChangeResult{
			Action: "enable", Label: "com.example.daemon", Domain: "system", Via: "spectra-helper", Outcome: helper.OutcomeOK, Pending: true,
			Commands: []startup.Command{{Argv: []string{"/bin/launchctl", "enable", "system/com.example.daemon"}}},
			Skipped:  [][]string{{"/bin/launchctl", "bootstrap", "system", "/Library/LaunchDaemons/com.example.daemon.plist"}},
			Message:  "already loaded by something else", Suggested: []string{"sudo launchctl kickstart system/com.example.daemon"},
			After: &helper.LaunchdState{Loaded: true, Running: true},
		})}},
		{name: "change-rate-limited", args: with(disable, "--yes"), helper: []ctHelperExchange{plan, ctHelperRateLimited}},
		{name: "change-error-json", args: with(disable, "--yes", "--json"), helper: []ctHelperExchange{plan, ctHelperFail("rpc", -32000, "launchd: token already used")}},
		{name: "change-no-result", args: with(disable, "--yes"), helper: []ctHelperExchange{plan, {}}},
		{name: "no-helper-text", args: disable, helper: []ctHelperExchange{ctHelperUnavailable}},
		{name: "no-helper-json", args: with(enable, "--json"), helper: []ctHelperExchange{ctHelperUnavailable}},
		{name: "no-helper-unknown-label", args: []string{"startup", "disable", "com.example.missing", "--scope", "system"}, helper: []ctHelperExchange{ctHelperUnavailable}},
		{name: "old-helper-text", args: with(disable, "--yes"), helper: []ctHelperExchange{ctHelperNoMethod}},
		{name: "old-helper-json", args: with(disable, "--json"), helper: []ctHelperExchange{ctHelperNoMethod}},
	}
	user := ctIdentity{euid: 501}
	for _, s := range scenarios {
		h := &ctHelperClient{script: s.helper}
		tree := ctStartupSystemTree()
		l := ctLaunchdState("")
		seams := func(rec proc.Runner, now time.Time, fsys ctFS) func() {
			restore := user.seams(rec, now, fsys)
			orig := startupSystemDeps
			startupSystemDeps = func() startupSystem {
				return startupSystem{
					client: func() launchdHelperClient { return h },
					stdin:  strings.NewReader(s.stdin),
					isTTY:  func() bool { return s.tty },
				}
			}
			return func() { startupSystemDeps = orig; restore() }
		}
		sc := contractMacCase{
			name: s.name, os: hostos.Darwin, args: s.args, env: map[string]string{"SUDO_UID": ""},
			input: map[string]any{"accounts": user.accounts(), "tty": s.tty, "stdin": s.stdin},
		}
		contractMacRun(t, "startup-system", sc, tree, l, seams)
		h.save(t, contracttest.New(t, "startup-system", s.name))
	}
}
