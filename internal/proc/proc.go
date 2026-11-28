// Package proc provides a small abstraction over os/exec so production
// code can take a dependency on Runner instead of calling exec.Command
// directly. Tests substitute Fake to script command output and assert
// on the call shape without spawning real subprocesses.
package proc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// DefaultTimeout bounds a collector subprocess so a wedged system tool
// (spctl waiting on syspolicyd, diskutil waiting on diskmanagementd, ...)
// cannot hang a scan, the daemon, or the MCP server indefinitely.
const DefaultTimeout = 2 * time.Minute

// waitDelay lets Wait return after cancellation even when the child, or a
// grandchild still holding its output pipes, does not exit after SIGKILL.
const waitDelay = 2 * time.Second

// Cmd describes a command invocation. Zero values are sane defaults:
// no working directory override, no extra environment, empty stdin.
type Cmd struct {
	// Name is the executable to run (e.g. "git").
	Name string
	// Args are the arguments passed to Name.
	Args []string
	// Dir, if non-empty, sets the subprocess's working directory.
	Dir string
	// Env, if non-nil, replaces the subprocess's environment. nil
	// inherits the parent process's environment.
	Env []string
	// Stdin, if non-empty, is written to the subprocess's stdin.
	Stdin []byte
}

// Result captures the outcome of running a Cmd. ExitCode is 0 on
// success, non-zero on failure, and -1 when the process could not be
// started or was killed before reporting status (e.g. context cancel).
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	// ExitText is os.ProcessState.String() ("exit status 2", "signal: killed")
	// when the process ran and did not exit 0, so callers can print what
	// exec.ExitError would. It is empty otherwise, including for fakes.
	ExitText string
}

// Runner runs commands. Implementations must be safe for concurrent use.
type Runner interface {
	// Run executes cmd and returns the result. Run returns an error
	// only when the command could not be invoked at all (e.g. binary
	// not found, context canceled). A non-zero ExitCode is reported
	// via Result, not error, so callers can decide whether non-zero
	// is a failure for their use case.
	Run(ctx context.Context, cmd Cmd) (Result, error)
}

// OS is a Runner backed by os/exec.
type OS struct{}

// Run implements Runner using exec.CommandContext.
func (OS) Run(ctx context.Context, cmd Cmd) (Result, error) {
	// #nosec G204 -- proc.Runner is the abstraction for running caller-supplied subprocess commands
	c := exec.CommandContext(ctx, cmd.Name, cmd.Args...)
	c.WaitDelay = waitDelay
	if cmd.Dir != "" {
		c.Dir = cmd.Dir
	}
	if cmd.Env != nil {
		c.Env = cmd.Env
	}
	if len(cmd.Stdin) > 0 {
		c.Stdin = bytes.NewReader(cmd.Stdin)
	}
	var stdout, stderr bytes.Buffer
	c.Stdout = &stdout
	c.Stderr = &stderr
	err := c.Run()
	res := Result{
		Stdout: stdout.Bytes(),
		Stderr: stderr.Bytes(),
	}
	if c.ProcessState != nil {
		res.ExitCode = c.ProcessState.ExitCode()
		if res.ExitCode != 0 {
			res.ExitText = c.ProcessState.String()
		}
	} else {
		// Start failed (binary not found, fork failure, etc.) so
		// we never got a process to ask. Convention: -1.
		res.ExitCode = -1
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return res, fmt.Errorf("%s: %w", cmd.Name, ctxErr)
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			// A non-zero exit is reflected in ExitCode; not an
			// error from the runner's perspective.
			return res, nil
		}
		return res, err
	}
	return res, nil
}

// Default is a process-wide OS runner for callers that cannot reach a
// composition root. Prefer injecting a Runner explicitly.
var Default Runner = OS{}

// Output runs name with args via r and returns stdout, matching the common
// exec.Command(...).Output shape used by collectors. A non-zero exit status is
// converted to an error so legacy collector behavior stays unchanged.
func Output(ctx context.Context, r Runner, name string, args ...string) ([]byte, error) {
	if r == nil {
		r = Default
	}
	res, err := r.Run(ctx, Cmd{Name: name, Args: args})
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s exited %d: %s", formatCmd(Cmd{Name: name, Args: args}), res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	return res.Stdout, nil
}

// StableTimeEnv returns the parent environment with TZ=UTC0 and LC_ALL=C
// forced, so tools such as ps print timestamps in UTC with English month and
// day names regardless of the user's zone or locale. Pass it as Cmd.Env.
func StableTimeEnv() []string {
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "TZ=") || strings.HasPrefix(kv, "LC_ALL=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "TZ=UTC0", "LC_ALL=C")
}

// OutputEnv is Output with an explicit subprocess environment.
func OutputEnv(ctx context.Context, r Runner, env []string, name string, args ...string) ([]byte, error) {
	if r == nil {
		r = Default
	}
	cmd := Cmd{Name: name, Args: args, Env: env}
	res, err := r.Run(ctx, cmd)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s exited %d: %s", formatCmd(cmd), res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	return res.Stdout, nil
}

// BoundedOutput is exec.Command(name, args...).Output() with DefaultTimeout
// applied. It keeps Output's error contract (*exec.ExitError carrying stderr
// on a non-zero exit) so it can replace that call in default collector
// runners unchanged.
func BoundedOutput(name string, args ...string) ([]byte, error) {
	return BoundedOutputTimeout(DefaultTimeout, name, args...)
}

// BoundedOutputTimeout is BoundedOutput with an explicit timeout.
func BoundedOutputTimeout(timeout time.Duration, name string, args ...string) ([]byte, error) {
	return boundedOutput(context.Background(), timeout, name, args...)
}

// BoundedOutputContext is BoundedOutput that also kills the child when ctx
// ends.
func BoundedOutputContext(ctx context.Context, name string, args ...string) ([]byte, error) {
	return boundedOutput(ctx, DefaultTimeout, name, args...)
}

// BoundedRunner returns a collector-shaped runner (the CmdRunner func type
// most collector packages declare) that runs through BoundedOutputContext.
func BoundedRunner(ctx context.Context) func(name string, args ...string) ([]byte, error) {
	return func(name string, args ...string) ([]byte, error) {
		return BoundedOutputContext(ctx, name, args...)
	}
}

func boundedOutput(parent context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	// #nosec G204 -- callers are collector default runners passing fixed tool names
	c := exec.CommandContext(ctx, name, args...)
	c.WaitDelay = waitDelay
	out, err := c.Output()
	if perr := parent.Err(); perr != nil {
		return out, fmt.Errorf("%s: %w", name, perr)
	}
	if ctx.Err() != nil {
		return out, fmt.Errorf("%s timed out after %s: %w", name, timeout, ctx.Err())
	}
	return out, err
}

// Call records a single invocation observed by Fake.
type Call struct {
	Name string
	Args []string
	Dir  string
	Env  []string
}

// Response describes a scripted reply Fake should return for a matched
// call. Err, when non-nil, is returned as the second return from Run;
// otherwise Result is returned with err == nil.
type Response struct {
	Result Result
	Err    error
}

// Matcher decides whether a Cmd should produce a given Response.
type Matcher func(Cmd) bool

// MatchExact returns a Matcher that requires Name and Args (in order)
// to equal the given values. Dir and Env are not compared.
func MatchExact(name string, args ...string) Matcher {
	want := append([]string{}, args...)
	return func(c Cmd) bool {
		if c.Name != name {
			return false
		}
		if len(c.Args) != len(want) {
			return false
		}
		for i, a := range want {
			if c.Args[i] != a {
				return false
			}
		}
		return true
	}
}

// MatchPrefix returns a Matcher that requires Name to equal name and
// the first len(args) entries of Cmd.Args to equal args. Useful for
// matching "git diff ..." regardless of trailing arguments.
func MatchPrefix(name string, args ...string) Matcher {
	prefix := append([]string{}, args...)
	return func(c Cmd) bool {
		if c.Name != name {
			return false
		}
		if len(c.Args) < len(prefix) {
			return false
		}
		for i, a := range prefix {
			if c.Args[i] != a {
				return false
			}
		}
		return true
	}
}

type rule struct {
	match Matcher
	resp  Response
}

// Fake is a Runner that replays scripted responses based on Matcher
// rules and records every call it observes. Fake is safe for concurrent
// use.
//
// When no rule matches an incoming Cmd, Run returns an error describing
// the unexpected call. This makes tests fail loudly when the code under
// test invokes commands the test did not anticipate.
type Fake struct {
	mu    sync.Mutex
	rules []rule
	calls []Call
}

// NewFake returns an empty Fake. Use On to register responses.
func NewFake() *Fake { return &Fake{} }

// On registers resp as the response to commands matching m. Rules are
// evaluated in registration order; the first match wins.
func (f *Fake) On(m Matcher, resp Response) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules = append(f.rules, rule{match: m, resp: resp})
	return f
}

// OnExact is a convenience for On(MatchExact(name, args...), resp).
func (f *Fake) OnExact(name string, args []string, resp Response) *Fake {
	return f.On(MatchExact(name, args...), resp)
}

// Run records the call and returns the first matching response, or an
// error if no rule matches.
func (f *Fake) Run(_ context.Context, cmd Cmd) (Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, Call{
		Name: cmd.Name,
		Args: append([]string{}, cmd.Args...),
		Dir:  cmd.Dir,
		Env:  append([]string(nil), cmd.Env...),
	})
	rules := f.rules
	f.mu.Unlock()

	for _, r := range rules {
		if r.match(cmd) {
			return r.resp.Result, r.resp.Err
		}
	}
	return Result{ExitCode: -1}, fmt.Errorf("proc.Fake: no rule matched %s", formatCmd(cmd))
}

// Calls returns a copy of every call observed so far, in invocation order.
// Args slices are also copied so callers can mutate the result safely.
func (f *Fake) Calls() []Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Call, len(f.calls))
	for i, c := range f.calls {
		out[i] = Call{
			Name: c.Name,
			Args: append([]string{}, c.Args...),
			Dir:  c.Dir,
			Env:  append([]string(nil), c.Env...),
		}
	}
	return out
}

// CallCount returns how many calls Fake has observed.
func (f *Fake) CallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// Reset clears observed calls. Registered rules are kept.
func (f *Fake) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

func formatCmd(c Cmd) string {
	if len(c.Args) == 0 {
		return c.Name
	}
	return c.Name + " " + strings.Join(c.Args, " ")
}
