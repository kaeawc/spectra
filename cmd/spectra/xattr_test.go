package main

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/xattrinspect"
)

func TestRunXattrInspectExitStatus(t *testing.T) {
	deps := xattrinspect.Deps{
		Run: func(...string) ([]byte, error) { return nil, nil },
		Files: func(root string) ([]string, error) {
			if root == "/nonexistent" {
				return nil, fmt.Errorf("stat %s: no such file or directory", root)
			}
			return []string{root}, nil
		},
		Exists: func(string) bool { return false },
	}
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"ok", []string{"/bin/ls"}, 0},
		{"missing", []string{"/nonexistent"}, 1},
		{"missing json", []string{"--json", "/nonexistent"}, 1},
		{"one of several missing", []string{"/bin/ls", "/nonexistent"}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := runXattrInspectWithIO(tc.args, &stdout, &stderr, deps); got != tc.want {
				t.Fatalf("exit = %d, want %d\nstdout:\n%s", got, tc.want, stdout.String())
			}
		})
	}
}

func TestXattrOutputExitText(t *testing.T) {
	cases := []struct {
		name string
		res  proc.Result
		want string
	}{
		{"exit", proc.Result{ExitCode: 1, ExitText: "exit status 1"}, "exit status 1"},
		{"signal", proc.Result{ExitCode: -1, ExitText: "signal: killed"}, "signal: killed"},
		{"fake without text", proc.Result{ExitCode: 2}, "exit status 2"},
	}
	for _, c := range cases {
		f := proc.NewFake().On(proc.MatchExact("xattr", "/x"), proc.Response{Result: c.res})
		_, err := xattrOutput(f, []string{"/x"})
		if err == nil || err.Error() != c.want {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
}
