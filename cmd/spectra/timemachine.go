package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/kaeawc/spectra/internal/timemachine"
)

// timeMachineOptions supplies the runner, clock and preferences reader a
// dispatched `spectra timemachine` uses; tests replace it.
var timeMachineOptions = func() timemachine.Options { return timemachine.Options{} }

func runTimeMachine(args []string) int {
	return runTimeMachineWithIO(args, os.Stdout, os.Stderr, timeMachineOptions())
}

func runTimeMachineWithIO(args []string, stdout, stderr io.Writer, opts timemachine.Options) int {
	fs := flag.NewFlagSet("spectra timemachine", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "Emit JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	state, err := timemachine.CollectWithOptions(context.Background(), opts)
	if err != nil {
		if errors.Is(err, timemachine.ErrNeedsFullDiskAccess) {
			fmt.Fprintln(stderr, timemachine.FullDiskAccessRemediation)
			return 1
		}
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(state)
		return 0
	}
	printTimeMachineState(stdout, state)
	return 0
}

func printTimeMachineState(w io.Writer, s timemachine.TimeMachineState) {
	fmt.Fprintln(w, "=== Time Machine ===")
	status := "idle"
	if s.Status.Running {
		status = fmt.Sprintf("running %.0f%%", s.Status.Percent)
		if s.Status.BackupPhase != "" {
			status += " " + s.Status.BackupPhase
		}
	}
	fmt.Fprintf(w, "status:          %s\n", status)
	fmt.Fprintf(w, "auto-backup:     %t\n", s.AutoBackupEnabled)
	fmt.Fprintf(w, "scheduler:       %s\n", loadedString(s.SchedulerLoaded))

	if len(s.Destinations) == 0 {
		fmt.Fprintln(w, "destinations:    no destinations configured")
	} else {
		fmt.Fprintf(w, "destinations:    %d configured\n", len(s.Destinations))
		for _, d := range s.Destinations {
			label := firstNonEmpty(d.Name, d.MountPoint, d.URL, d.ID)
			parts := []string{label}
			if d.Kind != "" {
				parts = append(parts, d.Kind)
			}
			if d.MountPoint != "" {
				parts = append(parts, d.MountPoint)
			}
			fmt.Fprintf(w, "  - %s\n", strings.Join(parts, "  "))
		}
	}

	fmt.Fprintf(w, "local snapshots: %d\n", len(s.LocalSnapshots))
}

func loadedString(v bool) string {
	if v {
		return "loaded"
	}
	return "not loaded"
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return "(unnamed)"
}
