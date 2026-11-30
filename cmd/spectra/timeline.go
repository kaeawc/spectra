package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/process"
	"github.com/kaeawc/spectra/internal/timeline"
)

// timelineHost is what runTimeline reads from the host: the production
// sources and the clock. Contract tests replace it.
var timelineHost = struct {
	sources func(hostos.Kind, func() time.Time) ([]timeline.Source, string)
	now     func() time.Time
}{timelineSources, time.Now}

func runTimeline(args []string) int {
	sources, note := timelineHost.sources(hostos.Current(), timelineHost.now)
	if note != "" {
		fmt.Fprintf(os.Stderr, "timeline: %s\n", note)
	}
	return runTimelineWithIO(args, os.Stdout, os.Stderr, timelineHost.now, sources...)
}

// timelineSources returns the production sources for kind.
func timelineSources(kind hostos.Kind, now func() time.Time) ([]timeline.Source, string) {
	return timeline.HostSources(kind, process.CollectOptions{}, now)
}

func runTimelineWithIO(args []string, stdout, stderr io.Writer, now func() time.Time, sources ...timeline.Source) int {
	fs := flag.NewFlagSet("spectra timeline", flag.ContinueOnError)
	fs.SetOutput(stderr)
	since := fs.Duration("since", time.Hour, "Only show events within this window (e.g. 30m, 2h)")
	asJSON := fs.Bool("json", false, "Emit JSON instead of a text timeline")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *since <= 0 {
		fmt.Fprintln(stderr, "timeline: --since must be positive")
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: spectra timeline [--since <dur>] [--json]")
		return 2
	}

	tl, errs := timeline.Report(context.Background(), *since, now(), sources...)
	for _, e := range errs {
		fmt.Fprintf(stderr, "timeline: %v\n", e)
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(tl); err != nil {
			fmt.Fprintf(stderr, "timeline: write output: %v\n", err)
			return 1
		}
		return 0
	}
	if err := tl.Render(stdout); err != nil {
		fmt.Fprintf(stderr, "timeline: write output: %v\n", err)
		return 1
	}
	return 0
}
