package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/kaeawc/spectra/internal/updates"
)

// updatesEnv is what `spectra updates` reads besides its flags: the clock,
// the install-log query's filesystem, and the install-history collector.
type updatesEnv struct {
	now     func() time.Time
	query   updates.Query
	collect func(context.Context) (updates.InstallHistory, error)
}

// updatesSeams supplies a dispatched `spectra updates` its updatesEnv; tests
// replace it.
var updatesSeams = func() updatesEnv {
	return updatesEnv{now: time.Now, collect: updates.Collect}
}

func runUpdates(args []string) int {
	return runUpdatesWithIO(args, os.Stdout, os.Stderr, updatesSeams())
}

func runUpdatesWithIO(args []string, stdout, stderr io.Writer, env updatesEnv) int {
	fs := flag.NewFlagSet("spectra updates", flag.ContinueOnError)
	fs.SetOutput(stderr)
	history := fs.Bool("history", false, "Show system_profiler install history")
	since := fs.Duration("since", 0, "Look back duration (default: 30d for logs, all history)")
	source := fs.String("source", "", "History source filter: apple or third-party")
	grep := fs.String("grep", "", "Regex filter for history; substring filter for logs")
	asJSON := fs.Bool("json", false, "Emit JSON")
	maxLines := fs.Int("max-lines", 5000, "Maximum entries")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *history {
		return runUpdatesHistory(stdout, stderr, env, *since, *source, *grep, *asJSON)
	}
	logSince := env.now().Add(-30 * 24 * time.Hour)
	if *since > 0 {
		logSince = env.now().Add(-*since)
	}
	q := env.query
	q.Since, q.Grep, q.MaxLines = logSince, *grep, *maxLines
	result, err := updates.QueryInstallLog(q)
	if err != nil {
		if errors.Is(err, updates.ErrNeedsFullDiskAccess) {
			fmt.Fprintln(stderr, updates.FullDiskAccessRemediation)
			return 1
		}
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(result)
		return 0
	}
	printUpdates(stdout, result)
	return 0
}

func runUpdatesHistory(stdout, stderr io.Writer, env updatesEnv, since time.Duration, source string, grep string, asJSON bool) int {
	history, err := env.collect(context.Background())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	query := updates.HistoryQuery{Source: source, Grep: grep}
	if since > 0 {
		query.Since = env.now().Add(-since)
	}
	filtered, err := updates.FilterHistory(history, query)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(filtered)
		return 0
	}
	printUpdateHistory(stdout, filtered)
	return 0
}

func printUpdates(w io.Writer, result updates.Result) {
	fmt.Fprintf(w, "entries: %d\n", len(result.Entries))
	for _, entry := range result.Entries {
		fmt.Fprintf(w, "%s  %-18s  %s\n",
			entry.Timestamp.Format(time.RFC3339),
			entry.Process,
			entry.Message,
		)
	}
}

func printUpdateHistory(w io.Writer, history updates.InstallHistory) {
	fmt.Fprintf(w, "entries: %d\n", len(history.Entries))
	for _, entry := range history.Entries {
		fmt.Fprintf(w, "%s  %-10s  %-36s  %s\n",
			entry.InstallDate.Format("2006-01-02 15:04:05"),
			entry.Source,
			truncate(entry.Name, 36),
			entry.Version,
		)
	}
}
