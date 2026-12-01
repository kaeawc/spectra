package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/kaeawc/spectra/internal/fsutil"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/xattrinspect"
)

// xattrWalkFileLimit bounds how many files a directory argument expands to.
const xattrWalkFileLimit = 20000

func runXattrInspect(args []string) int {
	return runXattrInspectWithIO(args, os.Stdout, os.Stderr, defaultXattrDeps())
}

func runXattrInspectWithIO(args []string, stdout, stderr io.Writer, deps xattrinspect.Deps) int {
	fs := flag.NewFlagSet("spectra xattr-inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "Emit JSON instead of a human summary")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: spectra xattr-inspect [--json] <path>...")
		return 2
	}

	report := xattrinspect.Inspect(fs.Args(), deps)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		printXattrReport(stdout, report)
	}
	for _, fr := range report.Files {
		if fr.Error != "" {
			return 1
		}
	}
	return 0
}

func printXattrReport(w io.Writer, report xattrinspect.Report) {
	fmt.Fprintf(w, "=== xattr-inspect (%d scanned) ===\n", report.Scanned)
	fmt.Fprintf(w, "quarantined %d | provenance %d | where-froms %d | AppleDouble %d\n",
		report.Quarantined, report.Provenanced, report.WithWhereFroms, report.WithAppleDouble)
	for _, fr := range report.Files {
		if fr.Error != "" {
			fmt.Fprintf(w, "  %s\n    error: %s\n", fr.Path, fr.Error)
			continue
		}
		if len(fr.Attrs) == 0 && !fr.AppleDouble {
			continue // nothing notable; keep the output focused
		}
		fmt.Fprintf(w, "  %s\n", fr.Path)
		for _, a := range xattrinspect.SortedAttrs(fr) {
			fmt.Fprintf(w, "    [%s] %s\n", a.Class, a.Name)
		}
		if fr.Quarantine != nil {
			fmt.Fprintf(w, "    quarantine: agent=%s time=%s flags=%s\n",
				orDashXattr(fr.Quarantine.Agent), orDashXattr(fr.Quarantine.Timestamp), orDashXattr(fr.Quarantine.Flags))
		}
		for _, u := range fr.WhereFroms {
			fmt.Fprintf(w, "    from: %s\n", truncate(u, 96))
		}
		if fr.AppleDouble {
			fmt.Fprintln(w, "    has an AppleDouble ._ sidecar")
		}
	}
}

func orDashXattr(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// xattrRunner and xattrFS are what xattr-inspect runs `xattr` with and walks
// its arguments through; contract tests replay fixtures through them.
var (
	xattrRunner proc.Runner   = proc.OS{}
	xattrFS     fsutil.ReadFS = fsutil.OS
)

func defaultXattrDeps() xattrinspect.Deps {
	return xattrDepsWith(xattrRunner, xattrFS)
}

func xattrDepsWith(r proc.Runner, fsys fsutil.ReadFS) xattrinspect.Deps {
	return xattrinspect.Deps{
		Run: func(args ...string) ([]byte, error) {
			return xattrOutput(r, args)
		},
		Files: func(root string) ([]string, error) {
			return xattrFiles(fsys, root)
		},
		Exists: func(path string) bool {
			_, err := fsys.Lstat(path)
			return err == nil
		},
	}
}

// xattrOutput is exec.Command("xattr", args...).Output() through r: stdout,
// and for a non-zero exit the error exec.ExitError carries: "exit status N",
// or "signal: killed" when a signal ended it.
func xattrOutput(r proc.Runner, args []string) ([]byte, error) {
	res, err := r.Run(context.Background(), proc.Cmd{Name: "xattr", Args: args})
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		if res.ExitText != "" {
			return res.Stdout, errors.New(res.ExitText)
		}
		return res.Stdout, fmt.Errorf("exit status %d", res.ExitCode)
	}
	return res.Stdout, nil
}

// xattrFiles is the root itself when it is not a directory, else its regular
// files (bounded by xattrWalkFileLimit).
func xattrFiles(fsys fsutil.ReadFS, root string) ([]string, error) {
	fi, err := fsys.Stat(root)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return []string{root}, nil
	}
	var files []string
	walkErr := fsutil.WalkDir(fsys, root, func(path string, d os.DirEntry, entryErr error) error {
		if entryErr != nil {
			if path == root {
				return entryErr // a root traversal failure is fatal for this argument
			}
			return nil //nolint:nilerr // tolerate descendant errors; keep scanning
		}
		if !d.Type().IsRegular() {
			return nil
		}
		files = append(files, path)
		if len(files) >= xattrWalkFileLimit {
			return filepath.SkipAll
		}
		return nil
	})
	if walkErr != nil {
		return nil, fmt.Errorf("walk %s: %w", root, walkErr)
	}
	return files, nil
}
