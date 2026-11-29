package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/cache"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostos"
)

// ctCacheFile is one cache file in case.json: an absolute path on the
// recorded host, its size (zero-filled) and its mtime.
type ctCacheFile struct {
	Path  string `json:"path"`
	Size  int    `json:"size"`
	MTime string `json:"mtime"`
}

// ctCacheHost is the machine a cache case runs on.
type ctCacheHost struct {
	os    hostos.Kind
	env   map[string]string
	root  string // the versioned root Go's os.UserCacheDir gives on os; "" = unresolvable
	files []ctCacheFile
}

// ctCacheEntryPath is the shard path of key under kind in root.
func ctCacheEntryPath(root, kind, key string) string {
	h := hex.EncodeToString(cache.Key([]byte(key)))
	return filepath.Join(root, kind, h[:2], h[2:])
}

// ctCacheSeed is a cache with entries in several kinds, a leftover temp file
// and an empty kind directory.
func ctCacheSeed(root string) []ctCacheFile {
	return []ctCacheFile{
		{Path: ctCacheEntryPath(root, cache.KindDetect, "Slack.app"), Size: 2048, MTime: "2026-11-22T08:15:00Z"},
		{Path: ctCacheEntryPath(root, cache.KindDetect, "Zoom.app"), Size: 900, MTime: "2026-11-23T09:30:45Z"},
		{Path: ctCacheEntryPath(root, cache.KindDetect, "Xcode.app"), Size: 1_500_000, MTime: "2026-11-01T00:00:00Z"},
		{Path: ctCacheEntryPath(root, cache.KindToolchain, "toolchain"), Size: 12_345, MTime: "2026-11-23T09:59:00Z"},
		{Path: ctCacheEntryPath(root, cache.KindStorage, "storage-v2"), Size: 700, MTime: "2026-11-23T09:59:30Z"},
		{Path: filepath.Join(root, cache.KindStorage, "ab", ".tmp-123"), Size: 10, MTime: "2026-11-20T00:00:00Z"},
		{Path: ctCacheEntryPath(root, cache.KindHprof, "heap"), Size: 3 << 30, MTime: "2026-10-31T23:59:59Z"},
		{Path: ctCacheEntryPath(root, cache.KindClassify, "/usr/bin/java"), Size: 64, MTime: "2026-11-23T10:00:00Z"},
	}
}

func ctCacheDarwin(files bool) ctCacheHost {
	h := ctCacheHost{os: hostos.Darwin, env: map[string]string{"HOME": "/Users/user"}, root: "/Users/user/Library/Caches/spectra/v1"}
	if files {
		h.files = ctCacheSeed(h.root)
	}
	return h
}

func ctCacheLinux(env map[string]string, root string) ctCacheHost {
	return ctCacheHost{os: hostos.Linux, env: env, root: root, files: ctCacheSeed(root)}
}

// ctCacheMaterialize writes files under scratch (each absolute path moved
// under it), sparse so the 3 GiB entry costs nothing.
func ctCacheMaterialize(t *testing.T, scratch string, files []ctCacheFile) {
	t.Helper()
	for _, f := range files {
		p := filepath.Join(scratch, f.Path)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		fh, err := os.Create(p) // #nosec G304 -- under t.TempDir
		if err != nil {
			t.Fatal(err)
		}
		if err := fh.Truncate(int64(f.Size)); err != nil {
			t.Fatal(err)
		}
		if err := fh.Close(); err != nil {
			t.Fatal(err)
		}
		at, err := time.Parse(time.RFC3339, f.MTime)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
}

// ctCacheRun records `spectra args...` on host as case cache/name. Go's cache
// root follows runtime.GOOS, so the stores are pointed at host.root (moved
// under a scratch directory) explicitly; Rust resolves the same root from the
// case's env and OS and replays it from its own scratch copy.
func ctCacheRun(t *testing.T, name string, host ctCacheHost, args []string) {
	t.Helper()
	c := contracttest.New(t, "cache", name)
	defer withContractLocal(t)()
	defer withContractHostOS(host.os)()
	t.Setenv("SPECTRA_DEBUG", "")

	scratch := t.TempDir()
	ctCacheMaterialize(t, scratch, host.files)
	origReg, origStores := cacheRegistry, cacheStores
	defer func() { cacheRegistry, cacheStores = origReg, origStores }()
	cacheRegistry, cacheStores = cache.NewRegistry(), nil
	if host.root != "" {
		cacheStores = cache.NewStores(filepath.Join(scratch, host.root), cacheRegistry)
	}

	files := host.files
	if files == nil {
		files = []ctCacheFile{}
	}
	c.Input(t, map[string]any{
		"args": args, "os": host.os.String(), "tz_offset": contractProcTZ, "env": host.env, "files": files,
	})
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
}

// TestContractCacheCases records `spectra cache stats` (JSON and text) and
// `spectra cache clear` over a seeded cache on a macOS and a Linux host
// (XDG_CACHE_HOME included), an empty cache, a host without HOME, and the
// usage and flag errors. Replayed by crates/cli/tests/contract.rs.
func TestContractCacheCases(t *testing.T) {
	xdg := map[string]string{"HOME": "/home/user", "XDG_CACHE_HOME": "/xdg/cache"}
	linux := ctCacheLinux(map[string]string{"HOME": "/home/user"}, "/home/user/.cache/spectra/v1")
	linuxXDG := ctCacheLinux(xdg, "/xdg/cache/spectra/v1")
	noHome := ctCacheHost{os: hostos.Darwin, env: map[string]string{}}
	noHomeLinux := ctCacheHost{os: hostos.Linux, env: map[string]string{}}

	for _, mode := range []string{"json", "text"} {
		args := []string{"cache", "stats"}
		if mode == "json" {
			args = append(args, "--json")
		}
		ctCacheRun(t, "stats-"+mode+"-darwin", ctCacheDarwin(true), args)
		ctCacheRun(t, "stats-"+mode+"-darwin-empty", ctCacheDarwin(false), args)
		ctCacheRun(t, "stats-"+mode+"-linux", linux, args)
		ctCacheRun(t, "stats-"+mode+"-linux-xdg", linuxXDG, args)
		ctCacheRun(t, "stats-"+mode+"-no-home", noHome, args)
		ctCacheRun(t, "stats-"+mode+"-linux-no-home", noHomeLinux, args)
	}
	for name, run := range map[string]struct {
		host ctCacheHost
		args []string
	}{
		"clear-all-darwin":          {ctCacheDarwin(true), []string{"cache", "clear"}},
		"clear-kind-darwin":         {ctCacheDarwin(true), []string{"cache", "clear", "--kind", "detect"}},
		"clear-kind-empty-darwin":   {ctCacheDarwin(false), []string{"cache", "clear", "-kind=seal"}},
		"clear-unknown-kind-darwin": {ctCacheDarwin(true), []string{"cache", "clear", "--kind", "bogus"}},
		"clear-all-linux":           {linux, []string{"cache", "clear"}},
		"clear-no-home":             {noHome, []string{"cache", "clear"}},
		"clear-kind-no-home":        {noHome, []string{"cache", "clear", "--kind", "detect"}},
		"usage-no-subcommand":       {ctCacheDarwin(true), []string{"cache"}},
		"usage-unknown-subcommand":  {ctCacheDarwin(true), []string{"cache", "purge"}},
		"usage-flag-first":          {ctCacheDarwin(true), []string{"cache", "--json"}},
		"flag-stats-unknown":        {ctCacheDarwin(true), []string{"cache", "stats", "--bogus"}},
		"flag-stats-help":           {ctCacheDarwin(true), []string{"cache", "stats", "-h"}},
		"flag-stats-bad-bool":       {ctCacheDarwin(true), []string{"cache", "stats", "--json=maybe"}},
		"flag-clear-missing-value":  {ctCacheDarwin(true), []string{"cache", "clear", "--kind"}},
		"flag-clear-unknown":        {ctCacheDarwin(true), []string{"cache", "clear", "--json"}},
	} {
		ctCacheRun(t, name, run.host, run.args)
	}
}
