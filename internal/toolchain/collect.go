package toolchain

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/kaeawc/spectra/internal/hostos"
)

// CollectOptions parameterises the collector. All path fields have sane
// defaults (live machine) but can be overridden in tests to point at
// a fake home directory.
type CollectOptions struct {
	// Home is the user's home directory. Defaults to os.UserHomeDir().
	Home string
	// BrewCellars are candidate Homebrew Cellar roots.
	// Defaults to [/opt/homebrew/Cellar, /usr/local/Cellar].
	BrewCellars []string
	// SystemJVMRoot is the system JVM search path (/Library/Java/...).
	// Defaults to /Library/Java/JavaVirtualMachines.
	SystemJVMRoot string
	// UserJVMRoot is ~/Library/Java/JavaVirtualMachines.
	// Defaults to <Home>/Library/Java/JavaVirtualMachines.
	UserJVMRoot string
	// CmdRunner runs external commands. Defaults to execRunner.
	// Inject a fake in tests to avoid shelling out to brew.
	CmdRunner CmdRunner
	// EnvLookup reads named environment variables. Defaults to os.LookupEnv.
	// Inject a fake in tests to avoid mutating process environment.
	EnvLookup EnvLookup
	// OS selects the per-OS defaults; the zero value is the host.
	OS hostos.Kind
	// Arch is the GOARCH in asdf's Go tool directory; defaults to runtime.GOARCH.
	Arch string
	// FS reads the filesystem. Defaults to the real one.
	FS FS
}

// FS is the filesystem the discoverers read: os.ReadDir, os.Stat and
// os.ReadFile semantics.
type FS interface {
	ReadDir(name string) ([]os.DirEntry, error)
	Stat(name string) (os.FileInfo, error)
	ReadFile(name string) ([]byte, error)
}

type osFS struct{}

func (osFS) ReadDir(name string) ([]os.DirEntry, error) { return os.ReadDir(name) }
func (osFS) Stat(name string) (os.FileInfo, error)      { return os.Stat(name) }

// ReadFile reads a fixed, well-known path under a JDK or tool install.
func (osFS) ReadFile(name string) ([]byte, error) { return os.ReadFile(name) } // #nosec G304 -- discovery paths

// CmdRunner abstracts exec.Command for testability.
type CmdRunner func(name string, args ...string) ([]byte, error)

// EnvLookup abstracts os.LookupEnv for testability.
type EnvLookup func(key string) (string, bool)

// Collect runs all subsystem discoverers in parallel and returns the
// aggregate Toolchains. Any discoverer error is silently absorbed —
// a partial result is still useful.
func Collect(ctx context.Context, opts CollectOptions) Toolchains {
	if ctx == nil {
		ctx = context.Background()
	}
	opts = withDefaults(opts)

	var (
		mu  sync.Mutex
		out Toolchains
	)

	set := func(fn func(t *Toolchains)) {
		fn(&out)
	}

	run := func(fn func() (func(t *Toolchains), error)) func() {
		return func() {
			if apply, err := fn(); err == nil && apply != nil {
				mu.Lock()
				set(apply)
				mu.Unlock()
			}
		}
	}

	var wg sync.WaitGroup
	tasks := []func(){
		run(func() (func(*Toolchains), error) {
			inv, err := discoverBrew(opts.CmdRunner)
			return func(t *Toolchains) { t.Brew = inv }, err
		}),
		run(func() (func(*Toolchains), error) {
			jdks, err := discoverJDKs(opts)
			return func(t *Toolchains) { t.JDKs = jdks }, err
		}),
		run(func() (func(*Toolchains), error) {
			installs, err := discoverNode(opts)
			return func(t *Toolchains) { t.Node = installs }, err
		}),
		run(func() (func(*Toolchains), error) {
			installs, err := discoverPython(opts)
			return func(t *Toolchains) { t.Python = installs }, err
		}),
		run(func() (func(*Toolchains), error) {
			installs, err := discoverGo(opts)
			return func(t *Toolchains) { t.Go = installs }, err
		}),
		run(func() (func(*Toolchains), error) {
			installs, err := discoverRuby(opts)
			return func(t *Toolchains) { t.Ruby = installs }, err
		}),
		run(func() (func(*Toolchains), error) {
			chains, err := discoverRust(opts.FS, opts.Home)
			return func(t *Toolchains) { t.Rust = chains }, err
		}),
		run(func() (func(*Toolchains), error) {
			managers := discoverJVMManagers(opts.FS, opts.Home)
			active := discoverActiveJVMManager(opts.Home, opts.CmdRunner)
			return func(t *Toolchains) {
				t.JVMManagers = managers
				t.ActiveJVMManager = active
			}, nil
		}),
		run(func() (func(*Toolchains), error) {
			buildTools := discoverBuildTools(opts)
			return func(t *Toolchains) { t.BuildTools = buildTools }, nil
		}),
		run(func() (func(*Toolchains), error) {
			snap := collectEnv(opts.EnvLookup)
			return func(t *Toolchains) { t.Env = snap }, nil
		}),
	}

	for _, task := range tasks {
		wg.Add(1)
		task := task
		go func() {
			defer wg.Done()
			select {
			case <-ctx.Done():
				return
			default:
			}
			task()
		}()
	}
	wg.Wait()
	return out
}

// CollectJDKs enumerates only installed JDKs. Use this from JVM inspection
// paths that need attribution without paying for the full toolchain inventory.
func CollectJDKs(ctx context.Context, opts CollectOptions) []JDKInstall {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-ctx.Done():
		return nil
	default:
	}
	opts = withDefaults(opts)
	jdks, err := discoverJDKs(opts)
	if err != nil {
		return nil
	}
	return jdks
}

func withDefaults(o CollectOptions) CollectOptions {
	if o.EnvLookup == nil {
		o.EnvLookup = os.LookupEnv
	}
	if o.Home == "" {
		// os.UserHomeDir on Unix: $HOME, empty when unset.
		o.Home, _ = o.EnvLookup("HOME")
	}
	o.OS = hostos.Resolve(o.OS)
	if o.Arch == "" {
		o.Arch = runtime.GOARCH
	}
	if o.FS == nil {
		o.FS = osFS{}
	}
	linux := o.OS == hostos.Linux
	if len(o.BrewCellars) == 0 {
		if linux {
			o.BrewCellars = []string{"/home/linuxbrew/.linuxbrew/Cellar", filepath.Join(o.Home, ".linuxbrew", "Cellar")}
		} else {
			o.BrewCellars = []string{"/opt/homebrew/Cellar", "/usr/local/Cellar"}
		}
	}
	if o.SystemJVMRoot == "" {
		if linux {
			o.SystemJVMRoot = "/usr/lib/jvm"
		} else {
			o.SystemJVMRoot = "/Library/Java/JavaVirtualMachines"
		}
	}
	if o.UserJVMRoot == "" && !linux {
		o.UserJVMRoot = filepath.Join(o.Home, "Library", "Java", "JavaVirtualMachines")
	}
	if o.CmdRunner == nil {
		o.CmdRunner = execRunner
	}
	return o
}
