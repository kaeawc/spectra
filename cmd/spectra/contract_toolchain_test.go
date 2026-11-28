package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/toolchain"
)

// contractToolchainFS serves absolute paths from a case's root/ tree.
type contractToolchainFS struct{ root string }

func (f contractToolchainFS) host(name string) string {
	return filepath.Join(f.root, filepath.FromSlash(name))
}

func (f contractToolchainFS) ReadDir(name string) ([]os.DirEntry, error) {
	return os.ReadDir(f.host(name))
}

func (f contractToolchainFS) Stat(name string) (os.FileInfo, error) { return os.Stat(f.host(name)) }

func (f contractToolchainFS) ReadFile(name string) ([]byte, error) {
	return os.ReadFile(f.host(name)) // #nosec G304 -- path is under contract/cases
}

// contractToolchainAnswer is one scripted command result; an empty err with a
// non-zero exit is a command that ran and failed.
type contractToolchainAnswer struct {
	stdout string
	exit   int
	err    string
}

// contractToolchainRunner answers commands from a table and records each call.
// Collect runs its discoverers concurrently, so calls.json is written sorted.
type contractToolchainRunner struct {
	answers map[string]contractToolchainAnswer
	mu      sync.Mutex
	calls   []contracttest.Call
}

func contractToolchainKey(name string, args []string) string {
	return name + "\x00" + strings.Join(args, "\x00")
}

func (r *contractToolchainRunner) run(name string, args ...string) ([]byte, error) {
	a, ok := r.answers[contractToolchainKey(name, args)]
	if !ok {
		a = contractToolchainAnswer{exit: -1, err: "exec: \"" + name + "\": executable file not found in $PATH"}
	}
	r.mu.Lock()
	r.calls = append(r.calls, contracttest.Call{Name: name, Args: append([]string{}, args...), Stdout: a.stdout, ExitCode: a.exit, Error: a.err})
	r.mu.Unlock()
	switch {
	case a.err != "":
		return nil, errors.New(a.err)
	case a.exit != 0:
		return []byte(a.stdout), errors.New("exit status 1")
	}
	return []byte(a.stdout), nil
}

func (r *contractToolchainRunner) save(t *testing.T, c contracttest.Case) {
	t.Helper()
	r.mu.Lock()
	calls := append([]contracttest.Call(nil), r.calls...)
	r.mu.Unlock()
	sort.SliceStable(calls, func(i, j int) bool {
		return contractToolchainKey(calls[i].Name, calls[i].Args) < contractToolchainKey(calls[j].Name, calls[j].Args)
	})
	rec := &contracttest.Recorder{Inner: &contractCallsRunner{calls: calls}}
	for _, call := range calls {
		_, _ = rec.Run(t.Context(), proc.Cmd{Name: call.Name, Args: call.Args})
	}
	rec.Save(t, c)
}

// contractCallsRunner answers with recorded calls in order, so a Recorder can
// write them in an order chosen after the fact.
type contractCallsRunner struct {
	calls []contracttest.Call
	next  int
}

func (r *contractCallsRunner) Run(_ context.Context, _ proc.Cmd) (proc.Result, error) {
	call := r.calls[r.next]
	r.next++
	res := proc.Result{Stdout: []byte(call.Stdout), ExitCode: call.ExitCode}
	if call.Error != "" {
		return res, errors.New(call.Error)
	}
	return res, nil
}

// contractToolchainHost is one recorded machine: the OS, its environment, its
// files (executables and symlinks too) and its command answers.
type contractToolchainHost struct {
	os      hostos.Kind
	env     map[string]string
	files   map[string]string
	execs   []string
	links   map[string]string
	answers map[string]contractToolchainAnswer
}

func contractToolchainRelease(version, runtime, vendor string) string {
	out := ""
	if version != "" {
		out += "JAVA_VERSION=\"" + version + "\"\n"
	}
	if runtime != "" {
		out += "JAVA_RUNTIME_VERSION=\"" + runtime + "\"\n"
	}
	if vendor != "" {
		out += "IMPLEMENTOR=\"" + vendor + "\"\n"
	}
	return out
}

const contractToolchainBrewInfo = `{
  "formulae": [
    {"name": "openjdk@21", "full_name": "openjdk@21", "tap": "homebrew/core", "installed": [{"version": "21.0.6", "installed_on_request": true}]},
    {"name": "node", "full_name": "node", "tap": "homebrew/core", "pinned": true, "installed": [{"version": "22.3.0", "installed_on_request": true}]},
    {"name": "old-formula", "full_name": "old-formula", "tap": "", "deprecated": true, "installed": [{"version": "1.0.0"}, {"version": "0.9.0"}]},
    {"name": "spectra", "full_name": "kaeawc/tap/spectra", "tap": "kaeawc/tap", "installed": [{"version": "0.1.0"}]},
    {"name": "tool", "full_name": "someone/tools/tool", "tap": "", "pinned": true, "deprecated": true, "installed": []}
  ]
}`

func contractToolchainDarwin() contractToolchainHost {
	home := "/Users/user"
	nvm := home + "/.nvm/versions/node"
	jvms := "/Library/Java/JavaVirtualMachines"
	return contractToolchainHost{
		os: hostos.Darwin,
		env: map[string]string{
			"HOME":              home,
			"JAVA_HOME":         jvms + "/zulu-17.jdk/Contents/Home",
			"SHELL":             "/bin/zsh",
			"PATH":              home + "/.jenv/shims:/opt/homebrew/bin:/usr/bin::/bin:/opt/homebrew/bin",
			"GOPATH":            home + "/go",
			"GOROOT":            "/opt/homebrew/Cellar/go/1.23.4/libexec",
			"NPM_CONFIG_PREFIX": home + "/.npm-global",
			"PNPM_HOME":         home + "/Library/pnpm",
			"HTTPS_PROXY":       "http://proxy.example.com:8080",
			"no_proxy":          "localhost,127.0.0.1",
			"ALL_PROXY":         "",
			"GRADLE_USER_HOME":  home + "/.gradle-custom",
		},
		files: map[string]string{
			jvms + "/zulu-17.jdk/Contents/Home/release":                                                   contractToolchainRelease("17.0.10", "17.0.10+7-LTS", "Azul Systems, Inc."),
			jvms + "/temurin-8.jdk/Contents/Home/release":                                                 contractToolchainRelease("1.8.0_392", "1.8.0_392-b08", "Temurin"),
			jvms + "/broken.jdk/Contents/Home/README":                                                     "no release file\n",
			home + "/Library/Java/JavaVirtualMachines/corretto-11.0.22/Contents/Home/release":             contractToolchainRelease("11.0.22", "11.0.22+7-LTS", "Amazon.com Inc."),
			home + "/.sdkman/candidates/java/21.0.6-tem/release":                                          contractToolchainRelease("21.0.6", "21.0.6+7-LTS", "Eclipse Adoptium"),
			home + "/.sdkman/bin/sdkman-init.sh":                                                          "",
			home + "/.asdf/installs/java/temurin-22.0.1+8/release":                                        contractToolchainRelease("22.0.1", "22.0.1+8", "Eclipse Adoptium"),
			home + "/.asdf/installs/java/odd/release":                                                     "JAVA_VERSION=\"---\"\n",
			home + "/.asdf/bin/asdf":                                                                      "",
			home + "/.local/share/mise/installs/java/23.0.1/release":                                      contractToolchainRelease("", "23.0.1+11", "Oracle Corporation"),
			home + "/Library/Caches/Coursier/jvm/adopt@1.11.0-11/release":                                 contractToolchainRelease("11.0.11", "11.0.11+9", "AdoptOpenJDK"),
			home + "/Library/Application Support/JetBrains/Toolbox/apps/IDEA-U/jbr/Contents/Home/release": contractToolchainRelease("21.0.5", "21.0.5+8-b631.28", "JetBrains s.r.o."),
			"/opt/homebrew/Cellar/openjdk@21/21.0.6/release":                                              contractToolchainRelease("21.0.6", "21.0.6", "Homebrew"),
			home + "/.jenv/bin/jenv":                                                                      "",
			nvm + "/v18.20.4/bin/node":                                                                    "#!/bin/sh\n",
			nvm + "/v22.1.0/.keep":                                                                        "",
			nvm + "/current/bin/node":                                                                     "not executable\n",
			home + "/.fnm/node-versions/v20.0.0/installation/bin/node":                                    "#!/bin/sh\n",
			home + "/.local/share/fnm/node-versions/v21.0.0/.keep":                                        "",
			home + "/.volta/tools/image/node/20.11.1/.keep":                                               "",
			home + "/.local/share/mise/installs/node/22.11.0/.keep":                                       "",
			home + "/.asdf/installs/nodejs/16.20.2/.keep":                                                 "",
			"/opt/homebrew/Cellar/node/22.3.0/bin/node":                                                   "#!/bin/sh\n",
			"/opt/homebrew/Cellar/node@20/20.18.1/.keep":                                                  "",
			"/usr/bin/python3":                                                                            "",
			home + "/.pyenv/versions/3.12.3/.keep":                                                        "",
			home + "/.pyenv/versions/3.11.9/.keep":                                                        "",
			home + "/.local/share/uv/python/cpython-3.12.4-macos-aarch64-none/.keep":                      "",
			home + "/.local/share/mise/installs/python/3.13.0/.keep":                                      "",
			home + "/.asdf/installs/python/3.10.14/.keep":                                                 "",
			"/opt/homebrew/Cellar/python@3.12/3.12.4_1/.keep":                                             "",
			"/usr/local/go/bin/go":                                                                        "",
			home + "/.goenv/versions/1.22.3/.keep":                                                        "",
			home + "/.local/share/mise/installs/go/1.23.2/.keep":                                          "",
			home + "/.asdf/installs/golang/1.21.13/.keep":                                                 "",
			"/opt/homebrew/Cellar/go/1.23.4/.keep":                                                        "",
			"/opt/homebrew/Cellar/gopls/0.16.2/.keep":                                                     "",
			home + "/.rbenv/versions/3.3.0/.keep":                                                         "",
			home + "/.local/share/mise/installs/ruby/3.2.6/.keep":                                         "",
			home + "/.asdf/installs/ruby/3.1.6/.keep":                                                     "",
			"/opt/homebrew/Cellar/ruby/3.3.6/.keep":                                                       "",
			"/opt/homebrew/Cellar/ruby@3.2/3.2.6/.keep":                                                   "",
			"/opt/homebrew/Cellar/rubberband/4.0.0/.keep":                                                 "",
			home + "/.rustup/toolchains/stable-aarch64-apple-darwin/.keep":                                "",
			home + "/.rustup/toolchains/nightly-2025-03-01-aarch64-apple-darwin/.keep":                    "",
			home + "/.rustup/toolchains/1.78.0-aarch64-apple-darwin/.keep":                                "",
			home + "/.rustup/settings.toml":                                                               "version = \"12\"\ndefault_toolchain = \"stable-aarch64-apple-darwin\"\nprofile = \"default\"\n",
			"/opt/homebrew/Cellar/maven/3.9.6/.keep":                                                      "",
			"/opt/homebrew/Cellar/maven/3.9.9/.keep":                                                      "",
			"/opt/homebrew/Cellar/cmake/3.31.2/.keep":                                                     "",
			"/usr/local/Cellar/cmake/3.20.0/.keep":                                                        "",
			home + "/.m2/settings.xml":                                                                    "<settings/>\n",
			home + "/.bazelrc":                                                                            "build --color=yes\n",
		},
		execs: []string{
			nvm + "/v18.20.4/bin/node",
			home + "/.fnm/node-versions/v20.0.0/installation/bin/node",
			"/opt/homebrew/Cellar/node/22.3.0/bin/node",
		},
		links: map[string]string{
			"opt/homebrew/opt/openjdk@21": "../Cellar/openjdk@21/21.0.6",
			"opt/homebrew/opt/node":       "../Cellar/node/22.3.0",
			"opt/homebrew/opt/openjdk":    "../Cellar/openjdk/missing",
		},
		answers: map[string]contractToolchainAnswer{
			contractToolchainKey("brew", []string{"info", "--json=v2", "--installed"}):                            {stdout: contractToolchainBrewInfo},
			contractToolchainKey("brew", []string{"list", "--cask", "--versions"}):                                {stdout: "slack 4.39.95\nvisual-studio-code 1.89.0\n\nfirefox\n"},
			contractToolchainKey("brew", []string{"tap"}):                                                         {stdout: "homebrew/core\nhomebrew/cask\n  kaeawc/tap  \n"},
			contractToolchainKey("which", []string{"node"}):                                                       {stdout: nvm + "/v18.20.4/bin/node\n"},
			contractToolchainKey("which", []string{"python3"}):                                                    {stdout: "/usr/bin/python3\n"},
			contractToolchainKey("which", []string{"go"}):                                                         {stdout: "/opt/homebrew/Cellar/go/1.23.4/bin/go\n"},
			contractToolchainKey("which", []string{"ruby"}):                                                       {stdout: "ruby not found\n", exit: 1},
			contractToolchainKey("which", []string{"java"}):                                                       {stdout: home + "/.jenv/shims/java\n"},
			contractToolchainKey(nvm+"/v18.20.4/bin/node", []string{"--version"}):                                 {stdout: "v18.20.4-custom\n"},
			contractToolchainKey(home+"/.fnm/node-versions/v20.0.0/installation/bin/node", []string{"--version"}): {exit: 1},
			contractToolchainKey("/opt/homebrew/Cellar/node/22.3.0/bin/node", []string{"--version"}):              {stdout: "  \n"},
			contractToolchainKey("gradle", []string{"-version"}):                                                  {stdout: "\n------------------------------------------------------------\nGradle 8.10.2\n------------------------------------------------------------\n\nKotlin:       1.9.24\n"},
			contractToolchainKey("bazel", []string{"version"}):                                                    {stdout: "Bazelisk version: development\nBuild label: 7.4.1\n"},
			contractToolchainKey("xcrun", []string{"make", "--version"}):                                          {stdout: "GNU Make 3.81\nCopyright (C) 2006\n"},
		},
	}
}

func contractToolchainLinux() contractToolchainHost {
	home := "/home/user"
	brew := "/home/linuxbrew/.linuxbrew"
	return contractToolchainHost{
		os: hostos.Linux,
		env: map[string]string{
			"HOME":       home,
			"SHELL":      "/usr/bin/bash",
			"PATH":       "/usr/local/sbin:/usr/local/bin:/usr/bin",
			"JAVA_HOME":  home + "/.sdkman/candidates/java/current",
			"http_proxy": "http://10.0.0.1:3128",
		},
		files: map[string]string{
			"/usr/lib/jvm/java-17-openjdk-amd64/release":                       contractToolchainRelease("17.0.13", "17.0.13+11-Ubuntu-2ubuntu124.04", "Ubuntu"),
			home + "/.sdkman/candidates/java/21.0.6-tem/release":               contractToolchainRelease("21.0.6", "21.0.6+7-LTS", "Eclipse Adoptium"),
			home + "/.sdkman/candidates/java/current/release":                  contractToolchainRelease("21.0.6", "21.0.6+7-LTS", "Eclipse Adoptium"),
			home + "/.sdkman/bin/sdkman-init.sh":                               "",
			brew + "/Cellar/openjdk/23.0.1/release":                            contractToolchainRelease("23.0.1", "23.0.1", "Homebrew"),
			brew + "/Cellar/node/23.3.0/.keep":                                 "",
			home + "/.linuxbrew/Cellar/python@3.13/3.13.1/.keep":               "",
			"/usr/bin/python3":                                                 "",
			home + "/.asdf/installs/golang/1.23.4/.keep":                       "",
			home + "/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/.keep": "",
			home + "/.rustup/settings.toml":                                    "default_toolchain=stable\n",
		},
		links: map[string]string{
			"home/linuxbrew/.linuxbrew/opt/openjdk": "../Cellar/openjdk/23.0.1",
		},
		answers: map[string]contractToolchainAnswer{
			contractToolchainKey("which", []string{"python3"}):   {stdout: "/usr/bin/python3\n"},
			contractToolchainKey("which", []string{"java"}):      {stdout: home + "/.sdkman/candidates/java/current/bin/java\n"},
			contractToolchainKey("make", []string{"--version"}):  {stdout: "GNU Make 4.3\nBuilt for x86_64-pc-linux-gnu\n"},
			contractToolchainKey("mvn", []string{"-version"}):    {stdout: "Apache Maven 3.8.7\nMaven home: /usr/share/maven\n"},
			contractToolchainKey("cmake", []string{"--version"}): {stdout: "cmake version 3.28.3\n"},
		},
	}
}

// contractToolchainEmpty is a machine with nothing installed and no tools.
func contractToolchainEmpty() contractToolchainHost {
	return contractToolchainHost{os: hostos.Darwin, env: map[string]string{"HOME": "/Users/user"}, files: map[string]string{"Users/user/.keep": ""}}
}

func contractToolchainRecord(t *testing.T, name string, h contractToolchainHost, args []string) {
	t.Helper()
	c := contracttest.New(t, "toolchain", name)
	root := caseRoot(t, c, h.files)
	contractProcLinks(t, root, h.links)
	contractToolchainExecs(t, root, h.execs)
	runner := &contractToolchainRunner{answers: h.answers}
	orig := newToolchainOptions
	defer func() { newToolchainOptions = orig }()
	newToolchainOptions = func() toolchain.CollectOptions {
		return toolchain.CollectOptions{
			OS: h.os, Arch: "arm64", FS: contractToolchainFS{root: root}, CmdRunner: runner.run,
			EnvLookup: func(k string) (string, bool) { v, ok := h.env[k]; return v, ok },
		}
	}
	restore := hostos.SetForTest(h.os)
	defer restore()
	c.Input(t, map[string]any{"args": args, "os": h.os.String(), "arch": "arm64", "env": h.env})
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
	runner.save(t, c)
}

// contractToolchainExecs marks files executable (or checks they are).
func contractToolchainExecs(t *testing.T, root string, names []string) {
	t.Helper()
	for _, name := range names {
		path := filepath.Join(root, filepath.FromSlash(name))
		if *contracttest.Update {
			if err := os.Chmod(path, 0o755); err != nil { // #nosec G302 -- fixture executable
				t.Fatal(err)
			}
			continue
		}
		fi, err := os.Stat(path)
		if err != nil || fi.Mode()&0o111 == 0 {
			t.Fatalf("%s: not executable (rewrite it with -contract-update)", path)
		}
	}
}

// TestContractToolchainCases records `spectra toolchain` and its brew and jdks
// subcommands, JSON and text, on a macOS and a Linux machine and an empty one,
// plus flag errors. Replayed by crates/cli/tests/contract.rs.
func TestContractToolchainCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	hosts := map[string]contractToolchainHost{"darwin": contractToolchainDarwin(), "linux": contractToolchainLinux(), "empty": contractToolchainEmpty()}
	for hostName, h := range hosts {
		for _, sub := range []string{"", "brew", "jdks"} {
			for _, mode := range []string{"json", "text"} {
				args := []string{"toolchain"}
				name := mode + "-" + hostName
				if sub != "" {
					args = append(args, sub)
					name = sub + "-" + name
				}
				if mode == "json" {
					args = append(args, "--json")
				}
				contractToolchainRecord(t, name, h, args)
			}
		}
	}
	for name, args := range map[string][]string{
		"jdk-alias":         {"jdk"},
		"extra-arg":         {"stray", "--json"},
		"flag-help":         {"-h"},
		"flag-unknown":      {"--nope"},
		"flag-json-value":   {"--json=maybe"},
		"brew-flag-help":    {"brew", "-h"},
		"brew-flag-unknown": {"brew", "--nope"},
		"jdks-flag-help":    {"jdks", "-h"},
		"jdks-flag-unknown": {"jdks", "--nope"},
		"jdks-extra-arg":    {"jdks", "--json", "stray"},
		"flag-before-sub":   {"--json", "brew"},
	} {
		contractToolchainRecord(t, name, contractToolchainDarwin(), append([]string{"toolchain"}, args...))
	}
}
