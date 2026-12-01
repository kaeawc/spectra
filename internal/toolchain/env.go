package toolchain

import (
	"os"
	"strings"
)

// getenv is os.Getenv over lookup: unset reads as empty.
func getenv(lookup EnvLookup, key string) string {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	v, _ := lookup(key)
	return v
}

// collectEnv captures the shell environment fields relevant to runtime
// resolution. Only named keys are captured — not full os.Environ().
func collectEnv(lookup EnvLookup) EnvSnapshot {
	env := func(key string) string { return getenv(lookup, key) }
	snap := EnvSnapshot{
		JavaHome:  env("JAVA_HOME"),
		GoPath:    env("GOPATH"),
		GoRoot:    env("GOROOT"),
		NpmPrefix: env("NPM_CONFIG_PREFIX"),
		PnpmHome:  env("PNPM_HOME"),
	}

	// Shell: use $SHELL, strip path prefix
	if sh := env("SHELL"); sh != "" {
		snap.Shell = sh
		if idx := strings.LastIndex(sh, "/"); idx >= 0 {
			snap.Shell = sh[idx+1:]
		}
	}

	// PATH: ordered, deduped
	if path := env("PATH"); path != "" {
		seen := map[string]bool{}
		for _, d := range strings.Split(path, ":") {
			if d != "" && !seen[d] {
				snap.PathDirs = append(snap.PathDirs, d)
				seen[d] = true
			}
		}
	}

	// Proxy vars
	proxyKeys := []string{"http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
		"no_proxy", "NO_PROXY", "all_proxy", "ALL_PROXY"}
	for _, k := range proxyKeys {
		if v := env(k); v != "" {
			if snap.ProxyEnvVars == nil {
				snap.ProxyEnvVars = map[string]string{}
			}
			snap.ProxyEnvVars[strings.ToLower(k)] = v
		}
	}

	return snap
}
