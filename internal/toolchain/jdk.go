package toolchain

import (
	"bufio"
	"bytes"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// discoverJDKs enumerates all installed JDKs across every well-known
// installation location. Parses each JDK's `release` file for version +
// vendor rather than running `java -version` (faster; works for broken JDKs).
func discoverJDKs(opts CollectOptions) ([]JDKInstall, error) {
	javaHome := getenv(opts.EnvLookup, "JAVA_HOME")
	fsys := opts.FS
	if fsys == nil {
		fsys = osFS{}
	}

	type searchRoot struct {
		dir    string
		source string
		sub    string // subdirectory inside each match to find JDK home, e.g. "Contents/Home"
	}

	roots := []searchRoot{
		{opts.SystemJVMRoot, "system", "Contents/Home"},
		{opts.UserJVMRoot, "manual", "Contents/Home"},
		{filepath.Join(opts.Home, ".sdkman", "candidates", "java"), "sdkman", ""},
		{filepath.Join(opts.Home, ".asdf", "installs", "java"), "asdf", ""},
		{filepath.Join(opts.Home, ".local", "share", "mise", "installs", "java"), "mise", ""},
		{filepath.Join(opts.Home, "Library", "Caches", "Coursier", "jvm"), "coursier", ""},
	}
	// Homebrew installs openjdk@* as symlinks in opt/
	for _, cellar := range opts.BrewCellars {
		base := filepath.Dir(cellar) // /opt/homebrew or /usr/local
		roots = append(roots, searchRoot{filepath.Join(base, "opt"), "brew", ""})
	}
	// JetBrains Toolbox JBRs
	tbApps := filepath.Join(opts.Home, "Library", "Application Support", "JetBrains", "Toolbox", "apps")
	roots = append(roots, searchRoot{tbApps, "jbr-toolbox", "jbr/Contents/Home"})

	seen := map[string]bool{}
	var out []JDKInstall
	for _, r := range roots {
		entries, err := readDir(fsys, r.dir)
		if err != nil {
			continue
		}
		for _, name := range entries {
			candidate := filepath.Join(r.dir, name)
			// For brew opt/, only accept openjdk* symlinks.
			if r.source == "brew" && !strings.HasPrefix(name, "openjdk") {
				continue
			}
			home := candidate
			if r.sub != "" {
				home = filepath.Join(candidate, r.sub)
			}
			if seen[home] {
				continue
			}
			jdk, ok := parseJDKHome(fsys, home, r.source)
			if !ok {
				continue
			}
			jdk.Path = home
			jdk.IsActiveJavaHome = (javaHome != "" && strings.HasPrefix(home, javaHome))
			jdk.InstallID = fmt.Sprintf("%s-%s-%d.%d.%d",
				jdk.Source, sanitize(jdk.Vendor), jdk.VersionMajor, jdk.VersionMinor, jdk.VersionPatch)
			seen[home] = true
			out = append(out, jdk)
		}
	}
	return out, nil
}

// parseJDKHome reads <jdkHome>/release and returns a populated JDKInstall.
func parseJDKHome(fsys FS, jdkHome, source string) (JDKInstall, bool) {
	data, err := fsys.ReadFile(filepath.Join(jdkHome, "release"))
	if err != nil {
		return JDKInstall{}, false
	}

	props := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		props[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
	}

	raw := props["JAVA_VERSION"]
	if raw == "" {
		raw = props["JAVA_RUNTIME_VERSION"]
	}
	if raw == "" {
		return JDKInstall{}, false
	}

	jdk := JDKInstall{
		Source:        source,
		ReleaseString: props["JAVA_RUNTIME_VERSION"],
		Vendor:        props["IMPLEMENTOR"],
	}
	// Parse "21.0.6", "1.8.0_392", "21.0.6+7-LTS"
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == '+' || r == '-' })
	if len(fields) == 0 {
		return JDKInstall{}, false
	}
	parts := strings.Split(fields[0], ".")
	if len(parts) >= 1 {
		major, _ := strconv.Atoi(parts[0])
		// Old JDK "1.8.0_N" → major is parts[1]
		if major == 1 && len(parts) >= 2 {
			major, _ = strconv.Atoi(parts[1])
		}
		jdk.VersionMajor = major
	}
	if len(parts) >= 2 {
		minor, _ := strconv.Atoi(parts[1])
		jdk.VersionMinor = minor
	}
	if len(parts) >= 3 {
		// An unparseable patch is 0, like the Atoi fallbacks above.
		if patchFields := strings.FieldsFunc(parts[2], func(r rune) bool { return r == '_' }); len(patchFields) > 0 {
			jdk.VersionPatch, _ = strconv.Atoi(patchFields[0])
		}
	}
	return jdk, true
}

func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '-'
	}, s)
}

// readDir lists entries in dir, returning names only. Silently ignores errors.
func readDir(fsys FS, dir string) ([]string, error) {
	entries, err := fsys.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}
