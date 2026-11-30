package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/updates"
)

// contractInstallLog is /var/log/install.log: entries in and out of the
// 30-day window, ties on one second (Go's unstable sort.Slice decides their
// order), process names with spaces, an overflowing pid and lines the
// parser skips.
func contractInstallLog() string {
	var b strings.Builder
	b.WriteString("2026-11-20 09:15:02-06 mac softwareupdated[412]: Starting scan\n")
	b.WriteString("2026-11-22 23:59:59+00 mac system_installd[901]: Install complete\n")
	b.WriteString("2026-10-01 00:00:00-05 mac installd[88]: old entry outside the window\n")
	b.WriteString("garbage line\n")
	b.WriteString("2026-11-21 08:00:00-06 mac nopid: no brackets\n")
	b.WriteString("2026-11-21 08:00:00-06 mac Software Update Notification Manager[777]: a process name with spaces\r\n")
	b.WriteString("2026-11-22 10:00:00-06 mac softwareupdated[99999999999]: pid overflow wraps\n")
	b.WriteString("2026-13-01 10:00:00-06 mac bad[1]: month 13 does not parse\n")
	b.WriteString("2026-11-23 09:30:00+01 mac installd[88]: PackageKit: Installing \"Example <Tool> & more\"\n")
	for i := 0; i < 30; i++ {
		ts := "2026-11-21 12:00:00-06"
		if i%3 == 1 {
			ts = "2026-11-19 07:07:07-06"
		}
		fmt.Fprintf(&b, "%s mac softwareupdated[%d]: tie %02d\n", ts, 500+i, i)
	}
	return b.String()
}

func ctGzip(t *testing.T, s string) string {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

const contractInstallHistory = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<array>
  <dict>
    <key>_dataType</key><string>SPInstallHistoryDataType</string>
    <key>_items</key>
    <array>
      <dict>
        <key>_name</key><string>XProtectPlistConfigData</string>
        <key>install_date</key><date>2026-11-18T14:12:01Z</date>
        <key>install_version</key><string>5278</string>
        <key>package_source</key><string>package_source_apple</string>
        <key>package_ids</key><array><string>com.apple.pkg.XProtectPlistConfigData_10_15.16U5278</string><string>  </string></array>
      </dict>
      <dict>
        <key>_name</key><string> ExampleTool &amp; Friends With A Very Long Package Name Indeed </string>
        <key>install_date</key><date>2026-11-22T10:00:00Z</date>
        <key>install_version</key><string>1.2.3</string>
        <key>package_source</key><string>package_source_other</string>
        <key>packageIdentifiers</key><string>com.example.tool.pkg</string>
      </dict>
      <dict>
        <key>_name</key><string>Third Thing</string>
        <key>install_date</key><date>2026-11-22T10:00:00Z</date>
        <key>package_source</key><string>3rd party</string>
      </dict>
      <dict>
        <key>_name</key><string>Odd Source</string>
        <key>install_date</key><date>2026-09-01T00:00:00Z</date>
        <key>package_source</key><string> Vendor X </string>
      </dict>
      <dict>
        <key>_name</key><string>No Date</string>
        <key>package_source</key><string>package_source_apple</string>
      </dict>
      <dict>
        <key>install_date</key><date>2026-11-01T00:00:00Z</date>
      </dict>
      <string>not a dict</string>
    </array>
  </dict>
</array>
</plist>
`

// TestContractUpdatesCases records `spectra updates` over install logs in a
// fixture tree (plain, rotated .gz, corrupt, denied) and a scripted
// system_profiler for --history, JSON and text, the filters, failures, flag
// errors and the Linux refusal. Replayed by crates/cli/tests/contract.rs.
func TestContractUpdatesCases(t *testing.T) {
	log := contractInstallLog()
	gz0 := ctGzip(t, "2026-11-15 01:02:03-06 mac installer[55]: from the first rotation\n2026-11-21 12:00:00-06 mac installer[56]: tie from gz\n")
	gz1 := ctGzip(t, "2026-11-10 00:00:00-06 mac installer[57]: second rotation\n")
	full := func(tree *ctTree) {
		tree.text("/var/log/install.log", log)
		tree.text("/var/log/install.log.0.gz", gz0)
		tree.text("/var/log/install.log.1.gz", gz1)
		tree.text("/var/log/install.log.2.gz", "not gzip")
		tree.text("/var/log/install.log.txt", "2026-11-22 00:00:00-06 mac nope[1]: not a rotation\n")
		tree.text("/var/log/system.log", "unrelated\n")
	}
	history := func(out string, code int) *proc.Fake {
		return proc.NewFake().OnExact("system_profiler", []string{"-xml", "SPInstallHistoryDataType"}, ctExit(code, out, ""))
	}
	type scenario struct {
		name string
		os   hostos.Kind
		args []string
		tree func(*ctTree)
		fake *proc.Fake
	}
	ok := history(contractInstallHistory, 0)
	// Go's \d is ASCII: an Arabic-Indic digit is no digit to the --grep regexp
	// or to the install.log line pattern.
	unicodeHistory := history(strings.Replace(contractInstallHistory, "      <string>not a dict</string>",
		"      <dict>\n        <key>_name</key><string>Unicode ٣ Tool</string>\n        <key>install_date</key><date>2026-11-22T10:00:00Z</date>\n      </dict>\n      <string>not a dict</string>", 1), 0)
	unicodeLog := func(tree *ctTree) {
		full(tree)
		tree.text("/var/log/install.log", log+"2026-11-2١ 12:00:00-06 mac installd[88]: unicode digit in the date\n"+
			"2026-11-21 12:00:00-06 mac installd[٣]: unicode digit in the pid\n")
	}
	scenarios := []scenario{
		{name: "json-default", args: []string{"updates", "--json"}, tree: full},
		{name: "text-default", args: []string{"updates"}, tree: full},
		{name: "json-since", args: []string{"updates", "--json", "--since", "36h"}, tree: full},
		{name: "json-grep", args: []string{"updates", "--json", "--grep", "tie 1"}, tree: full},
		{name: "text-max-lines", args: []string{"updates", "--max-lines", "5"}, tree: full},
		{name: "json-max-lines-zero", args: []string{"updates", "--json", "-max-lines=0"}, tree: full},
		{name: "json-no-plain-log", args: []string{"updates", "--json"}, tree: func(tree *ctTree) {
			tree.text("/var/log/install.log.0.gz", gz0)
		}},
		{name: "json-full-disk-access", args: []string{"updates", "--json"}, tree: func(tree *ctTree) {
			full(tree)
			tree.nodes["/var/log/install.log"].Denied = true
		}},
		{name: "json-no-logs", args: []string{"updates", "--json"}, tree: func(*ctTree) {}},
		{name: "text-no-logs", args: []string{"updates"}, tree: func(*ctTree) {}},
		{name: "history-json", args: []string{"updates", "--history", "--json"}, fake: ok},
		{name: "history-text", args: []string{"updates", "--history"}, fake: ok},
		{name: "history-since", args: []string{"updates", "--history", "--json", "--since", "72h"}, fake: ok},
		{name: "history-source-apple", args: []string{"updates", "--history", "--json", "--source", "Apple"}, fake: ok},
		{name: "history-source-third", args: []string{"updates", "--history", "--source", "3rd party"}, fake: ok},
		{name: "history-source-bad", args: []string{"updates", "--history", "--source", "nope"}, fake: ok},
		{name: "history-grep", args: []string{"updates", "--history", "--json", "--grep", `Example.*1\.2`}, fake: ok},
		{name: "history-grep-none", args: []string{"updates", "--history", "--json", "--grep", "^nothing$"}, fake: ok},
		{name: "history-grep-bracket", args: []string{"updates", "--history", "--grep", "["}, fake: ok},
		{name: "history-grep-paren", args: []string{"updates", "--history", "--grep", "a(b"}, fake: ok},
		{name: "history-grep-ascii", args: []string{"updates", "--history", "--json", "--grep", `\d Tool|Example`}, fake: unicodeHistory},
		{name: "json-grep-quote", args: []string{"updates", "--json", "--grep", "unicode digit"}, tree: unicodeLog},
		{name: "history-fails", args: []string{"updates", "--history", "--json"}, fake: history("", 1)},
		{name: "history-empty", args: []string{"updates", "--history", "--json"}, fake: history("", 0)},
		{name: "history-dict-root", args: []string{"updates", "--history"}, fake: history(`<?xml version="1.0"?><plist version="1.0"><dict/></plist>`, 0)},
		{name: "flag-help", args: []string{"updates", "-h"}},
		{name: "flag-unknown", args: []string{"updates", "--bogus"}},
		{name: "flag-bad-duration", args: []string{"updates", "--since", "5x"}},
		{name: "flag-bad-int", args: []string{"updates", "--max-lines", "many"}},
		{name: "linux-json", os: hostos.Linux, args: []string{"updates", "--json"}},
		{name: "linux-text", os: hostos.Linux, args: []string{"updates", "--history"}},
	}
	for _, s := range scenarios {
		tree := newCtTree("/")
		tree.dir("/var/log")
		if s.tree != nil {
			s.tree(tree)
		}
		fake := s.fake
		if fake == nil {
			fake = proc.NewFake()
		}
		osKind := s.os
		if osKind == hostos.Unknown {
			osKind = hostos.Darwin
		}
		contractMacRun(t, "updates", contractMacCase{name: s.name, os: osKind, args: s.args}, tree, fake, contractUpdatesSeams)
	}
}

func contractUpdatesSeams(rec proc.Runner, now time.Time, fsys ctFS) func() {
	orig := updatesSeams
	local := func() time.Time { return now.In(time.Local) }
	updatesSeams = func() updatesEnv {
		run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
			res, err := rec.Run(ctx, proc.Cmd{Name: name, Args: args})
			if err != nil {
				return nil, err
			}
			if res.ExitCode != 0 {
				return nil, fmt.Errorf("exit status %d", res.ExitCode)
			}
			return res.Stdout, nil
		}
		return updatesEnv{
			now:   local,
			query: updates.Query{FS: fsys},
			collect: func(ctx context.Context) (updates.InstallHistory, error) {
				return updates.CollectWith(ctx, run, local)
			},
		}
	}
	return func() { updatesSeams = orig }
}
