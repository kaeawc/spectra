package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/fsutil"
)

// The MCP contract cases (contract/cases/mcp/) are stdio transcripts: each
// request line is written to a running server and, when it is a call, its
// reply is read before the next line goes out, so replies come back in
// request order although the SDK serves calls concurrently. expected.stdout
// is every byte the server wrote, newline framing included; expected.exit is
// 1 when the session ended on a transport error (main exits 1), else 0.
// crates/mcp replays the same lines into the Rust server.

type ctMCPCase struct {
	Requests []string `json:"requests"`
}

func ctMCPInit(version string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":%q,"capabilities":{},"clientInfo":{"name":"contract","version":"0"}}}`, version)
}

const ctMCPInitialized = `{"jsonrpc":"2.0","method":"notifications/initialized"}`

// ctMCPCall is a tools/call request line.
func ctMCPCall(id int, tool, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, tool, args)
}

// ctMCPSession prefixes lines with a 2025-11-25 handshake.
func ctMCPSession(lines ...string) []string {
	return append([]string{ctMCPInit("2025-11-25"), ctMCPInitialized}, lines...)
}

// ctMCPJobID is the id the recording's job store mints for its nth job.
func ctMCPJobID(n int) string { return fmt.Sprintf("%032x", n) }

func ctMCPCases() map[string][]string {
	cases := map[string][]string{}
	for _, v := range []string{"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28", "1999-01-01"} {
		cases["initialize-"+v] = []string{ctMCPInit(v), ctMCPInitialized, `{"jsonrpc":"2.0","id":1,"method":"ping"}`}
	}
	cases["initialize-params"] = []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","id":2,"method":"initialize","params":null}`,
		`{"jsonrpc":"2.0","id":3,"method":"initialize","params":{}}`,
		ctMCPInit("2025-06-18"),
		`{"jsonrpc":"2.0","id":4,"method":"tools/list"}`,
	}
	cases["tools-list"] = ctMCPSession(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	cases["tools-list-params"] = ctMCPSession(
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":null}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"cursor":"abc"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/list","params":[]}`,
	)
	cases["before-initialize"] = []string{
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"no/such/method"}`,
		`{"jsonrpc":"2.0","id":"call","method":"tools/call","params":{"name":"job_list","arguments":{}}}`,
		ctMCPInit("2025-11-25"),
		`{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{"cursor":""}}`,
	}
	cases["protocol-errors"] = ctMCPSession(
		`{"jsonrpc":"2.0","id":1,"method":"no/such/method"}`,
		`{"jsonrpc":"2.0","id":2,"method":"<x&y>"}`,
		`{"jsonrpc":"2.0","id":3,"method":"server/discover"}`,
		`{"jsonrpc":"2.0","id":4,"method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":5,"method":"ping","params":[]}`,
		`{"jsonrpc":"2.0","id":"str-id","method":"ping"}`,
		`{"jsonrpc":"2.0","id":6.0,"method":"ping"}`,
		`{"jsonrpc":"2.0","method":"notifications/no-such-notification"}`,
		`{"jsonrpc":"2.0","id":7,"result":{}}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"job_list"}}`,
		"",
		`{"jsonrpc":"2.0","id":8,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`,
		`{"jsonrpc":"2.0","id":9,"method":"ping","params":{}}`,
	)
	cases["tools-call-errors"] = ctMCPSession(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"<a&b>\u2028é"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":null}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":[1]}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":"x"}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":7}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":5}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"Name":"job_list"}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"job_list","arguments":[1]}}`,
	)
	cases["job-tool-errors"] = ctMCPSession(
		ctMCPCall(1, "job_list", `{}`),
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"job_list"}}`,
		ctMCPCall(3, "job_status", `{}`),
		ctMCPCall(4, "job_status", `{"job_id":""}`),
		ctMCPCall(5, "job_status", `{"job_id":"abc"}`),
		ctMCPCall(6, "job_status", `{"Job_ID":"abc","extra":1}`),
		ctMCPCall(7, "job_status", `{"job_id":5}`),
		ctMCPCall(8, "job_status", `"x"`),
		ctMCPCall(9, "job_status", `null`),
		ctMCPCall(10, "job_result", `{"job_id":"abc"}`),
		ctMCPCall(11, "job_cancel", `{"job_id":"abc"}`),
		ctMCPCall(12, "job_start", `{"tool":"nope"}`),
		ctMCPCall(13, "job_start", `{}`),
		ctMCPCall(14, "job_start", `{"TOOL":"<a&b>\u2028é\u0001"}`),
		ctMCPCall(15, "job_start", `{"tool":"load","arguments":[1]}`),
		ctMCPCall(16, "job_start", `{"tool":"load","arguments":"x"}`),
		ctMCPCall(17, "job_start", `{"tool":5}`),
		ctMCPCall(18, "job_start", `[1]`),
		ctMCPCall(19, "job_list", `{}`),
	)
	id := ctMCPJobID(1)
	idArgs := fmt.Sprintf(`{"job_id":%q}`, id)
	cases["job-lifecycle-cancel"] = ctMCPSession(
		ctMCPCall(1, "job_start", `{"tool":"spawns","arguments":{"duration_seconds":30}}`),
		ctMCPCall(2, "job_status", idArgs),
		ctMCPCall(3, "job_result", idArgs),
		ctMCPCall(4, "job_list", `{}`),
		ctMCPCall(5, "job_cancel", idArgs),
		ctMCPCall(6, "job_status", idArgs),
		ctMCPCall(7, "job_result", idArgs),
		ctMCPCall(8, "job_cancel", idArgs),
		ctMCPCall(9, "job_list", `{}`),
	)
	cases["batch-legacy"] = []string{
		ctMCPInit("2025-03-26"),
		`[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"no/such/method"},{"jsonrpc":"2.0","id":"c","method":"tools/call","params":{"name":"job_list"}}]`,
		`{"jsonrpc":"2.0","id":3,"method":"ping"}`,
	}
	cases["fatal-batch-after-2025-06-18"] = []string{ctMCPInit("2025-06-18"), `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`}
	cases["fatal-invalid-json"] = []string{`not json`}
	cases["fatal-version-tag"] = []string{`{"jsonrpc":"1.0","id":1,"method":"ping"}`}
	cases["fatal-id-type"] = []string{`{"jsonrpc":"2.0","id":true,"method":"ping"}`}
	cases["fatal-trailing-data"] = []string{`{"jsonrpc":"2.0","id":1,"method":"ping"} x`}
	cases["fatal-no-method-no-id"] = []string{`{"jsonrpc":"2.0"}`}
	return cases
}

// ctMCPExpectsReply reports whether the server answers line: a call (a
// request with an id) or a batch holding one.
func ctMCPExpectsReply(line string) bool {
	var msgs []json.RawMessage
	if json.Unmarshal([]byte(line), &msgs) != nil {
		msgs = []json.RawMessage{json.RawMessage(line)}
	}
	for _, raw := range msgs {
		var m struct {
			ID     any     `json:"id"`
			Method *string `json:"method"`
		}
		if json.Unmarshal(raw, &m) == nil && m.Method != nil && m.ID != nil {
			return true
		}
	}
	return false
}

// ctMCPRecord runs one transcript through an in-process server.
func ctMCPRecord(t *testing.T, requests []string) ([]byte, int) {
	t.Helper()
	ids := 0
	srv := lifecycleServer(newBlockingSpawnDeps(), &countingProcessCollector{})
	srv.jobsCfg = jobConfig{Clock: clock.NewFake(reportNow), NewID: func() (string, error) { ids++; return ctMCPJobID(ids), nil }}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	serverIn, clientOut := io.Pipe()
	clientIn, serverOut := io.Pipe()
	srv.reader, srv.writer = serverIn, serverOut
	done := make(chan error, 1)
	go func() {
		done <- srv.Run(ctx)
		_ = serverOut.Close()
	}()
	lines := make(chan string, 64)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(clientIn)
		sc.Buffer(make([]byte, 1<<20), 1<<26)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	var out bytes.Buffer
send:
	for _, line := range requests {
		if _, err := io.WriteString(clientOut, line+"\n"); err != nil {
			break send // the session ended on an earlier line
		}
		if !ctMCPExpectsReply(line) {
			continue
		}
		select {
		case reply, ok := <-lines:
			if !ok {
				break send // the line ended the session
			}
			out.WriteString(reply + "\n")
		case <-time.After(10 * time.Second):
			t.Fatalf("no reply to %s", line)
		}
	}
	_ = clientOut.Close()
	var runErr error
	select {
	case runErr = <-done:
	case <-time.After(45 * time.Second):
		t.Fatal("server did not stop after its input closed")
	}
	for extra := range lines {
		t.Fatalf("unexpected output after the transcript: %s", extra)
	}
	_ = serverIn.Close()
	if runErr != nil {
		return out.Bytes(), 1
	}
	return out.Bytes(), 0
}

func TestMCPContractCases(t *testing.T) {
	for name, requests := range ctMCPCases() {
		t.Run(name, func(t *testing.T) {
			stdout, exit := ctMCPRecord(t, requests)
			c := contracttest.New(t, "mcp", name)
			c.Input(t, ctMCPCase{Requests: requests})
			c.Expect(t, stdout, exit)
			if name == "tools-list" {
				ctMCPToolsFile(t, stdout)
			}
		})
	}
}

// ctMCPToolsFile writes (or checks) crates/mcp/src/tools.json: the tools
// array of Go's tools/list reply, indented. The Rust server serves it
// compacted, which gives back Go's bytes exactly (indenting and compacting
// keep every string escape as Go wrote it).
func ctMCPToolsFile(t *testing.T, stdout []byte) {
	t.Helper()
	var reply struct {
		Result struct {
			Tools json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	lines := bytes.Split(bytes.TrimSuffix(stdout, []byte("\n")), []byte("\n"))
	if err := json.Unmarshal(lines[len(lines)-1], &reply); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, reply.Result.Tools, "", "  "); err != nil {
		t.Fatal(err)
	}
	buf.WriteByte('\n')
	path := filepath.Join(contracttest.CasesDir(t), "..", "..", "crates", "mcp", "src", "tools.json")
	if *contracttest.Update {
		if err := fsutil.WriteFileAtomic(path, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: %v (write it with -contract-update)", path, err)
	}
	if !bytes.Equal(got, buf.Bytes()) {
		t.Fatalf("%s no longer matches the Go build's tools/list; rewrite it with -contract-update", path)
	}
}

func TestMCPContractExpectsReply(t *testing.T) {
	for line, want := range map[string]bool{
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`:                                  true,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`:                    false,
		`{"jsonrpc":"2.0","id":1,"result":{}}`:                                      false,
		`[{"jsonrpc":"2.0","method":"x"},{"jsonrpc":"2.0","id":1,"method":"ping"}]`: true,
		`not json`: false,
	} {
		if got := ctMCPExpectsReply(line); got != want {
			t.Errorf("%s: %v, want %v", strings.TrimSpace(line), got, want)
		}
	}
}
