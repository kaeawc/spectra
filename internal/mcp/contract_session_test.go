package mcp

import (
	"fmt"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
)

// The session cases (contract/cases/mcp/session-*) record how the server
// frames and routes requests rather than what a tool answers: batches that
// hold a notification, the ids a batch may reuse, and the 2026-07-28
// sessionless requests that carry their protocol version in _meta.

const ctSessionEOFWait = 200 * time.Millisecond

// ctSessionMeta is the _meta of a sessionless request.
const ctSessionMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"contract","version":"0"}}`

func ctSessionCase(requests ...string) ctMCPSpec { return ctSessionSilent(nil, requests...) }

func ctSessionSilent(silent []string, requests ...string) ctMCPSpec {
	return ctMCPSpec{
		Requests: requests,
		Silent:   silent,
		// A batch the server never answers leaves its calls open, and the end of
		// input waits for them; the Rust replay waits as long.
		Host: map[string]any{"eof_wait_ms": ctSessionEOFWait.Milliseconds(), "silent": silent},
		Setup: func(_ *testing.T, _ contracttest.Case, _ *Collectors, srv *Server) {
			srv.eofWait = ctSessionEOFWait
		},
	}
}

// ctSessionCall is a sessionless request: params holds the members before _meta.
func ctSessionCall(id int, method, members string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":{%s%s}}`, id, method, members, ctSessionMeta)
}

func init() {
	n := `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	ping := func(id string) string { return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"ping"}`, id) }
	init0 := ctMCPInit("2025-03-26")

	// A batch with a notification is never answered, though its calls run.
	ctMCPToolSpecs["session-batch-notification"] = ctSessionCase(
		init0,
		`[`+ping("1")+`,`+n+`]`,
		ping("3"),
		`[`+n+`]`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"job_list"}}`,
	)
	// A batch of calls and a client response is answered as one array.
	ctMCPToolSpecs["session-batch-response"] = ctSessionCase(
		init0,
		`[`+ping("1")+`,{"jsonrpc":"2.0","id":5,"result":{}},`+ping(`"b"`)+`]`,
		ping("2"),
	)
	// Two notifications in one batch share the zero id: the session ends.
	ctMCPToolSpecs["session-batch-two-notifications"] = ctSessionCase(init0, `[`+n+`,`+n+`]`)
	// So does a second batch with a notification while the first still waits.
	ctMCPToolSpecs["session-batch-second-notification"] = ctSessionCase(init0, `[`+n+`]`, `[`+n+`]`)
	// An id twice in a batch ends it: ints print as the rune they would be (%q of an
	// int64), strings quoted.
	ctMCPToolSpecs["session-batch-duplicate-int"] = ctSessionCase(init0, `[`+ping("65")+`,`+ping("65")+`]`)
	ctMCPToolSpecs["session-batch-duplicate-control"] = ctSessionCase(init0, `[`+ping("1")+`,`+ping("1")+`]`)
	ctMCPToolSpecs["session-batch-duplicate-string"] = ctSessionCase(init0, `[`+ping(`"x<y"`)+`,`+ping(`"x<y"`)+`]`)
	ctMCPToolSpecs["session-batch-duplicate-big"] = ctSessionCase(init0, `[`+ping("1114112")+`,`+ping("1114112")+`]`)

	// Sessionless requests run without initialize, and the result says who served it.
	ctMCPToolSpecs["session-sessionless-calls"] = ctSessionCase(
		ctSessionCall(1, "tools/list", ""),
		ctSessionCall(2, "tools/call", `"name":"job_list","arguments":{},`),
		ctSessionCall(3, "tools/call", `"name":"job_status","arguments":{"job_id":"x"},`),
		ctSessionCall(4, "server/discover", ""),
		// The first sessionless call initialized the session for legacy requests too.
		`{"jsonrpc":"2.0","id":5,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":6,"method":"ping"}`,
		init0,
	)
	ctMCPToolSpecs["session-sessionless-errors"] = ctSessionCase(
		ctSessionCall(1, "ping", ""),
		ctSessionCall(2, "initialize", `"protocolVersion":"2025-11-25",`),
		ctSessionCall(3, "logging/setLevel", `"level":"info",`),
		ctSessionCall(4, "resources/subscribe", `"uri":"spectra://alerts/firing",`),
		ctSessionCall(5, "notifications/initialized", ""),
		ctSessionCall(6, "no/such/method", ""),
		ctSessionCall(7, "tools/call", `"name":"no_such_tool",`),
		ctSessionCall(8, "tools/list", `"cursor":"x",`),
		ctSessionCall(9, "tools/list", `"cursor":5,`),
		ctSessionCall(10, "tools/call", ``),
		ctSessionCall(11, "tools/call", `"name":5,`),
	)
	meta := func(id int, method, m string) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":{"_meta":{%s}}}`, id, method, m)
	}
	const v = `"io.modelcontextprotocol/protocolVersion":"2026-07-28"`
	const caps = `"io.modelcontextprotocol/clientCapabilities":{}`
	const info = `"io.modelcontextprotocol/clientInfo"`
	ctMCPToolSpecs["session-sessionless-meta"] = ctSessionCase(
		meta(1, "tools/list", v),
		meta(2, "tools/list", v+`,"io.modelcontextprotocol/clientCapabilities":null`),
		meta(3, "tools/list", v+`,"io.modelcontextprotocol/clientCapabilities":[]`),
		meta(4, "tools/list", v+`,"io.modelcontextprotocol/clientCapabilities":"x"`),
		meta(5, "tools/list", v+`,`+caps+`,`+info+`:5`),
		meta(6, "tools/list", v+`,`+caps+`,`+info+`:null`),
		meta(7, "tools/list", v+`,`+caps+`,`+info+`:"x"`),
		meta(8, "tools/list", v+`,`+caps+`,`+info+`:{"name":5}`),
		meta(9, "tools/list", v+`,`+caps+`,`+info+`:{"name":"c","version":"<1>","icons":5}`),
		meta(10, "tools/list", v+`,`+caps+`,`+info+`:{"name":"c","version":"<1>"}`),
		meta(11, "tools/list", `"io.modelcontextprotocol/protocolVersion":"2099-01-01",`+caps),
		meta(12, "tools/list", `"io.modelcontextprotocol/protocolVersion":"2026-07-29<",`+caps),
		meta(13, "tools/list", `"io.modelcontextprotocol/protocolVersion":"2026-07-28"`+`,`+caps),
	)
	// A session that asked for 2026-07-28 or later at initialize (even one the server
	// negotiates down) gets resultType on tool results; an older one does not.
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"job_list","arguments":{}}}`
	for _, v := range []string{"2026-07-28", "2099-01-01", "2025-11-25"} {
		ctMCPToolSpecs["session-multi-round-trip-"+v] = ctSessionCase(ctMCPInit(v), ctMCPInitialized, call)
	}
	// The first sessionless call stores its revision as the session's, so later
	// legacy calls get resultType too.
	ctMCPToolSpecs["session-sessionless-then-legacy-call"] = ctSessionCase(
		ctSessionCall(1, "tools/list", ""),
		call,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
	)
	// A protocolVersion that is not a 2026-07-28 string leaves the request legacy.
	ctMCPToolSpecs["session-sessionless-legacy"] = ctSessionCase(
		meta(1, "tools/list", `"io.modelcontextprotocol/protocolVersion":5,`+caps),
		meta(2, "tools/list", `"io.modelcontextprotocol/protocolVersion":"2025-11-25",`+caps),
		meta(3, "tools/list", `"io.modelcontextprotocol/protocolVersion":"",`+caps),
		`{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{"_meta":"x"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/list","params":{"_meta":null}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/list","params":{"_meta":[1]}}`,
		`{"jsonrpc":"2.0","id":7,"method":"server/discover","params":{}}`,
		ctSessionCall(8, "tools/list", ""),
		// A notification never selects the sessionless protocol.
		`{"jsonrpc":"2.0","method":"notifications/initialized","params":{`+ctSessionMeta+`}}`,
		init0,
	)
}
