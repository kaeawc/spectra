package daemonprocinfo

import (
	"encoding/json"
	"strings"
	"testing"
)

// ctInfoGrep is a logs request for grep, JSON-encoded.
func ctInfoGrep(grep string) ctInfoRequest {
	b, err := json.Marshal(map[string]string{"grep": grep})
	if err != nil {
		panic(err)
	}
	return ctInfoReq(MethodLogs, string(b))
}

func ctInfoReq(method, params string) ctInfoRequest {
	r := ctInfoRequest{Method: method}
	if params != "" {
		r.Params = json.RawMessage(params)
	}
	return r
}

// TestContractDaemonProcinfoCases records the daemon's own part of the four
// methods: the parameter checks, the error prefixes and kinds, the deadline and
// a panic.
func TestContractDaemonProcinfoCases(t *testing.T) {
	cases := map[string]ctInfoInput{
		"lineage-params": {Requests: []ctInfoRequest{
			ctInfoReq(MethodLineage, ""),
			ctInfoReq(MethodLineage, `null`),
			ctInfoReq(MethodLineage, `{}`),
			ctInfoReq(MethodLineage, `{"pid":0}`),
			ctInfoReq(MethodLineage, `{"pid":-4}`),
			ctInfoReq(MethodLineage, `{"pid":"1"}`),
			ctInfoReq(MethodLineage, `{"pid":1.5}`),
			ctInfoReq(MethodLineage, `{"pid":true}`),
			ctInfoReq(MethodLineage, `"x"`),
			ctInfoReq(MethodLineage, `[1]`),
		}},
		"lineage-errors": {Requests: []ctInfoRequest{
			ctInfoReq(MethodLineage, `{"pid":9}`),
		}, Work: map[string]ctInfoOutcome{MethodLineage: {Missing: true}}},
		"lineage-panic":   {Requests: []ctInfoRequest{ctInfoReq(MethodLineage, `{"pid":1}`)}, Work: map[string]ctInfoOutcome{MethodLineage: {Panic: "boom"}}},
		"lineage-timeout": {TimeoutMS: 30, Requests: []ctInfoRequest{ctInfoReq(MethodLineage, `{"pid":1}`)}, Work: map[string]ctInfoOutcome{MethodLineage: {Block: true}}},
		"owner-params": {Requests: []ctInfoRequest{
			ctInfoReq(MethodOwner, ""),
			ctInfoReq(MethodOwner, `{}`),
			ctInfoReq(MethodOwner, `{"target":""}`),
			ctInfoReq(MethodOwner, `{"target":"   "}`),
			ctInfoReq(MethodOwner, `{"target":"garbage"}`),
			ctInfoReq(MethodOwner, `{"target":":70000"}`),
			ctInfoReq(MethodOwner, `{"target":":0"}`),
			ctInfoReq(MethodOwner, `{"target":"tcp:abc"}`),
			ctInfoReq(MethodOwner, `{"target":"sctp:80"}`),
			ctInfoReq(MethodOwner, `{"target":"./notes.txt"}`),
			ctInfoReq(MethodOwner, `{"target":"docs/notes.txt"}`),
			ctInfoReq(MethodOwner, `{"target":" docs/n.txt "}`),
			ctInfoReq(MethodOwner, `{"target":":80","timeout_ms":-1}`),
			ctInfoReq(MethodOwner, `{"target":":80","timeout_ms":300001}`),
			ctInfoReq(MethodOwner, `{"target":":80","timeout_ms":3600000}`),
			ctInfoReq(MethodOwner, `{"target":":80","dirs":["/tmp"]}`),
			ctInfoReq(MethodOwner, `{"target":":80","exclude_pid":4}`),
			ctInfoReq(MethodOwner, `{"under":true}`),
			ctInfoReq(MethodOwner, `{"under":true,"dirs":[]}`),
			ctInfoReq(MethodOwner, `{"under":true,"dirs":["src"]}`),
			ctInfoReq(MethodOwner, `{"under":true,"dirs":["/a","b c"]}`),
			ctInfoReq(MethodOwner, `{"under":true,"dirs":["/tmp"],"target":":80"}`),
			ctInfoReq(MethodOwner, `{"under":true,"dirs":["/tmp"],"exclude_pid":-2}`),
			ctInfoReq(MethodOwner, `{"target":5}`),
			ctInfoReq(MethodOwner, `{"under":true,"dirs":"/tmp"}`),
			ctInfoReq(MethodOwner, `{"under":true,"dirs":{"a":1}}`),
			ctInfoReq(MethodOwner, `{"target":":80","timeout_ms":"5"}`),
			ctInfoReq(MethodOwner, `{"target":":80","timeout_ms":1.5}`),
			ctInfoReq(MethodOwner, `{"target":":80","exclude_pid":true}`),
			ctInfoReq(MethodOwner, `{"target":":80","target":null}`),
			ctInfoReq(MethodOwner, `{"under":true,"dirs":["/a"],"dirs":null}`),
			ctInfoReq(MethodOwner, `{"TARGET":"garbage"}`),
			ctInfoReq(MethodOwner, `{"under":"yes"}`),
			ctInfoReq(MethodOwner, `"x"`),
			ctInfoReq(MethodOwner, `[1]`),
		}},
		"owner-errors": {Requests: []ctInfoRequest{
			ctInfoReq(MethodOwner, `{"target":":8080"}`),
			ctInfoReq(MethodOwner, `{"under":true,"dirs":["/tmp"]}`),
		}, Work: map[string]ctInfoOutcome{MethodOwner: {Error: "lsof exited 1"}, MethodOwner + " under": {Error: "ps exited 1"}}},
		"owner-panic": {Requests: []ctInfoRequest{ctInfoReq(MethodOwner, `{"target":":8080"}`)}, Work: map[string]ctInfoOutcome{MethodOwner: {Panic: "boom"}}},
		"owner-timeout": {Requests: []ctInfoRequest{
			ctInfoReq(MethodOwner, `{"target":":8080","timeout_ms":30}`),
			ctInfoReq(MethodOwner, `{"under":true,"dirs":["/tmp"],"timeout_ms":30}`),
		}, Work: map[string]ctInfoOutcome{MethodOwner: {Block: true}, MethodOwner + " under": {Block: true}}},
		"logs-params": {Requests: []ctInfoRequest{
			ctInfoReq(MethodLogs, `"x"`),
			ctInfoReq(MethodLogs, `{"last_ms":-1}`),
			ctInfoReq(MethodLogs, `{"top":-1}`),
			ctInfoReq(MethodLogs, `{"process":1}`),
			ctInfoReq(MethodLogs, `{"top":"5"}`),
			ctInfoReq(MethodLogs, `{"allow_long_window":1}`),
		}},
		"services-params": {Requests: []ctInfoRequest{
			ctInfoReq(MethodServices, `"x"`),
			ctInfoReq(MethodServices, `{"running":"yes"}`),
			ctInfoReq(MethodServices, `{"label":5}`),
		}},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) { ctInfoRun(t, "daemon-procinfo", name, in) })
	}
}

// TestContractDaemonProcinfoHostCases records the checks the real services
// make before they touch the host: the services domain, the macOS gate with the
// unsupported report it carries, the grep expression and the log window.
func TestContractDaemonProcinfoHostCases(t *testing.T) {
	cases := map[string]ctInfoInput{
		"linux-unsupported": {OS: "linux", Requests: []ctInfoRequest{
			ctInfoReq(MethodServices, `{}`),
			ctInfoReq(MethodServices, `{"domain":"user"}`),
			ctInfoReq(MethodLogs, `{}`),
			ctInfoReq(MethodLogs, `{"process":"x","last_ms":60000}`),
			ctInfoReq(MethodServices, `{"domain":"gui"}`),
			ctInfoReq(MethodLogs, `{"grep":"("}`),
			ctInfoReq(MethodLogs, `{"last_ms":-1}`),
		}},
		"services-domain": {OS: "darwin", Requests: []ctInfoRequest{
			ctInfoReq(MethodServices, `{"domain":"gui"}`),
			ctInfoReq(MethodServices, `{"domain":"System"}`),
			ctInfoReq(MethodServices, `{"domain":" "}`),
		}},
		"logs-grep-errors": {OS: "darwin", Requests: []ctInfoRequest{
			ctInfoReq(MethodLogs, `{"grep":"("}`),
			ctInfoReq(MethodLogs, `{"grep":")"}`),
			ctInfoReq(MethodLogs, `{"grep":"["}`),
			ctInfoReq(MethodLogs, `{"grep":"a**"}`),
			ctInfoReq(MethodLogs, `{"grep":"*a"}`),
			ctInfoReq(MethodLogs, `{"grep":"(?P<n"}`),
			ctInfoReq(MethodLogs, `{"grep":"a{2,1}"}`),
			ctInfoReq(MethodLogs, `{"grep":"\\"}`),
			ctInfoReq(MethodLogs, `{"grep":"[z-a]"}`),
			ctInfoReq(MethodLogs, `{"grep":"x{1001}"}`),
			// One per remaining Go regexp/syntax error code, worded as Go words it.
			ctInfoGrep(`[[:foo:]]`),
			ctInfoGrep(`\8`),
			ctInfoGrep(`\C`),
			ctInfoGrep(`\Z`),
			ctInfoGrep(`\xZ`),
			ctInfoGrep(`\p{Foo}`),
			ctInfoGrep(`[a-\d]`),
			ctInfoGrep(`(?i`),
			ctInfoGrep(`(?z)`),
			ctInfoGrep(`(?=a)`),
			ctInfoGrep(`(?<=a)`),
			ctInfoGrep(`(?!a)`),
			ctInfoGrep(strings.Repeat("(", 1001) + "a" + strings.Repeat(")", 1001)),
			ctInfoGrep(`((a{100}){100}){100}`),
			ctInfoGrep("a{1000}b{1000}(?:" + strings.Repeat("x", 3356) + "){1000}"),
		}},
		"logs-window": {OS: "darwin", Requests: []ctInfoRequest{
			ctInfoReq(MethodLogs, `{"last_ms":90000000}`),
			ctInfoReq(MethodLogs, `{"last_ms":86400001}`),
			ctInfoReq(MethodLogs, `{"last_ms":1,"grep":"("}`),
		}},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) { ctInfoRun(t, "daemon-procinfo-host", name, in) })
	}
}
