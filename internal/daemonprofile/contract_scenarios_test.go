package daemonprofile

import (
	"encoding/json"
	"testing"
)

func ctProfReqs(method string, params ...string) []ctProfRequest {
	var out []ctProfRequest
	for _, p := range params {
		r := ctProfRequest{Method: method}
		if p != "" {
			r.Params = json.RawMessage(p)
		}
		out = append(out, r)
	}
	return out
}

func ctProfCat(parts ...[]ctProfRequest) []ctProfRequest {
	var out []ctProfRequest
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// TestContractDaemonProfileCases records profile.start's parameter checks,
// the unsupported answer off macOS, and the answers for jobs that do not
// exist.
func TestContractDaemonProfileCases(t *testing.T) {
	cases := map[string]ctProfInput{
		"start-params": {OS: "darwin", Requests: ctProfReqs(MethodStart,
			``, `null`, `{}`, `[1]`, `"x"`, `5`,
			`{"kind":"hang","pid":1}`,
			`{"kind":"sample","pid":"1"}`,
			`{"kind":5}`,
			`{"kind":"sample"}`,
			`{"kind":"sample","pid":-1}`,
			`{"kind":"sample","pid":1,"input":"/r.txt"}`,
			`{"kind":"sample","pid":1,"out":"/g.svg"}`,
			`{"kind":"sample","pid":1,"duration_ms":1500}`,
			`{"kind":"sample","pid":1,"duration_ms":61000}`,
			`{"kind":"sample","pid":1,"duration_ms":-1000}`,
			`{"kind":"sample","pid":1,"duration_ms":288230376151711744}`,
			`{"kind":"sample","pid":1,"interval_ms":5000}`,
			`{"kind":"sample","pid":1,"interval_ms":-1}`,
			`{"kind":"sample","pid":1,"duration_ms":"x"}`,
			`{"kind":"spindump"}`,
			`{"kind":"spindump","pid":1,"input":"/r.txt"}`,
			`{"kind":"spindump","input":"r.txt"}`,
			`{"kind":"spindump","input":"/r.txt","duration_ms":1000}`,
			`{"kind":"spindump","pid":1,"out":"/raw.txt"}`,
			`{"kind":"spindump","pid":1,"interval_ms":10}`,
			`{"kind":"flamegraph","pid":1}`,
			`{"kind":"flamegraph","pid":1,"out":"g.svg"}`,
			`{"kind":"flamegraph","input":"s.txt","out":"/g.svg"}`,
			`{"kind":"flamegraph","pid":1,"out":"/g.svg","interval_ms":10}`,
			`{"kind":"flamegraph","out":"/g.svg"}`,
		)},
		"unsupported": {OS: "linux", Requests: ctProfCat(
			ctProfReqs(MethodStart,
				`{"kind":"sample","pid":1}`,
				`{"kind":"spindump","pid":1}`,
				`{"kind":"spindump","input":"/r.txt"}`,
				`{"kind":"flamegraph","pid":1,"out":"/g.svg"}`,
				`{"kind":"flamegraph","input":"/s.txt","out":"/g.svg"}`,
				`{"kind":"sample"}`,
			),
			ctProfReqs(MethodList, ``),
		)},
		"unknown-jobs": {OS: "darwin", Requests: ctProfCat(
			ctProfReqs(MethodStatus, ``, `{}`, `{"id":""}`, `{"id":"nope"}`, `{"id":7}`, `"x"`, `[1]`),
			ctProfReqs(MethodResult, ``, `{"id":"nope"}`, `{"id":7}`),
			ctProfReqs(MethodCancel, ``, `{"id":"nope"}`, `{"id":7}`),
		)},
		"list-empty": {OS: "darwin", Requests: ctProfCat(
			ctProfReqs(MethodList, ``, `null`, `{}`, `{"x":1}`),
		)},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) { ctProfRun(t, name, in) })
	}
}
