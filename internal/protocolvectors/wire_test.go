package protocolvectors

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	v1 "github.com/kaeawc/spectra-protocol/protocol/v1"

	"github.com/kaeawc/spectra/internal/contracttest"
)

// wireCase is one input the spectra-protocol module decodes with
// encoding/json's rules: keys fold case, the last duplicate wins, a
// struct-typed value must be an object, and a lone surrogate escape reads as
// U+FFFD.
type wireCase struct {
	name string
	// kind picks the module call: request (DecodeRequest), response
	// (DecodeResponse), result (DecodeResult for operation), capabilities
	// (DecodeSpectraCapabilities), or marshal_indent (json.MarshalIndent of the
	// decoded request).
	kind      string
	input     string
	operation string
}

// wireOutcome is what a case prints: the value Go decoded, re-encoded with
// json.Marshal (before any validation, empty when the decode failed), and the
// module's error and code.
type wireOutcome struct {
	Decoded string `json:"decoded,omitempty"`
	Error   string `json:"error,omitempty"`
	Code    string `json:"code,omitempty"`
}

const wireCapabilities = `{"schema":{"name":"spectra.capabilities","version":1},"spectra_version":"1.2.3","os":"darwin","arch":"arm64","interfaces":[` +
	`{"name":"capabilities","argv":["spectra","capabilities","--json"],"output":"json","result_schema":%s},` +
	`{"name":"inspect","argv":["spectra","--json"],"output":"json","result_schema":{"name":"spectra.inspect","version":1}},` +
	`{"name":"snapshot","argv":["spectra","snapshot","--json"],"output":"json","result_schema":{"name":"spectra.snapshot","version":1}},` +
	`{"name":"version","argv":["spectra","version"],"output":"text"}]}`

func wireCases() []wireCase {
	caps := func(schema string) string { return strings.Replace(wireCapabilities, "%s", schema, 1) }
	return []wireCase{
		// Key case: keys match a field case-insensitively.
		{name: "request-key-case", kind: "request", input: `{"protocol_version":"1","request_id":"a","OPERATION":"inspect","PARAMS":{}}`},
		{name: "request-key-case-v1", kind: "request", input: `{"Protocol_Version":"v1","REQUEST_ID":"a","OPERATION":"inspect","Timeout_MS":5,"PARAMS":{"app_paths":[]}}`},
		{name: "result-key-case", kind: "result", operation: "inspect", input: `{"PROTOCOL_VERSION":"v1","Request_ID":"a","RESULT":{"SCHEMA":{"NAME":"spectra.inspect","Version":1},"Spectra_Version":"1.2.3","DATA":{"k":1}}}`},
		{name: "response-key-case-error", kind: "response", input: `{"protocol_version":"v1","request_id":"a","ERROR":{"CODE":"internal","Message":"boom"}}`},
		// Duplicate keys: the last one wins, also when they differ in case.
		{name: "request-duplicate-request-id", kind: "request", input: `{"protocol_version":"v1","request_id":"a","request_id":"b","operation":"inspect"}`},
		{name: "request-duplicate-request-id-case", kind: "request", input: `{"protocol_version":"v1","request_id":"a","REQUEST_ID":"b","operation":"inspect"}`},
		{name: "request-duplicate-request-id-null", kind: "request", input: `{"protocol_version":"v1","request_id":"a","request_id":null,"operation":"inspect"}`},
		{name: "request-duplicate-params", kind: "request", input: `{"protocol_version":"v1","request_id":"a","operation":"inspect","params":{"a":1},"params":{"b":2}}`},
		{name: "request-duplicate-params-null", kind: "request", input: `{"protocol_version":"v1","request_id":"a","operation":"inspect","params":{"a":1},"params":null}`},
		{name: "response-duplicate-error", kind: "response", input: `{"protocol_version":"v1","request_id":"a","error":{"code":"internal","message":"m"},"error":{"message":"n"}}`},
		{name: "response-duplicate-error-null", kind: "response", input: `{"protocol_version":"v1","request_id":"a","result":{"ok":true},"error":{"code":"internal","message":"m"},"error":null}`},
		// Arrays where Go wants an object.
		{name: "request-params-array", kind: "request", input: `{"protocol_version":"v1","request_id":"a","operation":"inspect","params":[1]}`},
		{name: "request-params-string", kind: "request", input: `{"protocol_version":"v1","request_id":"a","operation":"inspect","params":"x"}`},
		{name: "response-error-array", kind: "response", input: `{"protocol_version":"v1","request_id":"a","error":[]}`},
		{name: "response-error-array-fields", kind: "response", input: `{"protocol_version":"v1","request_id":"a","error":["internal","m"]}`},
		{name: "request-array", kind: "request", input: `["v1","a","inspect"]`},
		{name: "result-schema-array", kind: "result", operation: "inspect", input: `{"protocol_version":"v1","request_id":"a","result":{"schema":["spectra.inspect",1],"spectra_version":"x","data":{}}}`},
		{name: "capabilities-schema-array", kind: "capabilities", input: caps(`["spectra.capabilities",1]`)},
		{name: "capabilities-schema-ok", kind: "capabilities", input: caps(`{"name":"spectra.capabilities","version":1}`)},
		// Lone surrogate escapes read as U+FFFD.
		{name: "request-params-lone-surrogate-key", kind: "request", input: `{"protocol_version":"v1","request_id":"a","operation":"inspect","params":{"\ud800":1}}`},
		{name: "request-id-lone-surrogate", kind: "request", input: `{"protocol_version":"v1","request_id":"a\ud800","operation":"inspect"}`},
		{name: "response-message-lone-surrogate", kind: "response", input: `{"protocol_version":"v1","request_id":"a","error":{"code":"internal","message":"bad \udc00 and 😀"}}`},
		{name: "request-key-lone-surrogate", kind: "request", input: `{"protocol_version":"v1","request_id":"a","operation":"inspect","\ud800":1}`},
		// MarshalIndent re-indents a raw value.
		{name: "marshal-indent-raw-params", kind: "marshal_indent", input: `{"protocol_version":"v1","request_id":"a","operation":"inspect","params":{"app_paths":["/A.app", "<b>"], "nested":{"x":[1, 2], "e":{}, "a":[]}}}`},
	}
}

func codeOf(err error) string {
	var coded *v1.CodedError
	if errors.As(err, &coded) {
		return string(coded.Code)
	}
	return ""
}

func wireRun(t *testing.T, wc wireCase) ([]byte, int) {
	t.Helper()
	line := []byte(wc.input)
	if wc.kind == "marshal_indent" {
		req, err := v1.DecodeRequest(line)
		if err != nil {
			t.Fatalf("%s: %v", wc.name, err)
		}
		out, err := json.MarshalIndent(req, "", "  ")
		if err != nil {
			t.Fatalf("%s: %v", wc.name, err)
		}
		return append(out, '\n'), 0
	}
	var out wireOutcome
	var err error
	decoded := func(v any, uerr error) {
		if uerr != nil {
			return
		}
		b, merr := json.Marshal(v)
		if merr != nil {
			t.Fatalf("%s: %v", wc.name, merr)
		}
		out.Decoded = string(b)
	}
	switch wc.kind {
	case "request":
		var req v1.Request
		decoded(&req, json.Unmarshal(line, &req))
		_, err = v1.DecodeRequest(line)
		if err != nil {
			out.Code = string(v1.RequestErrorCode(err))
		}
	case "response":
		var resp v1.Response
		decoded(&resp, json.Unmarshal(line, &resp))
		_, err = v1.DecodeResponse(line)
	case "result":
		var resp v1.Response
		if uerr := json.Unmarshal(line, &resp); uerr != nil {
			t.Fatalf("%s: %v", wc.name, uerr)
		}
		var res v1.DiagnosticResult
		res, err = v1.DecodeResult(resp, v1.Operation(wc.operation))
		if err == nil {
			decoded(&res, nil)
		}
		out.Code = codeOf(err)
	case "capabilities":
		var caps v1.SpectraCapabilities
		caps, err = v1.DecodeSpectraCapabilities(line)
		if err == nil {
			decoded(&caps, nil)
		}
		out.Code = codeOf(err)
	default:
		t.Fatalf("%s: unknown kind %q", wc.name, wc.kind)
	}
	exit := 0
	if err != nil {
		out.Error = err.Error()
		exit = 1
	}
	b, merr := json.MarshalIndent(out, "", "  ")
	if merr != nil {
		t.Fatal(merr)
	}
	return append(b, '\n'), exit
}

// TestContractProtocolWireCases records how spectra-protocol (the module
// version in go.mod) decodes wire structs with encoding/json's rules (#821).
// The vendored conformance fixtures stay as the module ships them. Replayed by
// crates/protocol/tests/wire_cases.rs.
func TestContractProtocolWireCases(t *testing.T) {
	for _, wc := range wireCases() {
		c := contracttest.New(t, "protocol-wire", wc.name)
		input := map[string]any{"kind": wc.kind, "input": wc.input}
		if wc.operation != "" {
			input["operation"] = wc.operation
		}
		c.Input(t, input)
		stdout, exit := wireRun(t, wc)
		c.Expect(t, stdout, exit)
	}
}
