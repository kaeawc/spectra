package daemoncrash

import (
	"encoding/json"
	"testing"
)

func ctCrashReq(method, params string) ctCrashRequest {
	r := ctCrashRequest{Method: method}
	if params != "" {
		r.Params = json.RawMessage(params)
	}
	return r
}

// TestContractDaemonCrashCases records the crash and symbolicate methods'
// parameter checks, deadlines, cancels of the work and panics, and (with the
// real services on a stated OS) the default reports directory and the macOS
// gate.
func TestContractDaemonCrashCases(t *testing.T) {
	sweeps := []string{MethodList, MethodSignatures, MethodOOM}
	var params []ctCrashRequest
	for _, m := range sweeps {
		params = append(params,
			ctCrashReq(m, `"x"`),
			ctCrashReq(m, `[1]`),
			ctCrashReq(m, `{"dir":"Reports"}`),
			ctCrashReq(m, `{"dir":"./r"}`),
			ctCrashReq(m, `{"dir":"/r","limit":-1}`),
			ctCrashReq(m, `{"limit":"5"}`),
			ctCrashReq(m, `{"limit":1.5}`),
			ctCrashReq(m, `{"dir":5}`),
			ctCrashReq(m, `{"limit":-3}`),
		)
	}
	params = append(params,
		ctCrashReq(MethodInspect, ``),
		ctCrashReq(MethodInspect, `null`),
		ctCrashReq(MethodInspect, `{}`),
		ctCrashReq(MethodInspect, `{"path":""}`),
		ctCrashReq(MethodInspect, `{"path":"MyApp.ips"}`),
		ctCrashReq(MethodInspect, `{"path":"/r/a.ips","source_lines":"yes"}`),
		ctCrashReq(MethodInspect, `{"path":5}`),
		ctCrashReq(MethodInspect, `[1]`),
		ctCrashReq(MethodSymbolicate, ``),
		ctCrashReq(MethodSymbolicate, `{}`),
		ctCrashReq(MethodSymbolicate, `{"load_address":"0x1000","addresses":["0x1010"]}`),
		ctCrashReq(MethodSymbolicate, `{"binary":"App","load_address":"0x1000","addresses":["0x1010"]}`),
		ctCrashReq(MethodSymbolicate, `{"binary":"-o","load_address":"0x1000","addresses":["0x1010"]}`),
		ctCrashReq(MethodSymbolicate, `{"binary":"/App","addresses":["0x1010"]}`),
		ctCrashReq(MethodSymbolicate, `{"binary":"/App","load_address":"zz","addresses":["0x1010"]}`),
		ctCrashReq(MethodSymbolicate, `{"binary":"/App","load_address":"0x","addresses":["0x1010"]}`),
		ctCrashReq(MethodSymbolicate, `{"binary":"/App","load_address":"0x1ffffffffffffffff","addresses":["0x1010"]}`),
		ctCrashReq(MethodSymbolicate, `{"binary":"/App","load_address":"0x1000","arch":"-printHeader","addresses":["0x1010"]}`),
		ctCrashReq(MethodSymbolicate, `{"binary":"/App","load_address":"0x1000","arch":"arm 64","addresses":["0x1010"]}`),
		ctCrashReq(MethodSymbolicate, `{"binary":"/App","load_address":"0x1000"}`),
		ctCrashReq(MethodSymbolicate, `{"binary":"/App","load_address":"0x1000","addresses":[]}`),
		ctCrashReq(MethodSymbolicate, `{"binary":"/App","load_address":"0x1000","addresses":["-fullPath"]}`),
		ctCrashReq(MethodSymbolicate, `{"binary":"/App","load_address":"0x1000","addresses":["0x1010","0xg"]}`),
		ctCrashReq(MethodSymbolicate, `{"binary":"/App","load_address":"0x1000","addresses":"0x1010"}`),
		ctCrashReq(MethodSymbolicate, `{"binary":"/App","load_address":"0x1000","arch":5,"addresses":["0x1010"]}`),
	)
	timeoutCalls := []ctCrashRequest{
		ctCrashReq(MethodList, `{"dir":"/r"}`),
		ctCrashReq(MethodSignatures, `{"dir":"/r"}`),
		ctCrashReq(MethodOOM, `{"dir":"/r"}`),
		ctCrashReq(MethodInspect, `{"path":"/r/a.ips"}`),
		ctCrashReq(MethodSymbolicate, `{"binary":"/App","load_address":"0x1000","addresses":["0x1010"]}`),
	}
	cases := map[string]ctCrashInput{
		"params":              {Requests: params},
		"sweep-timeout":       {TimeoutMS: 30, Work: "block", Requests: timeoutCalls[:3]},
		"sweep-panic":         {Work: "panic", Requests: timeoutCalls[:3]},
		"symbolicate-timeout": {TimeoutMS: 30, Work: "block", Requests: timeoutCalls[4:]},
		"symbolicate-panic":   {Work: "panic", Requests: timeoutCalls[4:]},
		"inspect-failure":     {Requests: timeoutCalls[3:4]},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) { ctCrashRun(t, "daemon-crash", name, in) })
	}
	hostCases := map[string]ctCrashInput{
		"linux-unsupported": {OS: "linux", Requests: []ctCrashRequest{
			ctCrashReq(MethodList, ``),
			ctCrashReq(MethodList, `{}`),
			ctCrashReq(MethodSignatures, `{"limit":3}`),
			ctCrashReq(MethodOOM, ``),
			ctCrashReq(MethodSymbolicate, `{"binary":"/App","load_address":"0x1000","addresses":["0x1010"]}`),
			ctCrashReq(MethodSymbolicate, `{"binary":"/App","load_address":"zz","addresses":["0x1010"]}`),
			ctCrashReq(MethodList, `{"dir":"Reports"}`),
		}},
		"darwin-no-home": {OS: "darwin", NoHome: true, Requests: []ctCrashRequest{
			ctCrashReq(MethodList, ``),
			ctCrashReq(MethodSignatures, `{}`),
			ctCrashReq(MethodOOM, `{"limit":2}`),
		}},
	}
	for name, in := range hostCases {
		t.Run(name, func(t *testing.T) { ctCrashRun(t, "daemon-crash-host", name, in) })
	}
}
