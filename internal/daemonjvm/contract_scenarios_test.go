package daemonjvm

import (
	"encoding/json"
	"testing"
)

func ctJVMCall(method, params string) ctJVMStep {
	s := ctJVMStep{Op: "request", Method: method}
	if params != "" {
		s.Params = json.RawMessage(params)
	}
	return s
}

func ctJVMList1(l ...ctJVMList) ctJVMStep { return ctJVMStep{Op: "list", List: l} }

func ctJVMAdvance(ms int64) ctJVMStep { return ctJVMStep{Op: "advance", MS: ms} }

// TestContractDaemonJVMCases records jvm.list's cache and failures and the
// per-pid reads' parameter checks, deadlines and panics.
func TestContractDaemonJVMCases(t *testing.T) {
	readMethods := []string{MethodExplain, MethodGCStats, MethodHeapHistogram, MethodThreadDump, MethodVMMemory, MethodNMT}
	var readParams []ctJVMStep
	for _, m := range readMethods {
		readParams = append(readParams,
			ctJVMCall(m, ""),
			ctJVMCall(m, `null`),
			ctJVMCall(m, `{}`),
			ctJVMCall(m, `{"pid":0}`),
			ctJVMCall(m, `{"pid":-4}`),
			ctJVMCall(m, `{"pid":"12"}`),
			ctJVMCall(m, `{"pid":1.5}`),
			ctJVMCall(m, `[12]`),
			ctJVMCall(m, `"x"`),
		)
	}
	readParams = append(readParams,
		ctJVMCall(MethodHeapHistogram, `{"pid":12,"suspects":-1}`),
		ctJVMCall(MethodHeapHistogram, `{"pid":12,"suspects":"x"}`),
		ctJVMCall(MethodNMT, `{"pid":12,"mode":"baseline"}`),
		ctJVMCall(MethodNMT, `{"pid":12,"mode":5}`),
		ctJVMCall(MethodExplain, `{"pid":12,"samples":-1}`),
		ctJVMCall(MethodExplain, `{"pid":12,"samples":121}`),
		ctJVMCall(MethodExplain, `{"pid":12,"interval_ms":-1}`),
		ctJVMCall(MethodExplain, `{"pid":12,"interval_ms":600001}`),
		ctJVMCall(MethodExplain, `{"pid":12,"samples":3,"interval_ms":600000}`),
		ctJVMCall(MethodExplain, `{"pid":12,"interval_ms":9223372036854775807}`),
		ctJVMCall(MethodExplain, `{"pid":12,"soft_refs":"yes"}`),
		ctJVMCall(MethodExplain, `{"pid":12,"samples":"3"}`),
		ctJVMCall(MethodExplain, `{"pid":12,"interval_ms":1.5}`),
	)
	cases := map[string]ctJVMInput{
		"list-ttl-and-refresh": {Steps: []ctJVMStep{
			ctJVMList1(ctJVMList{PIDs: []int{1}}, ctJVMList{PIDs: []int{2, 3}}, ctJVMList{PIDs: []int{4}}),
			ctJVMCall(MethodList, ""),
			ctJVMAdvance(4999),
			ctJVMCall(MethodList, ""),
			ctJVMAdvance(1),
			ctJVMCall(MethodList, ""),
			ctJVMCall(MethodList, `{"refresh":true}`),
			ctJVMCall(MethodList, ""),
		}},
		"list-empty-is-an-array": {Steps: []ctJVMStep{
			ctJVMList1(ctJVMList{}),
			ctJVMCall(MethodList, ""),
		}},
		"list-jps-unavailable-is-not-cached": {Steps: []ctJVMStep{
			ctJVMList1(ctJVMList{Unavailable: true}, ctJVMList{PIDs: []int{7}}),
			ctJVMCall(MethodList, ""),
			ctJVMCall(MethodList, ""),
			ctJVMCall(MethodList, ""),
		}},
		"list-timeout": {ListTimeoutMS: 30, Steps: []ctJVMStep{
			ctJVMList1(ctJVMList{PIDs: []int{1}, Block: true}, ctJVMList{PIDs: []int{2}}),
			ctJVMCall(MethodList, ""),
			ctJVMCall(MethodList, ""),
		}},
		"list-panic": {Steps: []ctJVMStep{
			ctJVMList1(ctJVMList{Panic: "boom"}, ctJVMList{PIDs: []int{3}}),
			ctJVMCall(MethodList, ""),
			ctJVMCall(MethodList, ""),
		}},
		"list-params": {Steps: []ctJVMStep{
			ctJVMList1(ctJVMList{PIDs: []int{1}}),
			ctJVMCall(MethodList, `"x"`),
			ctJVMCall(MethodList, `{"refresh":"yes"}`),
			ctJVMCall(MethodList, `{"refresh":1}`),
			ctJVMCall(MethodList, `[true]`),
			ctJVMCall(MethodList, `null`),
			ctJVMCall(MethodList, `{"refresh":null}`),
		}},
		"findings-params": {Snapshot: "two", Steps: []ctJVMStep{
			ctJVMCall(MethodFindings, ""),
			ctJVMCall(MethodFindings, `null`),
			ctJVMCall(MethodFindings, `{}`),
			ctJVMCall(MethodFindings, `{"pid":0}`),
			ctJVMCall(MethodFindings, `{"pid":-1}`),
			ctJVMCall(MethodFindings, `{"pid":"12"}`),
			ctJVMCall(MethodFindings, `{"pid":1.5}`),
			ctJVMCall(MethodFindings, `[12]`),
			ctJVMCall(MethodFindings, `"x"`),
			ctJVMCall(MethodFindings, `{"PID":12}`),
		}},
		"findings-results": {Snapshot: "two", Steps: []ctJVMStep{
			ctJVMCall(MethodFindings, `{"pid":12}`),
			ctJVMCall(MethodFindings, `{"pid":123}`),
			ctJVMCall(MethodFindings, `{"pid":99}`),
		}},
		"findings-warnings": {Snapshot: "warn", Steps: []ctJVMStep{
			ctJVMCall(MethodFindings, `{"pid":12}`),
		}},
		"findings-timeout": {Snapshot: "block", FindingsTimeoutMS: 30, Steps: []ctJVMStep{
			ctJVMCall(MethodFindings, `{"pid":12}`),
		}},
		"findings-panic": {Snapshot: "panic", Steps: []ctJVMStep{
			ctJVMCall(MethodFindings, `{"pid":12}`),
		}},
		"read-params": {Steps: readParams},
		"read-timeout": {ReadTimeoutMS: 30, Tool: "block", Steps: func() []ctJVMStep {
			var s []ctJVMStep
			for _, m := range readMethods {
				s = append(s, ctJVMCall(m, `{"pid":12}`))
			}
			return append(s, ctJVMCall(MethodExplain, `{"pid":12,"samples":3,"interval_ms":10}`))
		}()},
		"read-panic": {Tool: "panic", Steps: func() []ctJVMStep {
			var s []ctJVMStep
			for _, m := range readMethods {
				s = append(s, ctJVMCall(m, `{"pid":12}`))
			}
			return s
		}()},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) { ctJVMRun(t, name, in) })
	}
}
