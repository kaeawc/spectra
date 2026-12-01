package daemonhost

import (
	"encoding/json"
	"testing"
)

func ctHostJSON(s string) ctHostOutcome { return ctHostOutcome{JSON: s} }

func ctHostFail(s string) ctHostOutcome { return ctHostOutcome{Error: s} }

func ctHostCollector(method string, o ...ctHostOutcome) ctHostStep {
	return ctHostStep{Op: "collector", Method: method, Outcomes: o}
}

func ctHostAdvance(ms int64) ctHostStep { return ctHostStep{Op: "advance", MS: ms} }

func ctHostCall(method, params string) ctHostStep {
	s := ctHostStep{Op: "request", Method: method}
	if params != "" {
		s.Params = json.RawMessage(params)
	}
	return s
}

func ctHostSettle(method string) ctHostStep { return ctHostStep{Op: "settle", Method: method} }

func ctHostRelease(gate string) ctHostStep { return ctHostStep{Op: "release", Gate: gate} }

// TestContractDaemonHostCases records the host-facts methods' replies: the
// per-method cache and stale marking, the collection errors, and the report
// methods' parameter checks.
func TestContractDaemonHostCases(t *testing.T) {
	const mem = MethodMemory
	cases := map[string]ctHostInput{
		"ttl-hit-and-expiry": {Steps: []ctHostStep{
			ctHostCollector(mem, ctHostJSON(`{"n":1}`), ctHostJSON(`{"n":2}`), ctHostJSON(`{"n":3}`)),
			ctHostCall(mem, ""),
			ctHostAdvance(1999),
			ctHostCall(mem, ""),
			ctHostAdvance(1),
			ctHostCall(mem, ""),
			ctHostCall(mem, `{"refresh":true}`),
		}},
		"separate-caches": {Steps: []ctHostStep{
			ctHostCollector(MethodThermal, ctHostJSON(`{"verdict":"nominal"}`)),
			ctHostCollector(MethodNetwork, ctHostJSON(`{"interfaces":[]}`)),
			ctHostCollector(mem, ctHostJSON(`{"pressure":"Normal"}`)),
			ctHostCall(MethodThermal, ""),
			ctHostCall(MethodNetwork, ""),
			ctHostCall(mem, ""),
			ctHostCall(MethodThermal, ""),
			ctHostCall(MethodNetwork, ""),
			ctHostCall(mem, ""),
		}},
		"overrun-answers-stale": {AnswerWithinMS: 20, Steps: []ctHostStep{
			ctHostCollector(mem, ctHostJSON(`{"n":1}`), ctHostOutcome{Block: "g", JSON: `{"n":2}`}),
			ctHostCall(mem, ""),
			ctHostAdvance(60000),
			ctHostCall(mem, ""),
			ctHostRelease("g"),
			ctHostSettle(mem),
			ctHostCall(mem, ""),
		}},
		"failure-answers-stale": {Steps: []ctHostStep{
			ctHostCollector(mem, ctHostJSON(`{"n":1}`), ctHostFail("vm_stat: exit 1"), ctHostFail("vm_stat: exit 1")),
			ctHostCall(mem, ""),
			ctHostAdvance(60000),
			ctHostCall(mem, ""),
			ctHostCall(mem, `{"refresh":true}`),
		}},
		"no-reading-yet-errors": {Steps: []ctHostStep{
			ctHostCollector(mem, ctHostFail("boom"), ctHostJSON(`{"n":2}`)),
			ctHostCall(mem, ""),
			ctHostCall(mem, ""),
		}},
		"stale-while-revalidate": {Steps: []ctHostStep{
			ctHostCollector(MethodPower, ctHostJSON(`{"n":1}`), ctHostOutcome{Block: "g", JSON: `{"n":2}`}),
			ctHostCall(MethodPower, ""),
			ctHostAdvance(4999),
			ctHostCall(MethodPower, ""),
			ctHostAdvance(1),
			ctHostCall(MethodPower, ""),
			ctHostCall(MethodPower, ""),
			ctHostRelease("g"),
			ctHostSettle(MethodPower),
			ctHostCall(MethodPower, ""),
		}},
		"stale-refresh-failure-keeps-the-old-value": {Steps: []ctHostStep{
			ctHostCollector(MethodPower, ctHostJSON(`{"n":1}`), ctHostFail("top failed"), ctHostJSON(`{"n":3}`)),
			ctHostCall(MethodPower, ""),
			ctHostAdvance(5000),
			ctHostCall(MethodPower, ""),
			ctHostSettle(MethodPower),
			ctHostCall(MethodPower, ""),
			ctHostSettle(MethodPower),
			ctHostCall(MethodPower, ""),
		}},
		"beyond-the-stale-window-waits": {Steps: []ctHostStep{
			ctHostCollector(MethodPower, ctHostJSON(`{"n":1}`), ctHostJSON(`{"n":2}`)),
			ctHostCall(MethodPower, ""),
			ctHostAdvance(5000 + 120000),
			ctHostCall(MethodPower, ""),
		}},
		"timeout": {TimeoutMS: 50, Steps: []ctHostStep{
			ctHostCollector(mem, ctHostOutcome{Block: "never", JSON: `{"n":1}`}, ctHostJSON(`{"n":2}`)),
			ctHostCall(mem, ""),
			ctHostSettle(mem),
			ctHostCall(mem, ""),
		}},
		"timeout-with-an-older-reading": {TimeoutMS: 50, AnswerWithinMS: 5000, Steps: []ctHostStep{
			ctHostCollector(mem, ctHostJSON(`{"n":1}`), ctHostOutcome{Block: "never", JSON: `{"n":2}`}),
			ctHostCall(mem, ""),
			ctHostAdvance(60000),
			ctHostCall(mem, ""),
		}},
		"panic-is-an-error": {Steps: []ctHostStep{
			ctHostCollector(mem, ctHostOutcome{Panic: "boom"}, ctHostJSON(`"fine"`)),
			ctHostCall(mem, ""),
			ctHostCall(mem, ""),
		}},
		"stale-shapes": {AnswerWithinMS: 20, Steps: []ctHostStep{
			// Keys come out sorted, a payload's own sampled_at stays, markup in
			// the reason is escaped, and a payload that is not an object is
			// answered as it is.
			ctHostCollector(mem,
				ctHostJSON(`{ "z": 1, "a": {"b": [1, 2]}, "sampled_at": "2025-12-31T00:00:00Z" }`),
				ctHostFail("vm_stat <failed> & \"quoted\""),
				ctHostJSON(`7`),
				ctHostFail("no"),
				ctHostJSON(`null`),
				ctHostFail("no"),
				ctHostJSON(`[1,2]`),
				ctHostFail("no"),
			),
			ctHostCall(mem, ""),
			ctHostAdvance(60000),
			ctHostCall(mem, ""),
			ctHostAdvance(60000),
			ctHostCall(mem, ""),
			ctHostCall(mem, `{"refresh":true}`),
			ctHostAdvance(60000),
			ctHostCall(mem, ""),
			ctHostCall(mem, `{"refresh":true}`),
			ctHostAdvance(60000),
			ctHostCall(mem, ""),
			ctHostCall(mem, `{"refresh":true}`),
		}},
		// whatswrong.current: a 15 s TTL, then five minutes in which the last
		// report is answered, marked stale, while a refresh runs; past that a
		// call waits for a fresh one. A failed collection is never cached.
		"whatswrong-ttl-and-stale-window": {Steps: []ctHostStep{
			ctHostCollector(MethodWhatswrong,
				ctHostJSON(`{"causes":[{"severity":"high","title":"Memory pressure is critical","detail":"swap in use: 6000 MB of 8192 MB"}],"daemon_alerts":[{"id":"a1","key":"disk.free","severity":"critical","title":"Data disk nearly full","detail":"","state":"firing","fired_at":"2026-11-28T09:55:00Z"}],"trend":"load 1.00/0.50/0.25; memory pressure normal","signals":{"load":{"memory_pressure":"critical","pressure_level":4,"swap_used_mb":6000,"swap_total_mb":8192},"power":{"on_battery":false,"battery_pct":0,"thermal_pressure":"nominal","thermal_throttled":false,"percent_thermal_throttled":0}}}`),
				ctHostOutcome{Block: "g", JSON: `{"causes":null,"signals":{"load":{"memory_pressure":"normal","pressure_level":1,"swap_used_mb":0,"swap_total_mb":0},"power":{"on_battery":false,"battery_pct":0,"thermal_pressure":"nominal","thermal_throttled":false,"percent_thermal_throttled":0}}}`},
				ctHostFail("whatswrong: probes timed out"),
				ctHostJSON(`{"causes":null,"trend":"load 0.10/0.10/0.10; memory pressure normal","signals":{}}`),
			),
			ctHostCall(MethodWhatswrong, ""),
			ctHostAdvance(14999),
			ctHostCall(MethodWhatswrong, ""),
			ctHostAdvance(1),
			ctHostCall(MethodWhatswrong, ""),
			ctHostRelease("g"),
			ctHostSettle(MethodWhatswrong),
			ctHostCall(MethodWhatswrong, ""),
			ctHostAdvance(15000 + 300000),
			ctHostCall(MethodWhatswrong, ""),
			ctHostCall(MethodWhatswrong, `{"refresh":true}`),
			ctHostCall(MethodWhatswrong, `{"refresh":"yes"}`),
		}},
		"bad-params": {Steps: []ctHostStep{
			ctHostCollector(mem, ctHostJSON(`{"n":1}`), ctHostJSON(`{"n":2}`)),
			ctHostCall(mem, `"bad"`),
			ctHostCall(mem, `5`),
			ctHostCall(mem, `[1]`),
			ctHostCall(mem, `true`),
			ctHostCall(mem, `{"refresh":"yes"}`),
			ctHostCall(mem, `{"refresh":1}`),
			ctHostCall(mem, `{"refresh":[true]}`),
			ctHostCall(mem, `{"Refresh":false,"other":1}`),
			ctHostCall(mem, `{"refresh":null}`),
			ctHostCall(mem, `null`),
		}},
		"report-params-rejected": {Steps: []ctHostStep{
			ctHostCall(MethodLoad, ""),
			ctHostCall(MethodLoad, `null`),
			ctHostCall(MethodLoad, `"x"`),
			ctHostCall(MethodLoad, `[]`),
			ctHostCall(MethodLoad, `{"top":"5"}`),
			ctHostCall(MethodLoad, `{"top":1.5}`),
			ctHostCall(MethodLoad, `{"top":5,"max_load_per_cpu":"x"}`),
			ctHostCall(MethodLoad, `{"top":5,"max_load_per_cpu":true,"min_free_gb":[1]}`),
			ctHostCall(MethodLoad, `{"roots":"x"}`),
			ctHostCall(MethodLoad, `{"roots":{"a":1}}`),
			ctHostCall(MethodLoad, `{"sample_ms":"1s","boot_window_ms":60000}`),
			ctHostCall(MethodLoad, `{"caller_pid":"me"}`),
			ctHostCall(MethodLoad, `{"top":5,"max_load_per_cpu":1.5,"min_free_gb":8,"backoff_free_gb":4,"boot_window_ms":60000,"roots":["work"]}`),
			ctHostCall(MethodLoad, `{"top":5,"max_load_per_cpu":1.5,"min_free_gb":8,"backoff_free_gb":4,"boot_window_ms":60000,"roots":["/ok","a b\"c"]}`),
			ctHostCall(MethodLoad, `{"top":0,"max_load_per_cpu":1.5,"min_free_gb":8,"backoff_free_gb":4,"boot_window_ms":60000}`),
			ctHostCall(MethodLoad, `{"top":5,"max_load_per_cpu":0,"min_free_gb":8,"backoff_free_gb":4,"boot_window_ms":60000}`),
			ctHostCall(MethodLoad, `{"top":5,"max_load_per_cpu":1.5,"min_free_gb":-1,"backoff_free_gb":4,"boot_window_ms":60000}`),
			ctHostCall(MethodLoad, `{"top":5,"max_load_per_cpu":1.5,"min_free_gb":8,"backoff_free_gb":4,"sample_ms":-1,"boot_window_ms":60000}`),
			ctHostCall(MethodLoad, `{"top":5,"max_load_per_cpu":1.5,"min_free_gb":8,"backoff_free_gb":4,"boot_window_ms":0}`),
			ctHostCall(MethodIdle, ""),
			ctHostCall(MethodIdle, `"x"`),
			ctHostCall(MethodIdle, `{"pids":"x"}`),
			ctHostCall(MethodIdle, `{"pids":{"a":1}}`),
			ctHostCall(MethodIdle, `{"roots":5}`),
			ctHostCall(MethodIdle, `{"window_ms":true}`),
			ctHostCall(MethodIdle, `{"max_cpu":[1]}`),
			ctHostCall(MethodIdle, `{"max_cpu":"1","timeout_ms":1.5}`),
			ctHostCall(MethodIdle, `{"min_age_ms":600000,"max_cpu":1,"window_ms":5000,"timeout_ms":60000}`),
			ctHostCall(MethodIdle, `{"roots":["lane"],"min_age_ms":600000,"max_cpu":1,"window_ms":5000,"timeout_ms":60000}`),
			ctHostCall(MethodIdle, `{"pids":[20],"min_age_ms":600000,"max_cpu":1,"window_ms":5000,"timeout_ms":3600000}`),
			ctHostCall(MethodIdle, `{"pids":[20],"min_age_ms":600000,"max_cpu":1,"window_ms":5000,"timeout_ms":300001}`),
			ctHostCall(MethodIdle, `{"pids":[20],"min_age_ms":600000,"max_cpu":1,"window_ms":10,"timeout_ms":60000}`),
			ctHostCall(MethodIdle, `{"pids":[20],"min_age_ms":-1,"max_cpu":1,"window_ms":5000,"timeout_ms":60000}`),
			ctHostCall(MethodIdle, `{"pids":[20],"min_age_ms":600000,"max_cpu":0,"window_ms":5000,"timeout_ms":60000}`),
			ctHostCall(MethodIdle, `{"pids":[20],"min_age_ms":600000,"max_cpu":1,"window_ms":5000,"timeout_ms":5000}`),
			ctHostCall(MethodIdle, `{"pids":[20,0],"min_age_ms":600000,"max_cpu":1,"window_ms":5000,"timeout_ms":60000}`),
			ctHostCall(MethodIdle, `{"pids":[20,-4],"min_age_ms":-1,"max_cpu":1,"window_ms":5000,"timeout_ms":60000}`),
			// Milliseconds past int64 nanoseconds wrap, as time.Duration(v) * time.Millisecond does.
			ctHostCall(MethodIdle, `{"pids":[20],"min_age_ms":600000,"max_cpu":1,"window_ms":5000,"timeout_ms":10000000000000}`),
			ctHostCall(MethodIdle, `{"pids":[20],"min_age_ms":10000000000000,"max_cpu":1,"window_ms":5000,"timeout_ms":60000}`),
			ctHostCall(MethodIdle, `{"pids":[20],"min_age_ms":600000,"max_cpu":1,"window_ms":10000000000000,"timeout_ms":60000}`),
		}},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) { ctHostRun(t, name, in) })
	}
}
