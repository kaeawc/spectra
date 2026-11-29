package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/helper"
	"github.com/kaeawc/spectra/internal/helperclient"
)

// The helper-client cases (network firewall, network capture start|stop,
// startup --scope system) answer each helperclient call from a script and
// log the method and parameters it was asked with, in order, to helper.json.
// The fake builds the parameters and decodes the raw result exactly as
// internal/helperclient does; the wire under it is covered by the cross-wire
// test. crates/host's RecordedHelper replays helper.json the same way and the
// Rust replay checks the requests match.

// ctHelperError is a scripted failure: "unavailable" (no helper), "rpc" (a
// JSON-RPC error) or "other" (any other error, Message its text).
type ctHelperError struct {
	Kind    string `json:"kind"`
	Code    int    `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// ctHelperExchange is one call and its answer: Result is the raw result JSON
// ("" for a response without one).
type ctHelperExchange struct {
	Method string         `json:"method"`
	Params any            `json:"params"`
	Result string         `json:"result,omitempty"`
	Error  *ctHelperError `json:"error,omitempty"`
}

// ctHelperClient answers calls from its script in order.
type ctHelperClient struct {
	script []ctHelperExchange
	log    []ctHelperExchange
}

// ctHelperOK answers with result marshalled as the helper would.
func ctHelperOK(t *testing.T, result any) ctHelperExchange {
	t.Helper()
	b, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	return ctHelperExchange{Result: string(b)}
}

// ctHelperRaw answers with raw result JSON, verbatim.
func ctHelperRaw(raw string) ctHelperExchange { return ctHelperExchange{Result: raw} }

func ctHelperFail(kind string, code int, msg string) ctHelperExchange {
	return ctHelperExchange{Error: &ctHelperError{Kind: kind, Code: code, Message: msg}}
}

var (
	ctHelperUnavailable = ctHelperFail("unavailable", 0, "")
	ctHelperRateLimited = ctHelperFail("rpc", -32001, "rate limited: try again later")
	ctHelperNoMethod    = ctHelperFail("rpc", -32601, "method not found")
)

func (h *ctHelperClient) call(method string, params any) (json.RawMessage, error) {
	if len(h.script) == 0 {
		return nil, fmt.Errorf("contract helper: no answer left for %s", method)
	}
	ex := h.script[0]
	h.script = h.script[1:]
	ex.Method, ex.Params = method, params
	h.log = append(h.log, ex)
	if e := ex.Error; e != nil {
		switch e.Kind {
		case "unavailable":
			return nil, helperclient.ErrHelperUnavailable
		case "rpc":
			return nil, &helperclient.RPCError{Code: e.Code, Message: e.Message}
		}
		return nil, errors.New(e.Message)
	}
	if ex.Result == "" {
		return nil, nil
	}
	return json.RawMessage(ex.Result), nil
}

func (h *ctHelperClient) resultMap(method string, params any) (map[string]any, error) {
	raw, err := h.call(method, params)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(raw, &m)
}

func (h *ctHelperClient) FirewallRules() (map[string]any, error) {
	return h.resultMap("helper.firewall.rules", nil)
}

func (h *ctHelperClient) NetCaptureStart(iface string, durationMS, snapLen int, proto, host string, port int) (map[string]any, error) {
	return h.resultMap("helper.net_capture.start", map[string]any{
		"interface":   iface,
		"duration_ms": durationMS,
		"snap_len":    snapLen,
		"proto":       proto,
		"host":        host,
		"port":        port,
	})
}

func (h *ctHelperClient) NetCaptureStop(handle string) (map[string]any, error) {
	return h.resultMap("helper.net_capture.stop", map[string]any{"handle": handle})
}

func (h *ctHelperClient) LaunchdSystemPrepare(label, action string) (helper.LaunchdPrepareResult, error) {
	var res helper.LaunchdPrepareResult
	raw, err := h.call(helper.MethodLaunchdPrepare, map[string]string{"label": label, "action": action})
	if err != nil {
		return res, err
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return res, fmt.Errorf("helperclient: parse prepare result: %w", err)
	}
	return res, nil
}

func (h *ctHelperClient) LaunchdSystemChange(action, token string) (helper.LaunchdChangeResult, error) {
	var res helper.LaunchdChangeResult
	method := helper.MethodLaunchdDisable
	switch action {
	case "disable":
	case "enable":
		method = helper.MethodLaunchdEnable
	default:
		return res, fmt.Errorf("helperclient: unknown launchd action %q", action)
	}
	raw, err := h.call(method, map[string]string{"token": token})
	if err != nil {
		return res, err
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return res, fmt.Errorf("helperclient: parse change result: %w", err)
	}
	return res, nil
}

// save writes (or checks) helper.json: every call made, in order, with the
// answer it got. Unused script entries fail the test.
func (h *ctHelperClient) save(t *testing.T, c contracttest.Case) {
	t.Helper()
	if len(h.script) != 0 {
		t.Fatalf("%s: %d scripted helper answers unused", c.Dir, len(h.script))
	}
	log := h.log
	if log == nil {
		log = []ctHelperExchange{}
	}
	b, err := jsonIndent(log)
	if err != nil {
		t.Fatal(err)
	}
	caseFile(t, c, "helper.json", b)
}
