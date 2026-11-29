package daemoninventory

import (
	"encoding/json"
	"testing"
)

func ctInvReq(method, params string) ctInvRequest {
	r := ctInvRequest{Method: method}
	if params != "" {
		r.Params = json.RawMessage(params)
	}
	return r
}

// TestContractDaemonInventoryCases records toolchain.current's and
// snapshot.list's parameter checks, the list over stored rows and a failing
// store, and the toolchain deadline.
func TestContractDaemonInventoryCases(t *testing.T) {
	rows := []ctInvRow{
		{ID: "snap-20261128T100000Z-0001", MachineUUID: "M-1", TakenAt: "2026-11-28T10:00:00Z", Kind: "live", SpectraVer: "v1.2.3", AppCount: 12},
		{ID: "base-1", MachineUUID: "M-1", TakenAt: "2026-11-27T09:30:15.5-06:00", Kind: "baseline", Tag: "release <1>", Name: "clean install & go", SpectraVer: "v1.2.3", AppCount: 80},
		{ID: "snap-20261126T080000Z-0002", MachineUUID: "M-2", TakenAt: "2026-11-26T08:00:00Z", Kind: "live"},
	}
	cases := map[string]ctInvInput{
		"toolchain-params": {Requests: []ctInvRequest{
			ctInvReq(MethodToolchain, `[1]`),
			ctInvReq(MethodToolchain, `"x"`),
			ctInvReq(MethodToolchain, `5`),
			ctInvReq(MethodToolchain, `true`),
		}},
		"toolchain-timeout": {TimeoutMS: 30, Toolchain: "block", Requests: []ctInvRequest{ctInvReq(MethodToolchain, ``)}},
		"list-params": {Rows: rows, Requests: []ctInvRequest{
			ctInvReq(MethodSnapshotList, `"x"`),
			ctInvReq(MethodSnapshotList, `[1]`),
			ctInvReq(MethodSnapshotList, `{"kind":"weird"}`),
			ctInvReq(MethodSnapshotList, `{"kind":"LIVE"}`),
			ctInvReq(MethodSnapshotList, `{"kind":5}`),
			ctInvReq(MethodSnapshotList, `{"kind":null}`),
		}},
		"list-rows": {Rows: rows, Requests: []ctInvRequest{
			ctInvReq(MethodSnapshotList, ``),
			ctInvReq(MethodSnapshotList, `null`),
			ctInvReq(MethodSnapshotList, `{}`),
			ctInvReq(MethodSnapshotList, `{"kind":"live"}`),
			ctInvReq(MethodSnapshotList, `{"kind":"baseline"}`),
			ctInvReq(MethodSnapshotList, `{"Kind":"live","other":1}`),
		}},
		"list-empty":   {Requests: []ctInvRequest{ctInvReq(MethodSnapshotList, ``), ctInvReq(MethodSnapshotList, `{"kind":"baseline"}`)}},
		"list-failure": {StoreError: "database is locked", Requests: []ctInvRequest{ctInvReq(MethodSnapshotList, ``)}},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) { ctInvRun(t, name, in) })
	}
}
