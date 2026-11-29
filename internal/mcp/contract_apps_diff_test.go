package mcp

import (
	"testing"

	"github.com/kaeawc/spectra/internal/contracttest"
)

// snapshot diff compares two stored snapshots, so its cases use the stored-snapshot seed of
// tool-apps-snapshot-store (which Rust replays from seed.json).
func init() {
	ctMCPAddTool("tool-apps-snapshot-diff", ctMCPSpec{
		Requests: ctMCPSession(
			// A baseline against a later live snapshot of the same machine.
			ctMCPCall(1, "snapshot", `{"operation":"diff","id_a":"snap-20261120T090000Z-0001","id_b":"snap-20261122T090000Z-0003"}`),
			// A macOS snapshot against a Linux one: everything differs.
			ctMCPCall(2, "snapshot", `{"operation":"diff","id_a":"snap-20261122T090000Z-0003","id_b":"snap-20261123T090000Z-0006"}`),
			ctMCPCall(3, "snapshot", `{"operation":"diff","id_a":"snap-20261123T090000Z-0006","id_b":"snap-20261120T090000Z-0001"}`),
			// A snapshot against itself: no changes.
			ctMCPCall(4, "snapshot", `{"operation":"diff","id_a":"snap-20261120T090000Z-0001","id_b":"snap-20261120T090000Z-0001"}`),
			ctMCPCall(5, "snapshot", `{"operation":"diff","id_a":"snap-missing","id_b":"snap-20261120T090000Z-0001"}`),
			ctMCPCall(6, "snapshot", `{"operation":"diff","id_a":"snap-20261120T090000Z-0001","id_b":"snap-missing"}`),
			// Stored with no JSON payload, and with a payload that is not a snapshot.
			ctMCPCall(7, "snapshot", `{"operation":"diff","id_a":"snap-20261121T090000Z-0002","id_b":"snap-20261120T090000Z-0001"}`),
			ctMCPCall(8, "snapshot", `{"operation":"diff","id_a":"snap-20261120T090000Z-0001","id_b":"snap-20261123T093000Z-0007"}`),
			ctMCPCall(9, "snapshot", `{"operation":"diff","id_a":"snap-20261120T090000Z-0001"}`),
			ctMCPCall(10, "snapshot", `{"operation":"diff","id_b":"snap-20261120T090000Z-0001"}`),
			ctMCPCall(11, "snapshot", `{"operation":"diff"}`),
		),
		Host: ctAppsStoreHost(),
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, srv *Server) {
			seed := ctAppsSnapshotStore(t)
			ctAppsStoreSeedJSON(t, c, seed)
			ctAppsStoreSetup(func(*testing.T) *ctAppsSnapshotSeed { return seed }, "x")(t, c, cols, srv)
		},
	})
}
