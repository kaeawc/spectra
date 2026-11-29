package hostwatch

import (
	"os"
	"testing"
	"time"
)

// TestMain pins the local zone for the whole package before any test (and any
// goroutine a test starts, such as a spawn notification) reads the clock, so
// the contract cases record the same bytes in every time zone. Setting it per
// test would race with those goroutines.
func TestMain(m *testing.M) {
	time.Local = time.FixedZone("TEST", -21600)
	os.Exit(m.Run())
}
