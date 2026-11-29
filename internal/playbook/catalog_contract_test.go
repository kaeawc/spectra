package playbook

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/fsutil"
)

// TestCrosscheckDefaultCatalog records the built-in catalog as the Rust port
// embeds it (crates/rules/src/playbook/catalog.json): the JSON `spectra
// playbook list --json` prints. Rewrite with -contract-update; otherwise a
// file that no longer matches these definitions fails.
func TestCrosscheckDefaultCatalog(t *testing.T) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(MustDefaultCatalog().List()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(filepath.Dir(contracttest.CasesDir(t))), "crates", "rules", "src", "playbook", "catalog.json")
	if *contracttest.Update {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := fsutil.WriteFileAtomic(path, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: %v (write it with -contract-update)", path, err)
	}
	if !bytes.Equal(got, buf.Bytes()) {
		t.Fatalf("%s no longer matches the Go catalog; rewrite it with -contract-update", path)
	}
}
