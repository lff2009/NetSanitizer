package rules

import (
	"path/filepath"
	"testing"
)

func TestSnapshotRoundTripWildRegexp(t *testing.T) {
	rs := New()
	rs.AddLine(`/adframe\d+/`)
	rs.Finalize()

	path := filepath.Join(t.TempDir(), "rules.bin")
	if err := rs.Save(path); err != nil {
		t.Fatalf("save: %v", err)
	}

	loaded := New()
	if err := loaded.LoadSnapshot(path); err != nil {
		t.Fatalf("load: %v", err)
	}
	blocked, rule := loaded.Match("example.com", "https://example.com/adframe42.js")
	if !blocked {
		t.Fatalf("wildcard rule lost after snapshot round trip: %q", rule)
	}
}
