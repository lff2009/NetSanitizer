package ruleset

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateHostWildRegex(t *testing.T) {
	dir := t.TempDir()
	rules := "||v*-reading-video*.example.com/promotion/\n" +
		"||exact.example.com/ad/\n" +
		"@@||allow.example.com^\n"
	if err := os.WriteFile(filepath.Join(dir, "99-test.txt"), []byte(rules), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := GenerateHostWildRegex(dir); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, HostWildAutogenFile))
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	if !strings.Contains(got, `^https?:\/\/v[a-z0-9_-]*`) {
		t.Fatalf("missing glob regex: %s", got)
	}
	if strings.Contains(got, "allow.example.com") {
		t.Fatalf("exception rule leaked into generated regex: %s", got)
	}
	if strings.Contains(got, "exact.example.com") {
		t.Fatalf("exact host should not enter wildcard file: %s", got)
	}
}
