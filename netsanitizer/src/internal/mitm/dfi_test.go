package mitm

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/config"
)

func TestDFIBlocklistSuffixAndExpiry(t *testing.T) {
	b := newDFIBlocklist()
	b.replace(dfiBlockFile{
		Ready: true,
		Mode:  "block",
		Entries: []dfiBlockEntry{
			{Host: "Ads.Example.COM.", Class: "ad-tracker", ExpiresAt: time.Now().Add(time.Minute)},
			{Host: "expired.example.com", ExpiresAt: time.Now().Add(-time.Minute)},
		},
	})
	if _, ok := b.lookup("cdn.ads.example.com", 443, "tcp"); !ok {
		t.Fatalf("suffix lookup failed")
	}
	if _, ok := b.lookup("ads.example.com.evil.test", 443, "tcp"); ok {
		t.Fatalf("suffix must not match embedded host")
	}
	if _, ok := b.lookup("expired.example.com", 443, "tcp"); ok {
		t.Fatalf("expired entry must be ignored")
	}
	n, ready, mode, _ := b.stats()
	if n != 1 || !ready || mode != "block" {
		t.Fatalf("stats n=%d ready=%v mode=%s", n, ready, mode)
	}
}

func TestDFIBlocklistPortScoped(t *testing.T) {
	b := newDFIBlocklist()
	b.replace(dfiBlockFile{
		Ready: true,
		Mode:  "block",
		Entries: []dfiBlockEntry{
			{Host: "v18-reading-videocdn302.qznovelvod.com", Port: 22443, Proto: "tcp", Class: "video-ad-assoc", ExpiresAt: time.Now().Add(time.Minute)},
		},
	})
	if _, ok := b.lookup("v18-reading-videocdn302.qznovelvod.com", 22443, "tcp"); !ok {
		t.Fatalf("same-port lookup failed")
	}
	if _, ok := b.lookup("v18-reading-videocdn302.qznovelvod.com", 443, "tcp"); ok {
		t.Fatalf("port-scoped entry must not block 443")
	}
}

func TestDFIBlocklistEmptyDoesNotBlock(t *testing.T) {
	b := newDFIBlocklist()
	if _, ok := b.lookup("example.com", 443, "tcp"); ok {
		t.Fatalf("empty blocklist must not block")
	}
}

func TestGenerateDFICandidatesWritesEmptySnapshot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "candidates.json")
	old := dfiCandidateFile{Mode: "association", Total: 1, Entries: []dfiCandidateEntry{{Host: "stale.example.com", Rule: "||stale.example.com^"}}}
	b, _ := json.Marshal(old)
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Minute)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "latest.json"), []byte(`{"generated_at":"2026-12-22T00:00:00+08:00","associations":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: &config.Runtime{EngineInstance: 0}}
	s.generateDFICandidates(path)
	gotBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got dfiCandidateFile
	if err := json.Unmarshal(gotBytes, &got); err != nil {
		t.Fatal(err)
	}
	if got.Total != 0 || len(got.Entries) != 0 {
		t.Fatalf("stale candidate survived empty snapshot: %+v", got)
	}
}

func TestDFIBlocklistRequiresReadyAndBlockMode(t *testing.T) {
	b := newDFIBlocklist()
	b.replace(dfiBlockFile{
		Ready: true,
		Mode:  "shadow",
		Entries: []dfiBlockEntry{
			{Host: "shadow.example.com", Class: "shadow", ExpiresAt: time.Now().Add(time.Minute)},
		},
	})
	if _, ok := b.lookup("shadow.example.com", 443, "tcp"); ok {
		t.Fatalf("shadow mode must not block")
	}
	b.replace(dfiBlockFile{
		Ready: false,
		Mode:  "block",
		Entries: []dfiBlockEntry{
			{Host: "notready.example.com", Class: "notready", ExpiresAt: time.Now().Add(time.Minute)},
		},
	})
	if _, ok := b.lookup("notready.example.com", 443, "tcp"); ok {
		t.Fatalf("not-ready blocklist must not block")
	}
}
