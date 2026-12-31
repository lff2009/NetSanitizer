package media

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeEvidence(t *testing.T, path string, evs ...Evidence) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, e := range evs {
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStoreScopeLookup(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "verdicts.jsonl")
	now := time.Now()
	writeEvidence(t, p,
		Evidence{Host: "cdn.example.com", URL: "https://cdn.example.com/ad/break1.m3u8",
			Kind: "hls", Verdict: "ad", Score: 100, Confidence: 100, CapturedAt: now},
	)
	s := NewStore(p, time.Minute)
	if err := s.Load(now); err != nil {
		t.Fatal(err)
	}
	if ev, ok := s.Lookup("cdn.example.com", "", "/ad/break2.m3u8"); !ok || ev.Verdict != "ad" {
		t.Fatalf("scope lookup = %+v ok=%v", ev, ok)
	}
	if _, ok := s.Lookup("cdn.example.com", "", "/video/tos/seg1.mp4"); ok {
		t.Fatalf("different path must not inherit ad evidence")
	}
}

func TestStoreHighConfAdNotOverwritten(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "verdicts.jsonl")
	now := time.Now()
	writeEvidence(t, p,
		Evidence{Host: "cdn.example.com", URL: "https://cdn.example.com/ad/x.m3u8",
			Kind: "hls", Verdict: "ad", Score: 95, Confidence: 95, CapturedAt: now},
		Evidence{Host: "cdn.example.com", URL: "https://cdn.example.com/ad/x.m3u8",
			Kind: "hls", Verdict: "pass", Score: 0, CapturedAt: now},
	)
	s := NewStore(p, time.Minute)
	if err := s.Load(now); err != nil {
		t.Fatal(err)
	}
	if ev, ok := s.Lookup("cdn.example.com", "", "/ad/x.m3u8"); !ok || ev.Verdict != "ad" {
		t.Fatalf("high-confidence ad evidence was overwritten: %+v ok=%v", ev, ok)
	}
}

func TestStoreTruncateClearsScope(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "verdicts.jsonl")
	now := time.Now()
	writeEvidence(t, p, Evidence{Host: "cdn.example.com", URL: "https://cdn.example.com/ad/a.m3u8",
		Kind: "hls", Verdict: "ad", Score: 90, Confidence: 90, CapturedAt: now})
	s := NewStore(p, time.Minute)
	if err := s.Load(now); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Lookup("cdn.example.com", "", "/ad/b.m3u8"); !ok {
		t.Fatalf("scope evidence missing before truncate")
	}
	// 用更短的文件模拟轮转/截断：旧路径证据必须一起清掉。
	writeEvidence(t, p, Evidence{Host: "other.example.com", URL: "https://other.example.com/x.mp4",
		Kind: "mp4-header", Verdict: "pass", CapturedAt: now})
	if err := s.Load(now); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Lookup("cdn.example.com", "", "/ad/b.m3u8"); ok {
		t.Fatalf("stale scope evidence survived truncation")
	}
}

func TestStoreExpiry(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "verdicts.jsonl")
	now := time.Now()
	writeEvidence(t, p, Evidence{Host: "cdn.example.com", URL: "https://cdn.example.com/ad/a.m3u8",
		Kind: "hls", Verdict: "ad", Score: 90, CapturedAt: now.Add(-10 * time.Minute)})
	s := NewStore(p, 5*time.Minute)
	if err := s.Load(now); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Lookup("cdn.example.com", "", "/ad/a.m3u8"); ok {
		t.Fatalf("expired evidence still matched")
	}
}
