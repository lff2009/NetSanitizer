package media

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIsAdSlotHost(t *testing.T) {
	for _, h := range []string{
		"v26-reading-ad.qznovelvod.com",
		"p3-ad-sign.byteimg.com",
		"p26-orange-sign.byteimg.com",
	} {
		if !IsAdSlotHost(h) {
			t.Fatalf("%s should be ad slot", h)
		}
	}
	for _, h := range []string{
		"v5-reading-video-a.qznovelvod.com",
		"v95-hzyy-thr-daily-reading-videocdn.qznovelvod.com",
		"ads.example.com",
	} {
		if IsAdSlotHost(h) {
			t.Fatalf("%s should not be ad slot", h)
		}
	}
}

func TestAnalyzeRGB24AndHamming(t *testing.T) {
	const w, h = 16, 9
	rgb := make([]byte, w*h*3)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			i := (y*w + x) * 3
			rgb[i] = byte(x * 12)
			rgb[i+1] = byte(y * 20)
			rgb[i+2] = 40
		}
	}
	f, gray := AnalyzeRGB24(rgb, w, h)
	if len(gray) != w*h {
		t.Fatalf("gray len=%d", len(gray))
	}
	if len(f.Hash) != 16 {
		t.Fatalf("hash=%q", f.Hash)
	}
	if HammingHex(f.Hash, f.Hash) != 0 {
		t.Fatalf("self distance != 0")
	}
	if HammingHex("0000000000000000", "ffffffffffffffff") != 64 {
		t.Fatalf("opposite distance != 64")
	}
	if f.Contrast <= 0 {
		t.Fatalf("contrast=%v", f.Contrast)
	}
}

func TestStoreLookupAndExpiry(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "verdicts.jsonl")
	now := time.Now()
	e := Evidence{Host: "Ads.Example.COM:443", FlowID: "f1", Verdict: "ad", Score: 90, CapturedAt: now}
	if err := WriteAppend(p, e); err != nil {
		t.Fatal(err)
	}
	old := Evidence{Host: "old.example.com", Verdict: "ad", CapturedAt: now.Add(-10 * time.Minute)}
	if err := WriteAppend(p, old); err != nil {
		t.Fatal(err)
	}
	s := NewStore(p, 5*time.Minute)
	if err := s.Load(now); err != nil {
		t.Fatal(err)
	}
	if s.Count() != 1 || s.AdCount() != 1 {
		t.Fatalf("count=%d ad=%d", s.Count(), s.AdCount())
	}
	if ev, ok := s.Lookup("ads.example.com", "f1", ""); !ok || ev.Verdict != "ad" {
		t.Fatalf("lookup flow=%+v ok=%v", ev, ok)
	}
	if ev, ok := s.Lookup("ADS.EXAMPLE.COM", "", ""); !ok || ev.Score != 90 {
		t.Fatalf("lookup host=%+v ok=%v", ev, ok)
	}
	if _, ok := s.Lookup("old.example.com", "", ""); ok {
		t.Fatalf("expired evidence should be dropped")
	}
}

func TestScoreOnlyFingerprintIsAd(t *testing.T) {
	db := NewDB("")
	score, verdict, reasons := ScoreEvidence(10, 4000, 8, .5, 30, db, []string{"0000000000000000"})
	if verdict == "ad" {
		t.Fatalf("generic features must not produce ad verdict: %d %v %v", score, verdict, reasons)
	}
	if score > 50 {
		t.Fatalf("generic score too high: %d", score)
	}
}

func TestDBMatch(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "db.jsonl")
	if err := os.WriteFile(p, []byte(`{"hash":"0123456789abcdef","label":"ad","source":"unit"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	db := NewDB(p)
	if db.Count() != 1 {
		t.Fatalf("count=%d", db.Count())
	}
	if hit, ok := db.Match("0123456789abcdef"); !ok || hit.Label != "ad" {
		t.Fatalf("match=%+v ok=%v", hit, ok)
	}
}

func TestDBMultiFrameRequiresTwoHits(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "db.jsonl")
	line := `{"hashes":["0000000000000000","ffffffffffffffff"],"label":"ad","source":"multi"}` + "\n"
	if err := os.WriteFile(p, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	db := NewDB(p)
	if _, hits := db.MatchFrames([]string{"0000000000000000"}); hits != 1 {
		t.Fatalf("one-frame hits=%d", hits)
	}
	if hit, hits := db.MatchFrames([]string{"0000000000000000", "ffffffffffffffff"}); hits != 2 || hit.Label != "ad" {
		t.Fatalf("two-frame hit=%+v hits=%d", hit, hits)
	}
	score, verdict, reasons := ScoreEvidence(10, 4000, 8, .5, 30, db, []string{"0000000000000000"})
	if verdict != "suspect" || score != 70 {
		t.Fatalf("single-frame should be suspect: %d %s %v", score, verdict, reasons)
	}
	score, verdict, _ = ScoreEvidence(10, 4000, 8, .5, 30, db, []string{"0000000000000000", "ffffffffffffffff"})
	if verdict != "ad" || score != 90 {
		t.Fatalf("two-frame should be ad: %d %s", score, verdict)
	}
}
