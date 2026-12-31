package stats

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSyncAndWindow(t *testing.T) {
	dir := t.TempDir()
	s := New(filepath.Join(dir, "stats.json"), filepath.Join(dir, "days"), 30)

	// 首次同步建立基线，不产生计数
	if err := s.Sync(Counters{Block: 10, SNIBlock: 2}); err != nil {
		t.Fatal(err)
	}
	s.Hit("ads.example.com", "||ads.example.com^")
	s.Hit("ads.example.com", "||ads.example.com^")
	s.Hit("t.example.com", "rule-b")

	if err := s.Sync(Counters{Block: 15, SNIBlock: 5, BlockedURLs: 3, TotalURLs: 100}); err != nil {
		t.Fatal(err)
	}

	w := s.Window(7)
	if w.Block != 5 || w.SNIBlock != 3 {
		t.Fatalf("block/sni delta = %d/%d, want 5/3", w.Block, w.SNIBlock)
	}
	if w.TotalURLs != 100 {
		t.Fatalf("total urls = %d, want 100", w.TotalURLs)
	}
	if len(w.TopHosts) != 2 || w.TopHosts[0].Name != "ads.example.com" || w.TopHosts[0].Count != 2 {
		t.Fatalf("top hosts = %+v", w.TopHosts)
	}
	if len(w.TopRules) != 2 {
		t.Fatalf("top rules = %+v", w.TopRules)
	}
}

func TestReloadKeepsDays(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "stats.json")
	s := New(path, filepath.Join(dir, "days"), 30)
	_ = s.Sync(Counters{})
	_ = s.Sync(Counters{Block: 7, TotalURLs: 70})
	s.Hit("a.example.com", "r")
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}

	s2 := New(path, filepath.Join(dir, "days"), 30)
	w := s2.Window(7)
	if w.Block != 7 || w.TotalURLs != 70 {
		t.Fatalf("reloaded window = %+v", w)
	}
	if len(w.TopHosts) != 1 || w.TopHosts[0].Count != 1 {
		t.Fatalf("reloaded hosts = %+v", w.TopHosts)
	}
}

func TestRetainFileHotReload(t *testing.T) {
	dir := t.TempDir()
	rp := filepath.Join(dir, "stats_days")
	if err := os.WriteFile(rp, []byte("7\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s := New(filepath.Join(dir, "stats.json"), rp, 30)
	if got := s.Retain(); got != 7 {
		t.Fatalf("retain = %d, want 7", got)
	}

	// 改文件后 mtime 变化，应立即生效
	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(rp, []byte("21\n"), 0644); err != nil {
		t.Fatal(err)
	}
	os.Chtimes(rp, time.Now(), time.Now())
	if got := s.Retain(); got != 21 {
		t.Fatalf("retain = %d, want 21", got)
	}
	if got := s.Window(30).Days; got != 21 {
		t.Fatalf("window days capped = %d, want 21", got)
	}
}

func TestPendingDelta(t *testing.T) {
	dir := t.TempDir()
	s := New(filepath.Join(dir, "stats.json"), "", 30)
	_ = s.Sync(Counters{Block: 5})
	if p := s.Pending(Counters{Block: 5}); p.Block != 0 {
		t.Fatalf("pending after baseline = %d, want 0", p.Block)
	}
	if p := s.Pending(Counters{Block: 9, TotalURLs: 50}); p.Block != 4 || p.TotalURLs != 50 {
		t.Fatalf("pending = %+v", p)
	}
	if err := s.Sync(Counters{Block: 9, TotalURLs: 50}); err != nil {
		t.Fatal(err)
	}
	if p := s.Pending(Counters{Block: 9, TotalURLs: 50}); p.Block != 0 || p.TotalURLs != 0 {
		t.Fatalf("pending after sync = %+v", p)
	}
}

func TestPruneOldDays(t *testing.T) {
	dir := t.TempDir()
	s := New(filepath.Join(dir, "stats.json"), "", 7)
	old := time.Now().AddDate(0, 0, -20).Format(dateLayout)
	s.days[old] = &Day{Block: 99, Hosts: map[string]uint64{}, Rules: map[string]uint64{}}
	_ = s.Sync(Counters{})

	w := s.Window(7)
	if w.Block != 0 {
		t.Fatalf("old day should be pruned, got block=%d", w.Block)
	}
	if _, ok := s.days[old]; ok {
		t.Fatalf("old day still present")
	}
}
