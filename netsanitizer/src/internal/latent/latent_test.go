package latent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFeatureKeysNormalizesIDsAndDropsQueryValues(t *testing.T) {
	raw := "https://v5-se-sjy-daily-reading-ad.qznovelvod.com/video/tos/123456789/ad.mp4?token=SECRET&adslot=7&x=abcdef"
	features := FeatureKeys(raw, []byte(`<html><script>adsbygoogle</script><iframe></iframe><div data-ad="1"></div></html>`))
	joined := strings.Join(features, "|")
	if strings.Contains(joined, "SECRET") || strings.Contains(joined, "abcdef") {
		t.Fatalf("query values leaked into features: %s", joined)
	}
	if !strings.Contains(joined, "q:adslot") || !strings.Contains(joined, "q:token") {
		t.Fatalf("query keys missing: %s", joined)
	}
	if !strings.Contains(joined, "b:adsbygoogle") || !strings.Contains(joined, "s:<iframe") {
		t.Fatalf("body structure features missing: %s", joined)
	}
	// 数字 ID 应该被归一化为 #，但广告 host 的 "-ad" 结构仍保留。
	if !strings.Contains(joined, "p:ad.mp#") || !strings.Contains(joined, "#") {
		t.Fatalf("path normalization unexpected: %s", joined)
	}
}

func TestHashFeatureSignedAndStable(t *testing.T) {
	i1, s1 := HashFeature("h:example.com", 128, "signed2")
	i2, s2 := HashFeature("h:example.com", 128, "signed2")
	if i1 != i2 || s1 != s2 {
		t.Fatalf("hash not deterministic: (%d,%v) vs (%d,%v)", i1, s1, i2, s2)
	}
	if i1 < 0 || i1 >= 128 {
		t.Fatalf("hash index out of range: %d", i1)
	}
	if s1 != 1 && s1 != -1 {
		t.Fatalf("signed hash must be +1/-1, got %v", s1)
	}
	i3, s3 := HashFeature("h:example.com", 128, "unsigned")
	if i3 < 0 || i3 >= 128 || s3 != 1 {
		t.Fatalf("unsigned hash unexpected: (%d,%v)", i3, s3)
	}
}

func TestStoreReloadsModel(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "latent.model.json")
	m := Model{
		Dim:      64,
		Bias:     0,
		Weights:  make([]float64, 64),
		Version:  "latent-v2",
		HashMode: "signed2",
	}
	if err := writeModel(path, m); err != nil {
		t.Fatal(err)
	}
	s := NewStore(path)
	if !s.Ready() || s.Version() != "latent-v2" || s.Dim() != 64 {
		t.Fatalf("store not ready: ready=%v version=%q dim=%d err=%q", s.Ready(), s.Version(), s.Dim(), s.Error())
	}
	m.Version = "latent-v3"
	if err := writeModel(path, m); err != nil {
		t.Fatal(err)
	}
	s.Reload(true)
	if got := s.Version(); got != "latent-v3" {
		t.Fatalf("reload version = %q, want latent-v3", got)
	}
	if s.Reloads() < 2 {
		t.Fatalf("reloads = %d, want >=2", s.Reloads())
	}
}

func TestStoreMissingModelFallsBackToHeuristic(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "missing.json"))
	if s.Ready() {
		t.Fatal("missing model should not be ready")
	}
	res := s.Score("https://example.com/ads/banner.js", []byte("adsbygoogle vast"))
	if res.Model != "latent-heuristic" {
		t.Fatalf("model = %q, want latent-heuristic", res.Model)
	}
	if res.Score <= 0 {
		t.Fatalf("heuristic score = %v, want >0", res.Score)
	}
}

func TestFilterListIsNotScoredAsAd(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "missing.json"))
	body := []byte("! Title: ADG_emCupid\n! Description: AdGuard rules\n[Adblock Plus 2.0]\n||ads.example.com^\n||track.example.net^")
	res := s.Score("https://gitlab.com/example/adg.txt", body)
	if res.Model != "latent-filter-list" || res.Score != 0 {
		t.Fatalf("filter list result = %+v, want latent-filter-list/0", res)
	}
}

func writeModel(path string, m Model) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
