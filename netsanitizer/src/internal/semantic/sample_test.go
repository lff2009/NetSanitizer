package semantic

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestFeaturesDropRequestIDs(t *testing.T) {
	e, err := NewConfigured([]string{"example.com"}, ScoreShadow, 0.85, "", "")
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]interface{}{
		"click_url": "https://example.com/click?id=1796300547240",
		"bvid":      "BV1a6k6zxe8e",
		"hash":      "cd51662e7269fbeeab6811ff7f869ce9a43a1a07",
	}
	feats := e.scorer.FeatureNames(m, "example.com", "$.data.item[7]")
	for _, f := range feats {
		switch f {
		case "v:1796300547240", "v:bv1a6k6zxe8e", "v:cd51662e7269fbeeab6811ff7f869ce9a43a1a07":
			t.Fatalf("request-specific feature leaked: %s", f)
		}
	}
	if len(feats) == 0 {
		t.Fatal("no stable features")
	}
}

func TestRewriteWithoutSampler(t *testing.T) {
	e, err := NewConfigured([]string{"example.com"}, ScoreShadow, 0.85, "", "")
	if err != nil {
		t.Fatal(err)
	}
	res := e.Rewrite("example.com", []byte(`{"data":[{"id":1,"is_ad":true,"title":"广告"}]}`))
	if res.Dropped != 1 {
		t.Fatalf("dropped=%d, want 1", res.Dropped)
	}
	// 即使强规则直接删除，也要留下扫描数/最高分，供概览解释“0 候选”。
	if res.Scanned != 1 || res.MaxScore <= 0 || res.TopPath == "" {
		t.Fatalf("scan metrics missing: scanned=%d max=%.3f path=%q", res.Scanned, res.MaxScore, res.TopPath)
	}
}

func TestSampleLoggerCollectsStrongAndNegative(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "samples.jsonl")
	logger, err := NewSampleLogger(path, 8)
	if err != nil {
		t.Fatal(err)
	}
	if logger == nil {
		t.Fatal("nil logger")
	}

	e, err := NewConfigured([]string{"example.com"}, ScoreShadow, 0.85, "", "")
	if err != nil {
		t.Fatal(err)
	}
	e.SetSampler(logger)
	body := []byte(`{"data":[
		{"id":1,"is_ad":true,"title":"广告"},
		{"id":2,"title":"正常推荐","is_stock":true}
	]}`)
	e.Rewrite("example.com", body)

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var got []Sample
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var s Sample
		if err := json.Unmarshal(sc.Bytes(), &s); err != nil {
			t.Fatal(err)
		}
		got = append(got, s)
	}
	if len(got) < 2 {
		t.Fatalf("samples=%d, want strong + negative", len(got))
	}
	labels := map[int]bool{}
	for _, s := range got {
		labels[s.Label] = true
		if len(s.Features) == 0 {
			t.Fatalf("sample without features: %+v", s)
		}
	}
	if !labels[1] || !labels[0] {
		t.Fatalf("labels=%v, want 1 and 0; samples=%+v", labels, got)
	}
}
