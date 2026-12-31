package semantic

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSamples(t *testing.T, nPos, nNeg int) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "samples.jsonl")
	var b strings.Builder
	for i := 0; i < nPos; i++ {
		// ts 不同 → 哈希分散到两侧，保证留出集正负样本都有。
		b.WriteString(fmt.Sprintf(`{"ts":%d,"host":"www.example.com","path":"$.list[%d]","label":1,"score":0.9,"src":"strong","features":["f:is_ad","k:ad"]}`+"\n", 1700000000+i, i))
	}
	for i := 0; i < nNeg; i++ {
		b.WriteString(fmt.Sprintf(`{"ts":%d,"host":"www.example.com","path":"$.list[%d]","label":0,"score":0.1,"src":"negative","features":["g:video"]}`+"\n", 1700000000+1000+i, i))
	}
	if err := os.WriteFile(path, []byte(b.String()), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestHoldoutMetrics(t *testing.T) {
	e := newTestEngine(t)
	path := writeSamples(t, 120, 120)
	rep, err := e.HoldoutMetrics(path, 0.2)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if !rep.Ready {
		t.Fatalf("expected ready, reason=%s", rep.Reason)
	}
	if rep.Samples != 240 {
		t.Fatalf("samples=%d", rep.Samples)
	}
	if rep.Positives == 0 || rep.Negatives == 0 {
		t.Fatalf("holdout split empty: pos=%d neg=%d", rep.Positives, rep.Negatives)
	}
	if rep.Recall < 0.99 {
		t.Fatalf("strong ad samples should be recalled, got %.2f", rep.Recall)
	}
	if rep.Precision < 0.99 {
		t.Fatalf("negative samples should not be flagged, got %.2f", rep.Precision)
	}
}

func TestHoldoutMetricsInsufficient(t *testing.T) {
	e := newTestEngine(t)
	path := writeSamples(t, 3, 3)
	rep, err := e.HoldoutMetrics(path, 0.2)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	if rep.Ready {
		t.Fatalf("small sample set must not be ready")
	}
	if rep.Reason == "" {
		t.Fatalf("expected reason")
	}
}

func TestLabelSamples(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "samples.jsonl")
	body := `{"ts":1,"host":"www.example.com","path":"$.a[0]","label":-1,"features":["f:is_ad"]}` + "\n" +
		`{"ts":2,"host":"www.example.com","path":"$.b[0]","label":1,"features":["f:is_ad"]}` + "\n" +
		`{"ts":3,"host":"other.com","path":"$.c[0]","label":-1,"features":["f:is_ad"]}` + "\n"
	if err := os.WriteFile(path, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	n, err := LabelSamples(path, "www.example.com", "$.a", 0, 10)
	if err != nil {
		t.Fatalf("label: %v", err)
	}
	if n != 1 {
		t.Fatalf("relabeled=%d", n)
	}
	b, _ := os.ReadFile(path)
	got := string(b)
	if !strings.Contains(got, `"ts":1,"host":"www.example.com","path":"$.a[0]","label":0`) {
		t.Fatalf("target sample not relabeled: %s", got)
	}
	if !strings.Contains(got, `"path":"$.b[0]","label":1`) || !strings.Contains(got, `"host":"other.com"`) {
		t.Fatalf("unrelated samples changed: %s", got)
	}
}
