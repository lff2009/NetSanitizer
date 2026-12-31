package dfi

import (
	"path/filepath"
	"testing"
	"time"
)

func TestBaselineRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")
	b := Baseline{
		UpdatedAt: time.Now().Truncate(time.Second),
		Threshold: 0.72,
		Samples:   300,
		Positives: 120,
		Precision: 0.91,
		Recall:    0.77,
		F1:        0.835,
		Accuracy:  0.9,
		Mode:      "block",
	}
	if err := SaveBaseline(path, b); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := LoadBaseline(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.Threshold != b.Threshold || got.Samples != b.Samples || got.F1 != b.F1 || got.Mode != b.Mode {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}
	if !got.UpdatedAt.Equal(b.UpdatedAt) {
		t.Fatalf("updated_at mismatch: %v vs %v", got.UpdatedAt, b.UpdatedAt)
	}
}

func TestLoadBaselineMissing(t *testing.T) {
	if _, err := LoadBaseline(filepath.Join(t.TempDir(), "nope.json")); err == nil {
		t.Fatal("expected error for missing baseline")
	}
	if _, err := LoadBaseline(""); err == nil {
		t.Fatal("expected error for empty path")
	}
}

func TestCompareBaselineDrift(t *testing.T) {
	base := Baseline{Samples: 300, Accuracy: 0.90, F1: 0.84, Precision: 0.91}
	cases := []struct {
		name     string
		cur      Metrics
		degraded bool
	}{
		{"stable", Metrics{Samples: 300, Accuracy: 0.89, F1: 0.83}, false},
		{"accuracy drop", Metrics{Samples: 300, Accuracy: 0.85, F1: 0.80}, true},
		{"f1 drop", Metrics{Samples: 300, Accuracy: 0.88, F1: 0.78}, true},
		{"improved", Metrics{Samples: 300, Accuracy: 0.93, F1: 0.88}, false},
		{"too few samples", Metrics{Samples: 40, Accuracy: 0.40, F1: 0.2}, false},
	}
	for _, c := range cases {
		d := CompareBaseline(base, c.cur)
		if d.Degraded != c.degraded {
			t.Fatalf("%s: degraded=%v want %v (delta acc %.3f f1 %.3f)", c.name, d.Degraded, c.degraded, d.AccuracyDelta, d.F1Delta)
		}
	}
}

func TestBaselineFromMetrics(t *testing.T) {
	m := Metrics{Samples: 200, Positives: 80, Precision: 0.9, Recall: 0.7, F1: 0.79, Accuracy: 0.88, Threshold: 0.75}
	b := BaselineFromMetrics(m, "auto")
	if b.Samples != 200 || b.Positives != 80 || b.F1 != 0.79 || b.Mode != "auto" || b.Threshold != 0.75 {
		t.Fatalf("unexpected baseline: %+v", b)
	}
}
