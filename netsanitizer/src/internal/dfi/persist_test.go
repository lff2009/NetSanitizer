package dfi

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHoldoutSnapshotRoundTrip(t *testing.T) {
	h := NewHoldout(20, 4096)
	h.SetPositiveFloor(8)
	now := time.Now()
	// 正样本在保底未满时全量收进 holdout，负样本走 20% 抽样；
	// 这里用两条正例保证样本数确定，便于断言往返一致。
	h.Observe("host:a", "a", "a.test", map[string]float64{"n:bytes": 1.5, "n:rst_ratio": 0.2}, 1, "url", now)
	h.Observe("host:b", "b", "b.test", map[string]float64{"n:bytes": 0.3}, 1, "url", now)

	snaps := h.Snapshot()
	if len(snaps) != 2 {
		t.Fatalf("snapshot len = %d, want 2", len(snaps))
	}

	h2 := NewHoldout(20, 4096)
	h2.SetPositiveFloor(8)
	if n := h2.Restore(snaps); n != 2 {
		t.Fatalf("restore n = %d, want 2", n)
	}
	if h2.PositiveFloorActive() != h.PositiveFloorActive() {
		t.Fatalf("positive floor state mismatch")
	}
	m1 := h.Evaluate(PriorModel(), 0.85)
	m2 := h2.Evaluate(PriorModel(), 0.85)
	if m1.Samples != m2.Samples || m1.Positives != m2.Positives {
		t.Fatalf("restored samples %d/%d want %d/%d", m2.Samples, m2.Positives, m1.Samples, m1.Positives)
	}
}

func TestThresholdStateFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "threshold.json")
	st := ThresholdState{Threshold: 0.263, ModelThreshold: 0.263, Tuned: 1, TunedAt: time.Now()}
	if err := SaveSnapshot(path, st); err != nil {
		t.Fatalf("save: %v", err)
	}
	var got ThresholdState
	if err := LoadSnapshot(path, &got); err != nil {
		t.Fatalf("load: %v", err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if got.Threshold != 0.263 || got.ModelThreshold != 0.263 {
		t.Fatalf("got %+v", got)
	}

	if err := SaveSnapshot(path, ThresholdState{Threshold: 1.5}); err != nil {
		t.Fatalf("save bad: %v", err)
	}
	var bad ThresholdState
	if err := LoadSnapshot(path, &bad); err != nil {
		t.Fatalf("load bad: %v", err)
	}
	if err := bad.Validate(); err == nil {
		t.Fatalf("1.5 should be rejected")
	}
	_ = os.Remove(path)
}
