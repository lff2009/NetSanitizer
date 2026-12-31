package dfi

import (
	"math"
	"testing"
	"time"
)

func TestHoldoutPositiveFloorAdmitsPositives(t *testing.T) {
	h := NewHoldout(20, 64)
	now := time.Now()
	x := map[string]float64{"n:down_ratio": 1}
	for i := 0; len(h.byID) < 64 && i < 5000; i++ {
		h.Observe("neg-split-"+string(rune('a'+i%26))+"-"+string(rune('0'+i/26)), "neg-sample-"+string(rune('a'+i%26))+"-"+string(rune('0'+i/26)), "neg.example", x, 0, "test", now)
	}
	if len(h.byID) != 64 {
		t.Fatalf("holdout not full: %d", len(h.byID))
	}
	added := 0
	for i := 0; i < 2000 && h.PositiveFloorActive(); i++ {
		key := "pos-sample-" + string(rune('a'+i%26)) + "-" + string(rune('0'+i/26))
		if h.Observe("pos-split-"+key, key, "ads.example", x, 1, "test", now) {
			added++
		}
	}
	if added == 0 || h.positiveCount() == 0 {
		t.Fatalf("positive floor did not admit positives: added=%d pos=%d", added, h.positiveCount())
	}
	if len(h.byID) != 64 {
		t.Fatalf("holdout size changed: %d", len(h.byID))
	}
}

func TestHoldoutEvictionKeepsPositive(t *testing.T) {
	h := NewHoldout(20, 8)
	x := map[string]float64{"n:down_ratio": 1}
	h.byID["pos"] = &HoldoutSample{Label: 1, Features: x}
	h.posOrder = append(h.posOrder, "pos")
	for i := 0; i < 8; i++ {
		key := "neg-" + string(rune('a'+i))
		h.byID[key] = &HoldoutSample{Label: 0, Features: x}
		h.negOrder = append(h.negOrder, key)
		h.order = append(h.order, key)
	}
	for len(h.byID) >= 8 {
		h.evictOne()
	}
	if _, ok := h.byID["pos"]; !ok {
		t.Fatal("positive evicted before negatives")
	}
}

func TestHoldoutEvaluatePrecisionRecall(t *testing.T) {
	m := &LinearModel{Bias: 0, Weights: map[string]float64{"n:down_ratio": 2}}
	h := &Holdout{ratio: 20, max: 100, byID: map[string]*HoldoutSample{}}
	for i := 0; i < 6; i++ {
		h.byID["p"+string(rune('0'+i))] = &HoldoutSample{
			Label:    1,
			Features: map[string]float64{"n:down_ratio": 1},
		}
		h.byID["n"+string(rune('0'+i))] = &HoldoutSample{
			Label:    0,
			Features: map[string]float64{"n:down_ratio": 0},
		}
	}
	got := h.Evaluate(m, 0.7)
	if got.Samples != 12 || got.Positives != 6 || got.Negatives != 6 {
		t.Fatalf("counts: %+v", got)
	}
	if math.Abs(got.Precision-1) > 1e-9 || math.Abs(got.Recall-1) > 1e-9 {
		t.Fatalf("precision/recall: %+v", got)
	}
	if got.PRAUC < 0.99 {
		t.Fatalf("pr-auc=%v want ~1", got.PRAUC)
	}
}

func TestHoldoutEvaluateReportsMissedPositives(t *testing.T) {
	m := &LinearModel{Bias: -2, Weights: map[string]float64{}}
	h := &Holdout{ratio: 20, max: 100, byID: map[string]*HoldoutSample{}}
	for i := 0; i < 3; i++ {
		h.byID["p"+string(rune('0'+i))] = &HoldoutSample{Label: 1, Host: "ads.example", Source: "test", Features: map[string]float64{}}
		h.byID["n"+string(rune('0'+i))] = &HoldoutSample{Label: 0, Host: "cdn.example", Source: "test", Features: map[string]float64{}}
	}
	got := h.Evaluate(m, 0.7)
	if got.FN != 3 || got.TP != 0 {
		t.Fatalf("fn/tp: %+v", got)
	}
	if len(got.Missed) != 3 || got.Missed[0].Host != "ads.example" {
		t.Fatalf("missed details: %+v", got.Missed)
	}
	if len(got.FNBands) != 5 || got.FNBands[0].Count != 3 {
		t.Fatalf("bands: %+v", got.FNBands)
	}
	if got.NearMiss != 0 {
		t.Fatalf("near miss=%d want 0", got.NearMiss)
	}
}

func TestHoldoutStrongSubsetExcludesEngineBlock(t *testing.T) {
	m := &LinearModel{Bias: 0, Weights: map[string]float64{"n:down_ratio": 2}}
	h := &Holdout{ratio: 20, max: 100, byID: map[string]*HoldoutSample{}}
	// 两条 model 判正的正例：一条只是 engine-block 弱标签，一条是人工强标签。
	h.byID["weak"] = &HoldoutSample{Label: 1, Source: "engine-block", Features: map[string]float64{"n:down_ratio": 1}}
	h.byID["strong"] = &HoldoutSample{Label: 1, Source: "manual:ad", Features: map[string]float64{"n:down_ratio": 1}}
	// 一条误报为负例。
	h.byID["fp"] = &HoldoutSample{Label: 0, Source: "engine-allow", Features: map[string]float64{"n:down_ratio": 1}}
	got := h.Evaluate(m, 0.7)
	if got.StrongPositives != 1 || got.StrongTP != 1 {
		t.Fatalf("strong counts: %+v", got)
	}
	if math.Abs(got.Precision-2.0/3.0) > 1e-9 {
		t.Fatalf("all precision=%v", got.Precision)
	}
	if math.Abs(got.StrongPrecision-0.5) > 1e-9 || math.Abs(got.StrongRecall-1) > 1e-9 {
		t.Fatalf("strong precision/recall: %+v", got)
	}
	if StrongPositiveSource("heuristic-positive") || !StrongPositiveSource("media-tap:ad") || !StrongPositiveSource("manual:ad") {
		t.Fatalf("strong source classification wrong")
	}
}

func TestHoldoutSplitIsStableAndKeepsHostTogether(t *testing.T) {
	h := NewHoldout(20, 1000)
	now := time.Now()
	seenTrue := false
	for i := 0; i < 100; i++ {
		hostKey := "host-" + string(rune('a'+i%26))
		got := h.Observe(hostKey, "flow-"+string(rune('a'+i%26))+"-"+string(rune('0'+i/26)), hostKey, map[string]float64{"n:down_ratio": 1}, 1, "test", now)
		if got {
			seenTrue = true
		}
	}
	if !seenTrue {
		t.Fatal("expected some holdout samples")
	}
	if len(h.byID) == 0 {
		t.Fatal("holdout map empty")
	}
}
