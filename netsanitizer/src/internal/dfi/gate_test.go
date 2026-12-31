package dfi

import "testing"

func TestAutoGateRejectsLowPrecision(t *testing.T) {
	g := AutoGate{MinSamples: 300, MinPositives: 30, MinHoldout: 100, MinPrecision: 0.85, MinRecall: 0.5, MinAccuracy: 0.85}
	m := &LinearModel{Samples: 500, Positives: 50, Negatives: 450, Correct: 400}
	got := g.Check(m, Metrics{Samples: 120, Positives: 35, Negatives: 85, EvaluationReady: true, Precision: 0.20, Recall: 0.60, Accuracy: 0.80})
	if got.Pass {
		t.Fatalf("low precision must not pass: %+v", got)
	}
	if got.Reason == "" {
		t.Fatal("reason should explain the failed gate")
	}
}

func TestAutoGateAcceptsGoodHoldout(t *testing.T) {
	g := AutoGate{MinSamples: 300, MinPositives: 30, MinHoldout: 100, MinPrecision: 0.85, MinRecall: 0.5, MinAccuracy: 0.85}
	m := &LinearModel{Samples: 500, Positives: 50, Negatives: 450, Correct: 460}
	got := g.Check(m, Metrics{Samples: 150, Positives: 40, Negatives: 110, EvaluationReady: true, Precision: 0.92, Recall: 0.70, Accuracy: 0.90})
	if !got.Pass {
		t.Fatalf("good holdout should pass: %+v", got)
	}
}

func TestAutoGateRejectsPositiveFloor(t *testing.T) {
	g := AutoGate{MinSamples: 300, MinPositives: 30, MinHoldout: 100, MinPrecision: 0.85, MinRecall: 0.5, MinAccuracy: 0.85}
	m := &LinearModel{Samples: 500, Positives: 50}
	got := g.Check(m, Metrics{Samples: 120, Positives: 40, EvaluationReady: true, PositiveFloorActive: true, Precision: 0.95, Recall: 0.8, Accuracy: 0.9})
	if got.Pass {
		t.Fatalf("positive-floor sampling should not pass: %+v", got)
	}
}
