package main

import (
	"io"
	"log"
	"testing"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/dfi"
)

func testRunner(mode string) *runner {
	return &runner{
		o:         options{mode: mode, minSamples: 300, minPositives: 30, autoMinHoldout: 100, autoMinPrecision: 0.85, autoMinRecall: 0.5, autoMinAccuracy: 0.85},
		logger:    log.New(io.Discard, "", 0),
		model:     &dfi.LinearModel{Samples: 500, Positives: 50, Negatives: 450, Correct: 460},
		effective: "shadow",
	}
}

func TestAutoModePromotesAndDemotes(t *testing.T) {
	r := testRunner("auto")
	now := time.Now()
	r.metrics = dfi.Metrics{Samples: 150, Positives: 40, Negatives: 110, EvaluationReady: true, Precision: 0.92, Recall: 0.70, Accuracy: 0.90, UpdatedAt: now}
	r.updateAutoMode(now)
	if r.effective != "shadow" || r.st.AutoPromotions != 0 || r.st.AutoPassWindows != 1 {
		t.Fatalf("single evaluation must not promote: effective=%s status=%+v", r.effective, r.st)
	}
	r.metrics.UpdatedAt = now.Add(30 * time.Second)
	r.updateAutoMode(now.Add(30 * time.Second))
	if r.effective != "shadow" || r.st.AutoPassWindows != 2 {
		t.Fatalf("two evaluations must stay shadow: effective=%s status=%+v", r.effective, r.st)
	}
	r.metrics.UpdatedAt = now.Add(60 * time.Second)
	r.updateAutoMode(now.Add(60 * time.Second))
	if r.effective != "block" || !r.st.AutoGatePass || r.st.AutoPromotions != 1 {
		t.Fatalf("expected promotion after sustained passes: effective=%s status=%+v", r.effective, r.st)
	}

	r.metrics.Precision = 0.10
	r.updateAutoMode(now.Add(90 * time.Second))
	if r.effective != "block" {
		t.Fatalf("should keep block during grace period: %s", r.effective)
	}
	r.updateAutoMode(now.Add(3*time.Minute + 31*time.Second))
	if r.effective != "shadow" || r.st.AutoDemotions != 1 {
		t.Fatalf("expected demotion after sustained failure: effective=%s status=%+v", r.effective, r.st)
	}
}

func TestAutoModeDoesNotCountSameEvaluationTwice(t *testing.T) {
	r := testRunner("auto")
	now := time.Now()
	r.metrics = dfi.Metrics{Samples: 150, Positives: 40, Negatives: 110, EvaluationReady: true, Precision: 0.92, Recall: 0.70, Accuracy: 0.90, UpdatedAt: now}
	r.updateAutoMode(now)
	r.updateAutoMode(now.Add(time.Minute))
	if r.effective != "shadow" || r.st.AutoPassWindows != 1 {
		t.Fatalf("same evaluation was counted repeatedly: effective=%s status=%+v", r.effective, r.st)
	}
}

func TestAutoModeCooldownAfterDemotion(t *testing.T) {
	r := testRunner("auto")
	r.effective = "shadow"
	r.autoCooldownUntil = time.Now().Add(5 * time.Minute)
	now := time.Now()
	r.metrics = dfi.Metrics{Samples: 150, Positives: 40, Negatives: 110, EvaluationReady: true, Precision: 0.92, Recall: 0.70, Accuracy: 0.90, UpdatedAt: now}
	for i := 0; i < 4; i++ {
		r.metrics.UpdatedAt = now.Add(time.Duration(i) * 30 * time.Second)
		r.updateAutoMode(r.metrics.UpdatedAt)
	}
	if r.effective != "shadow" || r.st.AutoPromotions != 0 {
		t.Fatalf("cooldown must suppress promotion: effective=%s status=%+v", r.effective, r.st)
	}
}

func TestManualModeDoesNotAutoPromote(t *testing.T) {
	r := testRunner("shadow")
	r.metrics = dfi.Metrics{Samples: 150, Positives: 40, EvaluationReady: true, Precision: 0.92, Recall: 0.70, Accuracy: 0.90}
	r.updateAutoMode(time.Now())
	if r.effective != "shadow" || r.st.AutoPromotions != 0 {
		t.Fatalf("manual shadow must stay shadow: effective=%s status=%+v", r.effective, r.st)
	}
}
