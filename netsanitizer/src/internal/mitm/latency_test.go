package mitm

import (
	"testing"
	"time"
)

func TestPercentileNotAboveMax(t *testing.T) {
	var h stageHist
	for i := 0; i < 94; i++ {
		h.observe(16 * time.Millisecond)
	}
	for i := 0; i < 6; i++ {
		h.observe(2896 * time.Millisecond)
	}
	s := h.snapshot()
	if s.Count != 100 {
		t.Fatalf("count=%d", s.Count)
	}
	if s.P95MS > s.MaxMS {
		t.Fatalf("p95 %.3f > max %.3f", s.P95MS, s.MaxMS)
	}
	if s.P95MS < 2000 {
		t.Fatalf("p95 %.3f unexpectedly low", s.P95MS)
	}
}
