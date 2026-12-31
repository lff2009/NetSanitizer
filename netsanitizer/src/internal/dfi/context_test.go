package dfi

import (
	"testing"
	"time"
)

func TestHostContextCountsDistinctFlowsAndPurges(t *testing.T) {
	h := NewHostContext(10*time.Second, 100)
	now := time.Now()
	h.Observe("ads.example", "client-a", "203.0.113.1", "f1", now)
	h.Observe("ads.example", "client-b", "203.0.113.2", "f2", now)
	h.Observe("ads.example", "client-a", "203.0.113.1", "f3", now)
	st := h.Observe("ads.example", "client-a", "203.0.113.1", "f1", now)
	if st.Flows != 3 || st.Clients != 2 || st.IPs != 2 {
		t.Fatalf("stats=%+v, want flows=3 clients=2 ips=2", st)
	}
	st = h.Observe("ads.example", "client-a", "203.0.113.1", "f4", now.Add(20*time.Second))
	if st.Flows != 1 {
		t.Fatalf("after purge flows=%d, want 1", st.Flows)
	}
}
