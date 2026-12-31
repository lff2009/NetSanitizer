package orchestrator

import (
	"testing"
	"time"
)

func TestDeferredAdmissionFullRateWithoutPressure(t *testing.T) {
	m := New(time.Second)
	for i := 0; i < 100; i++ {
		if !m.AdmitDeferred(EngineLatent) {
			t.Fatalf("idle deferred engine rejected at %d", i)
		}
	}
	for _, h := range m.Snapshot() {
		if h.Name == "latent" && (h.DeferRate != 1 || h.DeferAllowed != 100 || h.DeferDropped != 0) {
			t.Fatalf("unexpected full-rate health: %+v", h)
		}
	}
}

func TestDeferredAdmissionAdaptsAndRecovers(t *testing.T) {
	m := New(time.Second)
	for i := 0; i < 16; i++ {
		m.Record(EngineLatent, OutcomeOK, 200*time.Millisecond, "")
	}
	allowed := 0
	for i := 0; i < 100; i++ {
		if m.AdmitDeferred(EngineLatent) {
			allowed++
		}
	}
	if allowed < 8 || allowed > 12 {
		t.Fatalf("high-pressure sample allowance=%d want about 10", allowed)
	}
	m.mu.Lock()
	st := m.state(EngineLatent)
	st.mu.Lock()
	st.lastSeen = time.Now().Add(-time.Minute)
	st.latencies = nil
	st.mu.Unlock()
	m.mu.Unlock()
	for i := 0; i < 10; i++ {
		if !m.AdmitDeferred(EngineLatent) {
			t.Fatal("idle engine did not recover full-rate admission")
		}
	}
}

func TestDeferredThrottleDoesNotChangeFormalAllow(t *testing.T) {
	m := New(time.Second)
	for i := 0; i < 16; i++ {
		m.Record(EngineLatent, OutcomeOK, 200*time.Millisecond, "")
	}
	_ = m.AdmitDeferred(EngineLatent)
	if !m.Allow(EngineLatent) {
		t.Fatal("deferred sampling must not open the formal engine circuit")
	}
}
