package orchestrator

import (
	"testing"
	"time"
)

func TestCircuitOpensAndHalfOpens(t *testing.T) {
	m := New(300 * time.Millisecond)
	m.SetEnabled(EngineYARA, true)
	for i := 0; i < 3; i++ {
		m.Record(EngineYARA, OutcomeError, 20*time.Millisecond, "boom")
	}
	if m.Allow(EngineYARA) {
		t.Fatal("circuit should be open after 3 failures")
	}
	// 半开探测：Allow 放行一次，记录成功随后恢复。
	if !m.Allow(EngineYARA) {
		// 只有等到 backoff 后才允许 half-open；这里手动把截止时间拨到过去。
		m.mu.Lock()
		m.engines[EngineYARA].until = time.Now().Add(-time.Second)
		m.mu.Unlock()
		if !m.Allow(EngineYARA) {
			t.Fatal("half-open should allow one probe")
		}
	}
	m.Record(EngineYARA, OutcomeOK, 10*time.Millisecond, "")
	if !m.Allow(EngineYARA) {
		t.Fatal("success should close circuit")
	}
}

func TestDisabledEngineNeverAllowed(t *testing.T) {
	m := New(0)
	m.SetEnabled(EngineYARA, false)
	if m.Allow(EngineYARA) {
		t.Fatal("disabled engine must not run")
	}
}

func TestEvidenceByEngineAndRecent(t *testing.T) {
	m := New(600 * time.Millisecond)
	m.Observe(Evidence{Engine: EngineYARA, Stage: "response", Action: "block", Reason: "rule"})
	m.Observe(Evidence{Engine: EngineYARA, Stage: "response", Action: "block", Reason: "rule"})
	m.Observe(Evidence{Engine: EngineDFI, Stage: "request", Action: "candidate", Reason: "media"})
	counts, recent := m.EvidenceStats()
	if counts["yara"] != 2 || counts["dfi"] != 1 {
		t.Fatalf("counts=%+v", counts)
	}
	if len(recent) != 2 || recent[0].Count != 2 || recent[1].Engine != EngineDFI {
		t.Fatalf("recent=%+v", recent)
	}
	if m.EvidenceCount() != 3 {
		t.Fatalf("total=%d", m.EvidenceCount())
	}
}

func TestLatencyP95(t *testing.T) {
	m := New(600 * time.Millisecond)
	for i := 1; i <= 100; i++ {
		m.Record(EngineYARA, OutcomeOK, time.Duration(i)*time.Millisecond, "")
	}
	var h Health
	for _, x := range m.Snapshot() {
		if x.Name == "yara" {
			h = x
		}
	}
	if h.P95LatencyMS < 90 || h.AvgLatencyMS < 40 {
		t.Fatalf("latency stats not populated: %+v", h)
	}
	if h.Samples != 64 {
		t.Fatalf("sample window=%d want 64", h.Samples)
	}
}

func TestLatencyWindowExpiresWhenIdle(t *testing.T) {
	m := New(600 * time.Millisecond)
	m.Record(EngineYARA, OutcomeOK, 20*time.Millisecond, "")
	m.mu.Lock()
	m.engines[EngineYARA].lastSeen = time.Now().Add(-6 * time.Minute)
	m.mu.Unlock()
	for _, h := range m.Snapshot() {
		if h.Name == "yara" && (h.Samples != 0 || h.P95LatencyMS != 0) {
			t.Fatalf("idle window not cleared: %+v", h)
		}
	}
}

func TestEvidenceAggregatesRepeatedEvents(t *testing.T) {
	m := New(time.Second)
	for i := 0; i < 5; i++ {
		m.Observe(Evidence{Engine: EngineDFI, Stage: "request", Action: "candidate", Reason: "media"})
	}
	counts, recent := m.EvidenceStats()
	if counts["dfi"] != 5 || len(recent) != 1 || recent[0].Count != 5 {
		t.Fatalf("aggregation failed: counts=%v recent=%+v", counts, recent)
	}
	m.Observe(Evidence{Engine: EngineYARA, Stage: "response", Action: "block", Reason: "rule"})
	_, recent = m.EvidenceStats()
	if len(recent) != 2 {
		t.Fatalf("different event not appended: %+v", recent)
	}
}

func TestSuccessClearsLastError(t *testing.T) {
	m := New(time.Second)
	m.Record(EngineSemantic, OutcomeError, 10*time.Millisecond, "boom")
	m.Record(EngineSemantic, OutcomeOK, 5*time.Millisecond, "engine=rust")
	for _, h := range m.Snapshot() {
		if h.Name == "semantic" && h.LastError != "" {
			t.Fatalf("success should clear last error: %+v", h)
		}
	}
}
