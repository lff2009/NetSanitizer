package dnssecurity

import (
	"path/filepath"
	"testing"
	"time"
)

func testMonitor(t *testing.T, mode string) *Monitor {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Mode = mode
	cfg.StatusPath = filepath.Join(t.TempDir(), "dns.json")
	cfg.EventPath = filepath.Join(t.TempDir(), "events.jsonl")
	return New(cfg)
}

func TestTunnelBlockedInBlockMode(t *testing.T) {
	m := testMonitor(t, "block")
	blocked := false
	for i := 0; i < 30; i++ {
		name := randomLabel(16, i) + ".evil.test"
		d := m.Query(name, 16, "192.168.100.20")
		if d.Block {
			blocked = true
		}
	}
	if !blocked {
		t.Fatalf("expected DNS tunnel to be blocked in block mode")
	}
	if st := m.Status(); st.Blocks == 0 || st.Queries == 0 {
		t.Fatalf("unexpected status: %+v", st)
	}
}

func TestTunnelShadowDoesNotBlock(t *testing.T) {
	m := testMonitor(t, "shadow")
	for i := 0; i < 30; i++ {
		if d := m.Query(randomLabel(16, i)+".evil.test", 16, "192.168.100.20"); d.Block {
			t.Fatalf("shadow mode must not block")
		}
	}
}

func TestRebindingAnswer(t *testing.T) {
	m := testMonitor(t, "block")
	d := m.Answer("rebind.test", 1, "192.168.100.20", 0, []string{"203.0.113.10", "192.168.100.5"})
	if !d.Block || d.Score < 85 {
		t.Fatalf("expected rebinding block, got %+v", d)
	}
}

func TestAllowParentSuppressesBlock(t *testing.T) {
	m := testMonitor(t, "block")
	blocked := false
	for i := 0; i < 30; i++ {
		d := m.Query(randomLabel(16, i)+".google.com", 16, "192.168.100.20")
		blocked = blocked || d.Block
	}
	if blocked {
		t.Fatalf("allow-parent should suppress heuristic block")
	}
}

func TestLocalNameNotRebindingBlocked(t *testing.T) {
	m := testMonitor(t, "block")
	d := m.Answer("printer.local", 1, "192.168.100.20", 0, []string{"10.0.0.1", "8.8.8.8"})
	if d.Block {
		t.Fatalf("local name must not be treated as rebinding")
	}
}

func TestStatusFlush(t *testing.T) {
	m := testMonitor(t, "shadow")
	m.Query("example.com", 1, "192.168.100.20")
	m.Flush()
	time.Sleep(10 * time.Millisecond)
	if st := m.Status(); st.Enabled != true || st.Mode != "shadow" {
		t.Fatalf("unexpected status %+v", st)
	}
}

func randomLabel(n, seed int) string {
	const chars = "bcdfghjklmnpqrstvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[(i*7+seed*13+len(chars))%len(chars)]
	}
	return string(b)
}
