package c2

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/flow"
)

func testMonitor(t *testing.T) *Monitor {
	t.Helper()
	m := New(Config{
		Enabled:    true,
		StatusPath: filepath.Join(t.TempDir(), "c2.json"),
		EventPath:  filepath.Join(t.TempDir(), "events.jsonl"),
	})
	t.Cleanup(m.Close)
	return m
}

func TestPeriodicBeacon(t *testing.T) {
	m := testMonitor(t)
	start := time.Now().Add(-10 * time.Minute)
	for i := 0; i < 9; i++ {
		at := start.Add(time.Duration(i) * 60 * time.Second)
		m.Observe(flow.Record{
			Client:     "192.168.100.20",
			Server:     "1.1.1.1",
			ServerPort: 443,
			SNI:        "beacon.example",
			FirstSeen:  at,
			LastSeen:   at.Add(2 * time.Second),
			UpBytes:    120,
			DownBytes:  240,
		})
	}
	st := m.Status()
	if st.Beacons == 0 {
		t.Fatalf("expected periodic beacon, got %+v", st)
	}
	if len(st.Top) == 0 || st.Top[0].Score < 80 {
		t.Fatalf("unexpected top: %+v", st.Top)
	}
}

func TestBenignUploadSNINotAlert(t *testing.T) {
	m := testMonitor(t)
	now := time.Now()
	m.Observe(flow.Record{
		Client:     "192.168.100.20",
		Server:     "123.180.157.191",
		ServerPort: 443,
		SNI:        "ul-zb.pds.quark.cn",
		FirstSeen:  now.Add(-time.Minute),
		LastSeen:   now,
		UpBytes:    8 << 20,
		DownBytes:  8 << 10,
	})
	st := m.Status()
	if st.Alerts != 0 || st.ReputationCount != 0 {
		t.Fatalf("benign upload SNI must not alert: %+v", st)
	}
}

func TestTrafficNotBeacon(t *testing.T) {
	m := testMonitor(t)
	start := time.Now().Add(-10 * time.Minute)
	for i := 0; i < 9; i++ {
		at := start.Add(time.Duration(i) * 60 * time.Second)
		m.Observe(flow.Record{
			Client:     "192.168.100.20",
			Server:     "1.1.1.1",
			ServerPort: 443,
			FirstSeen:  at,
			UpBytes:    2 << 20,
			DownBytes:  2 << 20,
		})
	}
	if st := m.Status(); st.Beacons != 0 {
		t.Fatalf("large traffic must not be beacon: %+v", st)
	}
}

func TestPrivateServerIgnored(t *testing.T) {
	m := testMonitor(t)
	m.Observe(flow.Record{
		Client:     "192.168.100.20",
		Server:     "192.168.100.1",
		ServerPort: 443,
		FirstSeen:  time.Now(),
	})
	if st := m.Status(); st.Flows != 0 {
		t.Fatalf("private server must be ignored: %+v", st)
	}
}

func TestFanoutAlert(t *testing.T) {
	m := testMonitor(t)
	for i := 0; i < 170; i++ {
		m.Observe(flow.Record{
			Client:     "192.168.100.20",
			Server:     fmt.Sprintf("8.8.8.%d", 1+i),
			ServerPort: uint16(1000 + i),
			FirstSeen:  time.Now(),
			LastSeen:   time.Now(),
			UpBytes:    100,
			DownBytes:  200,
		})
	}
	if st := m.Status(); st.Alerts == 0 {
		t.Fatalf("expected fanout alert: %+v", st)
	}
}

func TestBrowserFanoutSamePortNotAlert(t *testing.T) {
	m := testMonitor(t)
	for i := 0; i < 170; i++ {
		m.Observe(flow.Record{
			Client:     "192.168.100.20",
			Server:     fmt.Sprintf("8.8.8.%d", 1+i),
			ServerPort: 443,
			FirstSeen:  time.Now(),
			LastSeen:   time.Now(),
			UpBytes:    100,
			DownBytes:  200,
		})
	}
	if st := m.Status(); st.Alerts != 0 {
		t.Fatalf("browser fanout on 443 must not alert: %+v", st)
	}
}

func TestCGNATServerIgnored(t *testing.T) {
	m := testMonitor(t)
	m.Observe(flow.Record{
		Client: "192.168.100.20", Server: "100.118.166.41", ServerPort: 50419,
		FirstSeen: time.Now(), UpBytes: 100, DownBytes: 200,
	})
	if st := m.Status(); st.Flows != 0 {
		t.Fatalf("CGNAT server must be ignored: %+v", st)
	}
}

func TestReputationAccumulatesForPeriodicBeacon(t *testing.T) {
	m := testMonitor(t)
	start := time.Now().Add(-10 * time.Minute)
	for i := 0; i < 9; i++ {
		at := start.Add(time.Duration(i) * 60 * time.Second)
		m.Observe(flow.Record{
			Client:     "192.168.100.20",
			Server:     "1.1.1.1",
			ServerPort: 443,
			SNI:        "beacon.example",
			FirstSeen:  at,
			LastSeen:   at.Add(2 * time.Second),
			UpBytes:    120,
			DownBytes:  240,
		})
	}
	st := m.Status()
	if st.ReputationCount == 0 || len(st.Reputation) == 0 {
		t.Fatalf("expected reputation, got %+v", st)
	}
	if st.Reputation[0].Server != "1.1.1.1" || st.Reputation[0].Score < 50 {
		t.Fatalf("unexpected reputation: %+v", st.Reputation[0])
	}
}

func TestReputationSkipsBenignSNI(t *testing.T) {
	m := testMonitor(t)
	start := time.Now().Add(-10 * time.Minute)
	for i := 0; i < 9; i++ {
		at := start.Add(time.Duration(i) * 60 * time.Second)
		m.Observe(flow.Record{
			Client:     "192.168.100.20",
			Server:     "1.1.1.1",
			ServerPort: 443,
			SNI:        "www.doubao.com",
			FirstSeen:  at,
			LastSeen:   at.Add(2 * time.Second),
			UpBytes:    120,
			DownBytes:  240,
		})
	}
	if st := m.Status(); st.ReputationCount != 0 {
		t.Fatalf("benign SNI must not enter reputation: %+v", st)
	}
}

func TestComboBlockCallsBlockerOnce(t *testing.T) {
	calls := 0
	var last string
	m := New(Config{
		Enabled:        true,
		StatusPath:     filepath.Join(t.TempDir(), "c2.json"),
		EventPath:      filepath.Join(t.TempDir(), "events.jsonl"),
		BlockEnabled:   true,
		BlockTTL:       10 * time.Minute,
		BlockScore:     80,
		BlockThreshold: 50,
		BlockMinEvents: 2, BlockMinBytes: 1, BlockMinUploadBytes: 1,
		Blocker: func(ip string, ttl time.Duration, reason string) error {
			calls++
			last = ip
			return nil
		},
	})
	t.Cleanup(m.Close)
	start := time.Now().Add(-10 * time.Minute)
	for i := 0; i < 9; i++ {
		at := start.Add(time.Duration(i) * 60 * time.Second)
		m.Observe(flow.Record{
			Client: "192.168.100.20", Server: "1.1.1.1", ServerPort: 443,
			SNI: "beacon.example", FirstSeen: at, LastSeen: at.Add(2 * time.Second),
			UpBytes: 120, DownBytes: 240,
		})
	}
	if calls != 1 || last != "1.1.1.1" {
		t.Fatalf("expected one block, calls=%d ip=%s", calls, last)
	}
	st := m.Status()
	if st.Bans != 1 || len(st.ActiveBans) != 1 || st.Mode != "block" {
		t.Fatalf("unexpected block status: %+v", st)
	}
}

func TestComboBlockSkipsBenignSNI(t *testing.T) {
	calls := 0
	m := New(Config{
		Enabled: true, StatusPath: filepath.Join(t.TempDir(), "c2.json"), EventPath: filepath.Join(t.TempDir(), "events.jsonl"),
		BlockEnabled: true, BlockScore: 80, BlockThreshold: 50, BlockMinEvents: 2, BlockMinBytes: 1, BlockMinUploadBytes: 1,
		Blocker: func(ip string, ttl time.Duration, reason string) error { calls++; return nil },
	})
	t.Cleanup(m.Close)
	start := time.Now().Add(-10 * time.Minute)
	for i := 0; i < 9; i++ {
		at := start.Add(time.Duration(i) * 60 * time.Second)
		m.Observe(flow.Record{
			Client: "192.168.100.20", Server: "1.1.1.1", ServerPort: 443,
			SNI: "www.doubao.com", FirstSeen: at, LastSeen: at.Add(2 * time.Second),
			UpBytes: 120, DownBytes: 240,
		})
	}
	if calls != 0 {
		t.Fatalf("benign SNI must not block, calls=%d", calls)
	}
}

func TestUnbanClearsActiveBans(t *testing.T) {
	calls := 0
	m := New(Config{
		Enabled: true, StatusPath: filepath.Join(t.TempDir(), "c2.json"), EventPath: filepath.Join(t.TempDir(), "events.jsonl"),
		BlockEnabled: true, BlockScore: 80, BlockThreshold: 50, BlockMinEvents: 2, BlockTTL: 10 * time.Minute, BlockMinBytes: 1, BlockMinUploadBytes: 1,
		Blocker: func(ip string, ttl time.Duration, reason string) error { calls++; return nil },
	})
	t.Cleanup(m.Close)
	start := time.Now().Add(-10 * time.Minute)
	for i := 0; i < 9; i++ {
		at := start.Add(time.Duration(i) * 60 * time.Second)
		m.Observe(flow.Record{Client: "192.168.100.20", Server: "1.1.1.1", ServerPort: 443, SNI: "beacon.example", FirstSeen: at, LastSeen: at.Add(2 * time.Second), UpBytes: 120, DownBytes: 240})
	}
	if !m.Unban("1.1.1.1") {
		t.Fatal("unban should find active ban")
	}
	if len(m.Status().ActiveBans) != 0 {
		t.Fatalf("active bans should be cleared: %+v", m.Status().ActiveBans)
	}
}

func TestSmallCloudHeartbeatDoesNotBlock(t *testing.T) {
	calls := 0
	m := New(Config{
		Enabled: true, StatusPath: filepath.Join(t.TempDir(), "c2.json"), EventPath: filepath.Join(t.TempDir(), "events.jsonl"),
		BlockEnabled: true, BlockScore: 80, BlockThreshold: 50, BlockMinEvents: 2, BlockTTL: 10 * time.Minute,
		Blocker: func(ip string, ttl time.Duration, reason string) error { calls++; return nil },
	})
	t.Cleanup(m.Close)
	start := time.Now().Add(-10 * time.Minute)
	for i := 0; i < 9; i++ {
		at := start.Add(time.Duration(i) * 60 * time.Second)
		m.Observe(flow.Record{Client: "192.168.100.20", Server: "1.1.1.1", ServerPort: 443, SNI: "cloud.example", FirstSeen: at, LastSeen: at.Add(2 * time.Second), UpBytes: 120, DownBytes: 240})
	}
	if calls != 0 {
		t.Fatalf("small heartbeat must not block, calls=%d", calls)
	}
}
