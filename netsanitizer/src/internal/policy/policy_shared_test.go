package policy

import (
	"path/filepath"
	"testing"
	"time"
)

func TestSharedLearnedAcrossInstances(t *testing.T) {
	state := filepath.Join(t.TempDir(), "learned.tsv")
	a := New("smart", nil, nil, true, 1, 24*time.Hour, state)
	b := New("smart", nil, nil, true, 1, 24*time.Hour, state)

	a.RecordFailure("api5-normal-lq.fqnovel.com")

	d := b.Decide("192.168.10.145", "api5-normal-lq.fqnovel.com")
	if d.Action != Passthrough || d.Reason != "learn:pinning-or-mtls" {
		t.Fatalf("shared learned state not picked up: %s (%s)", d.Action, d.Reason)
	}

	// Learned 视图也应包含共享条目
	learned := b.Learned()
	if _, ok := learned["api5-normal-lq.fqnovel.com"]; !ok {
		t.Fatalf("learned entry missing from shared state")
	}
}

func TestSharedLearnedIncrementalAppend(t *testing.T) {
	state := filepath.Join(t.TempDir(), "learned.tsv")
	a := New("smart", nil, nil, true, 1, 24*time.Hour, state)
	b := New("smart", nil, nil, true, 1, 24*time.Hour, state)

	a.RecordFailure("one.example.com")
	if d := b.Decide("192.168.10.145", "one.example.com"); d.Action != Passthrough {
		t.Fatalf("first entry not read: %v", d)
	}
	// 第二次追加必须在已有 offset 之后被增量读到，而不是依赖全量重读。
	a.RecordFailure("two.example.com")
	time.Sleep(1100 * time.Millisecond)
	if d := b.Decide("192.168.10.145", "two.example.com"); d.Action != Passthrough {
		t.Fatalf("incremental append not read: %s (%s)", d.Action, d.Reason)
	}
}
