package securityban

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestBanTargetWithTTLAndUnban(t *testing.T) {
	var calls []string
	b := New("netsan_sec")
	b.SetRunner(func(args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		return "", nil
	})
	if err := b.Ban("203.0.113.9", 2*time.Minute, "c2"); err != nil {
		t.Fatal(err)
	}
	if err := b.Unban("203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "add element inet netsan_sec ban_dst_v4 { 203.0.113.9 timeout 120s }") {
		t.Fatalf("missing ban command:\n%s", joined)
	}
	if !strings.Contains(joined, "delete element inet netsan_sec ban_dst_v4 { 203.0.113.9 }") {
		t.Fatalf("missing unban command:\n%s", joined)
	}
}

func TestBanRejectsPrivateIP(t *testing.T) {
	b := New("netsan_sec")
	b.SetRunner(func(args ...string) (string, error) { return "", errors.New("must not run") })
	if err := b.Ban("192.168.100.20", time.Minute, "c2"); err == nil {
		t.Fatal("private ip must be rejected")
	}
}
