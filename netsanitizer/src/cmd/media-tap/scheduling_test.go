package main

import (
	"context"
	"testing"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/media"
)

func TestEnqueueMediaCandidateBackpressure(t *testing.T) {
	high := make(chan media.Candidate, 1)
	low := make(chan media.Candidate, 1)
	low <- media.Candidate{URL: "occupied"}
	queued, isHigh := enqueueMediaCandidate(context.Background(), media.Candidate{URL: "ordinary", Priority: 1}, high, low)
	if queued || isHigh {
		t.Fatalf("full low queue must drop candidate: queued=%v high=%v", queued, isHigh)
	}
	queued, isHigh = enqueueMediaCandidate(context.Background(), media.Candidate{URL: "ad", Priority: 3}, high, low)
	if !queued || !isHigh || len(high) != 1 {
		t.Fatalf("high priority must use high queue: queued=%v high=%v len=%d", queued, isHigh, len(high))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	queued, _ = enqueueMediaCandidate(ctx, media.Candidate{URL: "blocked", Priority: 3}, high, low)
	if queued {
		t.Fatal("canceled high-priority wait must not report queued")
	}
}

func TestHardwareGateOnlyTripsOnDeviceFailures(t *testing.T) {
	var g hardwareGate
	now := time.Unix(1000, 0)
	g.fail(issueNetwork, now)
	if !g.allow(now) {
		t.Fatal("network failure must not disable hardware")
	}
	g.fail(issueHWInit, now)
	if g.allow(now.Add(hardwareFailureCooldown - time.Second)) {
		t.Fatal("driver failure must open cooldown")
	}
	if !g.allow(now.Add(hardwareFailureCooldown)) {
		t.Fatal("hardware must retry after cooldown")
	}
	g.success()
	if !g.allow(now) {
		t.Fatal("successful decode must reset gate")
	}
}

func TestAutoLearningRequiresConfirmedAdHost(t *testing.T) {
	for _, tc := range []struct {
		host     string
		priority int
		manual   bool
		want     bool
	}{
		{"shared.example.com", 3, false, false},
		{"video-ad.qznovelvod.com", 3, false, true},
		{"shared.example.com", 1, true, true},
	} {
		got := tc.manual || tc.priority >= 3 && media.IsAdSlotHost(tc.host)
		if got != tc.want {
			t.Fatalf("host=%s priority=%d manual=%v got=%v want=%v", tc.host, tc.priority, tc.manual, got, tc.want)
		}
	}
}
