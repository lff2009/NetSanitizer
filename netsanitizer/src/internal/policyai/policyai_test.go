package policyai

import "testing"

func TestJudgeKnownBenign(t *testing.T) {
	cfg := DefaultConfig()
	got := cfg.Judge(Entry{
		Key:         "host|gw.alicdn.com|/imgextra/x-66-48.png",
		Host:        "gw.alicdn.com",
		Path:        "/imgextra/x-66-48.png",
		Score:       56,
		Probability: 12.06,
		Ready:       false,
	})
	if got.Verdict != "legit" {
		t.Fatalf("alicdn verdict=%s score=%d prob=%.3f reasons=%v", got.Verdict, got.Score, got.Probability, got.Reasons)
	}
}

func TestJudgeKnownAdHost(t *testing.T) {
	cfg := DefaultConfig()
	got := cfg.Judge(Entry{
		Key:         "host|p3-ad-sign.byteimg.com|/ad/x.jpg",
		Host:        "p3-ad-sign.byteimg.com",
		Path:        "/ad/x.jpg",
		Score:       82,
		Probability: 88,
		Ready:       true,
	})
	if got.Verdict != "ad" && got.Verdict != "tracker" {
		t.Fatalf("ad host verdict=%s score=%d prob=%.3f reasons=%v", got.Verdict, got.Score, got.Probability, got.Reasons)
	}
	if got.Action != "promote" {
		t.Fatalf("ad host action=%s", got.Action)
	}
}

func TestJudgeHighAllows(t *testing.T) {
	cfg := DefaultConfig()
	got := cfg.Judge(Entry{
		Key:         "host|cdn.example.com|/static/x.js",
		Host:        "cdn.example.com",
		Path:        "/static/x.js",
		Score:       75,
		Probability: 70,
		Hits:        1,
		Allows:      20,
	})
	if got.Verdict == "ad" {
		t.Fatalf("high allows should not be ad: %+v", got)
	}
	if got.Action != "reject" && got.Action != "manual" {
		t.Fatalf("high allows action=%s verdict=%s", got.Action, got.Verdict)
	}
}

func TestJudgeUnknown(t *testing.T) {
	cfg := DefaultConfig()
	got := cfg.Judge(Entry{
		Key:         "host|foo.example|/x",
		Host:        "foo.example",
		Path:        "/x",
		Score:       50,
		Probability: 50,
	})
	if got.Action != "manual" {
		t.Fatalf("mid candidate action=%s verdict=%s", got.Action, got.Verdict)
	}
}
