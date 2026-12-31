package main

import (
	"testing"

	"github.com/netsanitizer/netsanitizer/internal/rules"
)

func TestCompareResultOutcomeAndRule(t *testing.T) {
	goRes := rules.Result{Block: true, Rule: "||ads.example^$important"}
	kind, _, _ := compareResult(goRes, rustResult{Exception: true, Rule: "exception"})
	if kind != "outcome" {
		t.Fatalf("important mismatch kind=%q", kind)
	}
	kind, _, _ = compareResult(goRes, rustResult{Block: true, Rule: goRes.Rule})
	if kind != "" {
		t.Fatalf("same result kind=%q", kind)
	}
	kind, _, _ = compareResult(goRes, rustResult{Block: true, Rule: "||duplicate.example^"})
	if kind != "rule" {
		t.Fatalf("different block source kind=%q", kind)
	}
}

func TestOutcomeClass(t *testing.T) {
	if got := outcomeClass(false, "exception", false); got != "allow" {
		t.Fatalf("Go exception class=%q", got)
	}
	if got := outcomeClass(false, "", true); got != "allow" {
		t.Fatalf("Rust exception class=%q", got)
	}
}
