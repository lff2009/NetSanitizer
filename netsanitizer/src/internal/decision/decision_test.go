package decision

import "testing"

func TestResolveAdmissionPrefersStrongHostEvidence(t *testing.T) {
	v := ResolveAdmission([]Evidence{
		{Engine: "semantic", Scope: ScopeHost, Confidence: 0.70, Reason: "site"},
		{Engine: "rule", Scope: ScopeHost, Confidence: 0.92, Reason: "ad-host"},
	})
	if !v.Allow || v.Reason != "rule:ad-host" || v.Confidence != 0.92 {
		t.Fatalf("unexpected verdict: %+v", v)
	}
}

func TestResolveAdmissionRejectsURLAndWeakEvidence(t *testing.T) {
	v := ResolveAdmission([]Evidence{
		{Engine: "rule", Scope: ScopeURL, Confidence: 0.99, Reason: "ad-path"},
		{Engine: "media", Scope: ScopeHost, Confidence: 0.30, Reason: "suspect"},
	})
	if v.Allow || v.Reason != "default:smart-no-rule" {
		t.Fatalf("url/weak evidence must not admit TLS: %+v", v)
	}
}
