package mitm

import (
	"errors"
	"io"
	"log"
	"testing"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/config"
	"github.com/netsanitizer/netsanitizer/internal/policy"
)

func TestH3HandshakePolicy(t *testing.T) {
	pol := policy.New("smart", nil, nil, false, 5, 4*time.Hour, "")
	pol.SetSmartDecryptMatcher(func(host string) bool { return host == "ads.example.com" })
	s := &Server{cfg: &config.Runtime{}, pol: pol, log: log.New(io.Discard, "", 0)}
	// quic_mode=mitm 是显式 H3 终止开关：smart-no-rule 不能把普通站点挡在证书前。
	if err := s.h3Admit("www.baidu.com"); err != nil {
		t.Fatalf("unmatched host should be admitted in H3 MITM: %v", err)
	}
	if err := s.h3Admit("ads.example.com"); err != nil {
		t.Fatalf("rule host should be admitted: %v", err)
	}
	if err := s.h3Admit("im.roceos.com"); err == nil {
		t.Fatal("builtin passthrough should reject H3")
	} else if !errors.Is(err, errH3Passthrough) {
		t.Fatalf("builtin passthrough should be classified separately: %v", err)
	}
	if got := s.stats.H3Passthrough.Load(); got != 1 {
		t.Fatalf("h3_passthrough=%d, want 1", got)
	}
	if err := s.h3Admit(""); err == nil {
		t.Fatal("missing SNI should reject H3")
	} else if errors.Is(err, errH3Passthrough) {
		t.Fatalf("missing SNI must not be counted as passthrough: %v", err)
	}
}

func TestH3PolicyDecisionConvertsSmartDefault(t *testing.T) {
	dec := h3PolicyDecision(policy.Decision{Action: policy.Passthrough, Reason: "default:smart-no-rule"})
	if dec.Action != policy.Decrypt || dec.Reason != "h3:mitm-smart" {
		t.Fatalf("smart default should become H3 decrypt: %+v", dec)
	}
	dec = h3PolicyDecision(policy.Decision{Action: policy.Passthrough, Reason: "builtin:compat"})
	if dec.Action != policy.Passthrough {
		t.Fatalf("explicit passthrough must stay passthrough: %+v", dec)
	}
}
