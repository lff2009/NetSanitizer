package rules

import "testing"

func TestSNIMatchExactOnly(t *testing.T) {
	s := New()
	s.AddLine(`||p9-ad-sign.byteimg.com^$sni`)
	s.AddLine(`||ads3-normal-lq.zijieapi.com^$sni`)
	s.AddLine(`||path.example.com/ad/$sni`)
	s.AddLine(`||*.wild.example.com^$sni`)
	s.AddLine(`@@||p9-ad-sign.byteimg.com^$sni`)
	s.Finalize()

	if rule, ok := s.SNIMatch("ads3-normal-lq.zijieapi.com"); !ok || rule == "" {
		t.Fatalf("exact sni missing: %q %v", rule, ok)
	}
	if _, ok := s.SNIMatch("p9-ad-sign.byteimg.com"); ok {
		t.Fatal("sni exception should win")
	}
	if _, ok := s.SNIMatch("path.example.com"); ok {
		t.Fatal("path rule must not be exported to SNI")
	}
	// host 通配的 $sni 规则必须能在握手前生效：证书固定的 App 只能靠
	// SNI 层拦，MITM 层永远拿不到这些请求（红果/头条系实测）。
	if rule, ok := s.SNIMatch("x.wild.example.com"); !ok || rule == "" {
		t.Fatalf("wildcard sni rule should now be exported: %q %v", rule, ok)
	}
	// 但至少两段锚定，否则一条 `||*^$sni` 就能断整网。
	s2 := New()
	s2.AddLine(`||*^$sni`)
	s2.Finalize()
	if _, ok := s2.SNIMatch("any.example.com"); ok {
		t.Fatal("over-broad wildcard must not reach SNI")
	}
	if got := s.SNICount(); got != 2 {
		t.Fatalf("SNICount=%d want 2 (ads3 exact + *.wild)", got)
	}
}

func TestSNIRuleStillBlocksURL(t *testing.T) {
	s := New()
	s.AddLine(`||ads3-normal-lq.zijieapi.com^$sni`)
	s.Finalize()
	res := s.MatchRequest("ads3-normal-lq.zijieapi.com", "https://ads3-normal-lq.zijieapi.com/api/v1/config", "", "", "GET")
	if !res.Block {
		t.Fatalf("$sni rule should remain a URL block: %+v", res)
	}
}

func TestSNIAutoMatchDNSHostSet(t *testing.T) {
	s := New()
	// 父域阻断：子域应能自动命中，和 DNS 后缀匹配一致。
	s.AddLine(`||ads.example.com^`)
	// 子域显式允许：必须压过父域自动阻断。
	s.AddLine(`@@||safe.ads.example.com^`)
	// $sni 例外：即使父域在阻断表里也不能被自动阻断。
	s.AddLine(`@@||exception.ads.example.com^$sni`)
	// 路径规则不能进入自动 SNI。
	s.AddLine(`||path.example.com/ad/$sni`)
	s.Finalize()

	if rule, ok := s.SNIAutoMatch("cdn.ads.example.com"); !ok || rule == "" {
		t.Fatalf("parent block should auto-match child: %q %v", rule, ok)
	}
	if _, ok := s.SNIAutoMatch("safe.ads.example.com"); ok {
		t.Fatal("allow suffix must beat auto block")
	}
	if _, ok := s.SNIAutoMatch("exception.ads.example.com"); ok {
		t.Fatal("$sni exception must beat auto block")
	}
	if _, ok := s.SNIAutoMatch("path.example.com"); ok {
		t.Fatal("path-only rule must not auto-match SNI")
	}
	if _, ok := s.SNIAutoMatch("other.example.com"); ok {
		t.Fatal("unrelated host must not match")
	}
}
