package rules

import "testing"

// DNSAllow 必须能把「命中 @@ 例外」和「没有任何规则」区分开，
// 否则上层无法让 dns-only 表放行用户手工放行的域名。
func TestDNSAllowDistinguishesException(t *testing.T) {
	s := New()
	s.AddLine("||tracker.example.com^")
	s.AddLine("@@||mssdk.example.com^")
	s.Finalize()

	cases := []struct {
		host      string
		allow     bool
		blockWant bool
	}{
		{"mssdk.example.com", true, false},    // 命中例外：放行
		{"tracker.example.com", false, true},  // 命中阻断：拦截
		{"nothing.example.org", false, false}, // 无规则：既不拦也不放行
	}
	for _, c := range cases {
		if got := s.DNSAllow(c.host); got != c.allow {
			t.Errorf("DNSAllow(%q) = %v, want %v", c.host, got, c.allow)
		}
		if _, ok := s.DNSBlock(c.host, true); ok != c.blockWant {
			t.Errorf("DNSBlock(%q) = %v, want %v", c.host, ok, c.blockWant)
		}
	}
}

// 例外在父域、查询在子域时同样生效（与 DNSBlock 的后缀语义一致）。
func TestDNSAllowParentSuffix(t *testing.T) {
	s := New()
	s.AddLine("||tracker.example.com^")
	s.AddLine("@@||example.com^")
	s.Finalize()
	if !s.DNSAllow("tracker.example.com") {
		t.Fatal("父域例外应覆盖子域")
	}
	if _, ok := s.DNSBlock("tracker.example.com", true); ok {
		t.Fatal("父域例外应让 DNSBlock 放行")
	}
}
