package rules

import "testing"

// 通配 host 的 $sni 规则必须在握手前生效：证书固定的 App（红果/头条系）
// 只有 SNI 层还能拦，MITM 层永远拿不到这些请求。
func TestSNIMatchWildcardHost(t *testing.T) {
	s := New()
	s.AddLine(`||ads*-normal-*.zijieapi.com^$sni`)
	s.AddLine(`||p*-ad-sign.byteimg.com^$sni`)
	s.Finalize()

	cases := []struct {
		host string
		want bool
	}{
		{"ads3-normal-lq.zijieapi.com", true},
		{"ads5-normal-hl.zijieapi.com", true},
		{"p3-ad-sign.byteimg.com", true},
		{"p9-ad-sign.byteimg.com", true},
		{"api5-normal-lq.fqnovel.com", false},
		{"normal-lq.zijieapi.com", false},
	}
	for _, c := range cases {
		_, got := s.SNIMatch(c.host)
		if got != c.want {
			t.Errorf("SNIMatch(%q) blocked = %v, want %v", c.host, got, c.want)
		}
	}
}

// 通配例外必须能覆盖具体子域，否则运营方显式放行的广告位会被误杀。
func TestSNIAllowedWildcardException(t *testing.T) {
	s := New()
	s.AddLine(`||ads*-normal-*.zijieapi.com^$sni`)
	s.AddLine(`@@||ads9-normal-lq.zijieapi.com^$sni`)
	s.Finalize()

	if _, blocked := s.SNIMatch("ads9-normal-lq.zijieapi.com"); blocked {
		t.Error("exception host should not be blocked")
	}
	if _, blocked := s.SNIMatch("ads3-normal-lq.zijieapi.com"); !blocked {
		t.Error("non-exception host should be blocked")
	}
}
