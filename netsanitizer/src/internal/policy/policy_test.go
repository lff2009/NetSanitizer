package policy

import (
	"strings"
	"testing"
	"time"
)

func TestBuiltinPassthrough(t *testing.T) {
	e := New("smart", nil, nil, true, 2, 0, "")
	for _, h := range []string{"im.roceos.com", "userver.upaas.quark.cn", "www.baidu.com",
		"api.adguard.org", "injections.adguard.org", "wss100-normal.doubao.com"} {
		d := e.Decide("192.168.1.2", h)
		t.Logf("%s -> %s (%s)", h, d.Action, d.Reason)
		if h != "www.baidu.com" && d.Action != Passthrough {
			t.Errorf("%s should passthrough, got %s", h, d.Action)
		}
	}
}

func TestLearnPassthroughFromCompatibilityWatchdog(t *testing.T) {
	e := New("all", nil, nil, true, 5, 4*time.Hour, "")
	host := "App.Example.COM."
	e.LearnPassthrough(host, 0)
	if d := e.Decide("192.168.1.2", "app.example.com"); d.Action != Passthrough || d.Reason != "learn:pinning-or-mtls" {
		t.Fatalf("learned decision=%+v", d)
	}
	learned := e.Learned()
	if got := learned["app.example.com"]; time.Until(got) < 3*time.Hour {
		t.Fatalf("learned expiry too short: %v", got)
	}
}

func TestSNIBlockPriority(t *testing.T) {
	e := New("smart", nil, nil, false, 2, 0, "")
	e.SetSmartDecryptMatcher(func(string) bool { return true })
	e.SetSNIBlock(func(host string) (string, bool) {
		if host == "p9-ad-sign.byteimg.com" {
			return "||p9-ad-sign.byteimg.com^", true
		}
		return "", false
	})
	if d := e.Decide("192.168.1.2", "p9-ad-sign.byteimg.com"); d.Action != Block {
		t.Fatalf("sni block should win, got %s (%s)", d.Action, d.Reason)
	}
	if !strings.HasPrefix(e.Decide("192.168.1.2", "p9-ad-sign.byteimg.com").Reason, "sni:") {
		t.Fatal("reason should expose sni rule")
	}
	// client 显式例外仍然优先，方便单设备排障。
	e2 := New("smart", nil, map[string]string{"192.168.1.2": "passthrough"}, false, 2, 0, "")
	e2.SetSNIBlock(func(string) (string, bool) { return "||p9-ad-sign.byteimg.com^", true })
	if d := e2.Decide("192.168.1.2", "p9-ad-sign.byteimg.com"); d.Action != Passthrough {
		t.Fatalf("client override should win, got %s (%s)", d.Action, d.Reason)
	}
}

func TestSmartMediaAdmitMatcher(t *testing.T) {
	e := New("smart", nil, nil, false, 2, 0, "")
	e.SetSmartDecryptMatcher(func(h string) bool { return strings.HasSuffix(h, ".ads.example.com") })
	e.SetMediaAdmitMatcher(func(h string) bool { return strings.HasSuffix(h, "-ad.qznovelvod.com") })
	if d := e.Decide("192.168.1.2", "v5-x-ad.qznovelvod.com"); d.Action != Decrypt {
		t.Fatalf("media ad host should decrypt for preflight, got %s (%s)", d.Action, d.Reason)
	}
	if d := e.Decide("192.168.1.2", "v5-x-reading-video.qznovelvod.com"); d.Action != Passthrough {
		t.Fatalf("ordinary video host must passthrough, got %s (%s)", d.Action, d.Reason)
	}
}

func TestAdmissionResolverOverridesMatchers(t *testing.T) {
	e := New("smart", nil, nil, false, 2, 0, "")
	e.SetSmartDecryptMatcher(func(string) bool { return false })
	e.SetAdmissionResolver(func(host string) (bool, string) {
		if host == "v5-ad.qznovelvod.com" {
			return true, "media:preflight-ad-host"
		}
		return false, "default:smart-no-rule"
	})
	if d := e.Decide("192.168.1.2", "v5-ad.qznovelvod.com"); d.Action != Decrypt || d.Reason != "media:preflight-ad-host" {
		t.Fatalf("resolver should admit media host, got %s (%s)", d.Action, d.Reason)
	}
	if d := e.Decide("192.168.1.2", "www.example.com"); d.Action != Passthrough {
		t.Fatalf("resolver should reject ordinary host, got %s (%s)", d.Action, d.Reason)
	}
}

func TestSmartDecryptMatcher(t *testing.T) {
	e := New("smart", nil, nil, false, 2, 0, "")
	e.SetSmartDecryptMatcher(func(h string) bool {
		return h == "ads.example.com" || strings.HasSuffix(h, ".ads.example.com")
	})
	if d := e.Decide("192.168.1.2", "cdn.ads.example.com"); d.Action != Decrypt {
		t.Fatalf("rule host should decrypt, got %s (%s)", d.Action, d.Reason)
	}
	if d := e.Decide("192.168.1.2", "www.baidu.com"); d.Action != Passthrough {
		t.Fatalf("unmatched host should passthrough in smart, got %s (%s)", d.Action, d.Reason)
	}
	// 显式 decrypt 域名仍优先于 smart 的规则判断。
	e2 := New("smart", map[string]string{"forced.example.com": "decrypt"}, nil, false, 2, 0, "")
	e2.SetSmartDecryptMatcher(func(string) bool { return false })
	if d := e2.Decide("192.168.1.2", "forced.example.com"); d.Action != Decrypt {
		t.Fatalf("explicit decrypt should win, got %s", d.Action)
	}
}
