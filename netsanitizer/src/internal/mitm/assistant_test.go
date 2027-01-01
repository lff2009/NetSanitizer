package mitm

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/netsanitizer/netsanitizer/internal/config"
)

func TestAssistantJSSelectionControls(t *testing.T) {
	for _, want := range []string{
		"left:20px;bottom:20px",
		"data-depth",
		"移动滑块以调整框选大小",
		"选择其它元素",
		`host+"##"`,
	} {
		if !strings.Contains(assistantJS, want) {
			t.Fatalf("assistant JS missing %q", want)
		}
	}
}

func TestValidAssistantRule(t *testing.T) {
	ok := []string{"||ads.example.com^", "example.com##.ad-slot", "example.com#?#div:has(.ad)", "example.com#$?#.ad{display:none}", "@@||ok.example.com^"}
	for _, r := range ok {
		if !validAssistantRule(r) {
			t.Fatalf("should accept %q", r)
		}
	}
	bad := []string{"", "example.com##a\nb", "http://x", "example.com##"}
	for _, r := range bad {
		if validAssistantRule(r) {
			t.Fatalf("should reject %q", r)
		}
	}
}

// 页面助手保存的规则必须落在 LuCI「自定义规则」页那份文件上，
// 否则用户在设置页看不到、也没法手工改；旧版独立文件的配置要自动归一化。
func TestAssistantRulesPathNormalization(t *testing.T) {
	s := &Server{cfg: &config.Runtime{Assistant: true, AssistantRules: "/etc/netsanitizer/rules.d/99-assistant.txt"}}
	if got := s.assistantRulesPath(); got != assistantCustomRules {
		t.Fatalf("legacy path should normalize to custom rules, got %q", got)
	}
	s.cfg.AssistantRules = ""
	if got := s.assistantRulesPath(); got != assistantCustomRules {
		t.Fatalf("empty path should normalize to custom rules, got %q", got)
	}
	s.cfg.AssistantRules = "/tmp/user-picked.txt"
	if got := s.assistantRulesPath(); got != "/tmp/user-picked.txt" {
		t.Fatalf("explicit path must be respected, got %q", got)
	}
}

// 增删行的细节由 internal/rulefile 覆盖；这里只钉住“落到自定义规则文件”这个约定。
func TestCountRuleLines(t *testing.T) {
	if n := countRuleLines([]string{"! c", "", "||a^", "# x", "b.com##.y"}); n != 2 {
		t.Fatalf("expected 2 rule lines, got %d", n)
	}
}

func TestIsCrossSite(t *testing.T) {
	r := httptest.NewRequest("GET", "https://ads.example.net/x", nil)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	if !isCrossSite(r, "ads.example.net") {
		t.Fatal("cross-site header")
	}
	r.Header.Set("Sec-Fetch-Site", "same-site")
	if isCrossSite(r, "ads.example.net") {
		t.Fatal("same-site header")
	}
	r.Header.Del("Sec-Fetch-Site")
	r.Header.Set("Referer", "https://www.example.com/page")
	if !isCrossSite(r, "ads.example.net") {
		t.Fatal("referer fallback")
	}
}

