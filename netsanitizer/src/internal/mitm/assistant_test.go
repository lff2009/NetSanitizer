package mitm

import (
	"net/http/httptest"
	"strings"
	"testing"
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
