package ipinfo

import "testing"

func TestLabel(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"中国|上海市|上海市|腾讯|CN", "腾讯云 · 上海"},
		{"中国|浙江省|温州市|电信|CN", "中国电信 · 温州"},
		{"中国|浙江省|温州市|联通|CN", "中国联通 · 温州"},
		{"中国|北京市|北京市|腾讯|CN", "腾讯云 · 北京"},
		{"中国|0|0|0|CN", "中国"},
		{"美国|加利福尼亚州|洛杉矶|Amazon|US", "AWS · 美国 · 洛杉矶"},
	}
	for _, c := range cases {
		got := parseRegion(c.raw).Label()
		if got != c.want {
			t.Fatalf("parseRegion(%q).Label() = %q, want %q", c.raw, got, c.want)
		}
	}
}

func TestLegacyRegion(t *testing.T) {
	got := parseRegion("中国|0|浙江省|温州市|电信").Label()
	if got != "中国电信 · 温州" {
		t.Fatalf("legacy label = %q", got)
	}
}

func TestCountryCode(t *testing.T) {
	if !isCountryCode("CN") || isCountryCode("中国") || isCountryCode("C1") {
		t.Fatal("country code detection failed")
	}
}
