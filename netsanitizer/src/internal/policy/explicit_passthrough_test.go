package policy

import "testing"

// ExplicitPassthrough 用于 DNS 层跨层一致性：只有「明确的放行意图」
// 才算直通，decrypt/block 都不算。
func TestExplicitPassthrough(t *testing.T) {
	e := New("smart", map[string]string{
		"mssdk.bytedance.com":  "passthrough",
		"ads.example.com":      "block",
		"secure.example.com":   "decrypt",
	}, nil, true, 2, 0, "")
	e.LearnPassthrough("learned.example.net", 0)

	cases := []struct {
		host string
		want bool
	}{
		{"mssdk.bytedance.com", true},      // 域名策略表 passthrough
		{"sub.mssdk.bytedance.com", true},  // 后缀继承
		{"ads.example.com", false},         // block 不算放行
		{"secure.example.com", false},      // decrypt 不算放行
		{"learned.example.net", true},      // 学习直通
		{"logservice1.dbankcloud.cn", true},// 内置兼容表
		{"unknown.example.org", false},
	}
	for _, c := range cases {
		if got := e.ExplicitPassthrough(c.host); got != c.want {
			t.Errorf("ExplicitPassthrough(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}
