package mitm

import (
	"net/http/httptest"
	"testing"
)

// 浏览器可以把一张 *.bilibili.com 证书下的多个域名复用到同一条 H2 连接。
// 处理后到的 stream 时，必须以该 stream 的 :authority 选上游，而不是沿用
// 握手时的 SNI，否则 www.bilibili.com 会拿到 cm.bilibili.com 的响应。
func TestRequestHostPrefersStreamAuthority(t *testing.T) {
	r := httptest.NewRequest("GET", "https://www.bilibili.com/", nil)
	r.Host = "www.bilibili.com"
	if got := requestHost(r, "cm.bilibili.com"); got != "www.bilibili.com" {
		t.Fatalf("requestHost=%q, want www.bilibili.com", got)
	}
}

func TestRequestHostFallsBackToHandshakeSNI(t *testing.T) {
	r := httptest.NewRequest("GET", "https://cm.bilibili.com/", nil)
	r.Host = ""
	if got := requestHost(r, "cm.bilibili.com"); got != "cm.bilibili.com" {
		t.Fatalf("requestHost=%q, want cm.bilibili.com", got)
	}
}
