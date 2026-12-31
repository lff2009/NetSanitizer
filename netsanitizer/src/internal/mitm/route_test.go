package mitm

import (
	"net/http/httptest"

	"context"
	"github.com/netsanitizer/netsanitizer/internal/config"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPrefixLast(t *testing.T) {
	cases := []struct {
		prefix string
		want   string
	}{
		{"1.0.1.0/24", "1.0.1.255"},
		{"1.0.2.0/23", "1.0.3.255"},
		{"10.0.0.1/32", "10.0.0.1"},
		{"::1/128", "::1"},
		{"240e::/20", "240e:fff:ffff:ffff:ffff:ffff:ffff:ffff"},
	}
	for _, c := range cases {
		p, err := netip.ParsePrefix(c.prefix)
		if err != nil {
			t.Fatalf("parse %s: %v", c.prefix, err)
		}
		if got := prefixLast(p); got.String() != c.want {
			t.Fatalf("prefixLast(%s)=%s want %s", c.prefix, got, c.want)
		}
	}
}

func TestCNIPSetLoadAndContains(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cn_ip.txt")
	data := "# comment\n1.0.1.0/24\n1.0.2.0/23\n240e::/20\ninvalid-line\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := loadCNIPSet(path)
	if err != nil {
		t.Fatal(err)
	}
	if set.total != 2 {
		t.Fatalf("total=%d want 2 (two adjacent v4 prefixes merged into one range)", set.total)
	}
	check := func(s string, want bool) {
		a := netip.MustParseAddr(s)
		if got := set.contains(a); got != want {
			t.Fatalf("contains(%s)=%v want %v", s, got, want)
		}
	}
	check("1.0.1.5", true)
	check("1.0.3.200", true)
	check("1.0.4.1", false)
	check("240e:1::1", true)
	check("240f::1", false)
	check("8.8.8.8", false)
}

func TestMergeRanges(t *testing.T) {
	a := netip.MustParseAddr("1.0.0.0")
	b := netip.MustParseAddr("1.0.0.255")
	c := netip.MustParseAddr("1.0.1.0")
	d := netip.MustParseAddr("1.0.1.255")
	out := mergeRanges([]ipRange{{lo: a, hi: b}, {lo: c, hi: d}})
	if len(out) != 1 || out[0].lo != a || out[0].hi != d {
		t.Fatalf("merge contiguous failed: %+v", out)
	}
}

func TestBundledCNListLoads(t *testing.T) {
	path := filepath.Join("..", "..", "..", "files", "etc", "netsanitizer", "cn_ip.txt")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("bundled list not present: %v", err)
	}
	set, err := loadCNIPSet(path)
	if err != nil {
		t.Fatal(err)
	}
	if set.total < 1000 {
		t.Fatalf("bundled list merged into only %d ranges, looks truncated", set.total)
	}
	if !set.contains(netip.MustParseAddr("1.0.1.5")) {
		t.Fatal("bundled list should contain 1.0.1.5")
	}
	if set.contains(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("bundled list must not contain 8.8.8.8")
	}
}

func TestHostRouterDecision(t *testing.T) {
	set := &cnIPSet{
		v4: []ipRange{
			{lo: netip.MustParseAddr("1.0.1.0"), hi: netip.MustParseAddr("1.0.1.255")},
		},
	}
	now := time.Unix(1700000000, 0)
	r := &hostRouter{
		set:   set,
		ttl:   5 * time.Minute,
		max:   16,
		cache: map[string]routeEntry{},
		now:   func() time.Time { return now },
	}

	// 私网/回环地址始终直连。
	if !r.isDirect(context.Background(), "127.0.0.1") {
		t.Fatal("loopback should be direct")
	}
	// 字面量国内 IP 直连。
	if !r.isDirect(context.Background(), "1.0.1.5") {
		t.Fatal("CN literal IP should be direct")
	}
	// 字面量境外 IP 走代理。
	if r.isDirect(context.Background(), "8.8.8.8") {
		t.Fatal("foreign literal IP should use proxy")
	}

	// 域名解析全为国内 IP 时直连。
	r.resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.0.1.7"), netip.MustParseAddr("1.0.1.9")}, nil
	}
	if !r.isDirect(context.Background(), "cn.example.com") {
		t.Fatal("all-CN domain should be direct")
	}

	// 混合 IP 按国外处理。
	r.resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.0.1.7"), netip.MustParseAddr("8.8.8.8")}, nil
	}
	if r.isDirect(context.Background(), "mixed.example.com") {
		t.Fatal("mixed domain should use proxy")
	}

	// 解析失败/空结果按国外处理。
	r.resolver = func(context.Context, string) ([]netip.Addr, error) {
		return nil, os.ErrDeadlineExceeded
	}
	if r.isDirect(context.Background(), "fail.example.com") {
		t.Fatal("lookup failure should use proxy")
	}

	// 缓存命中后不再解析：把 resolver 换成会 panic 的实现。
	r.resolver = func(context.Context, string) ([]netip.Addr, error) {
		panic("resolver should not be called on cache hit")
	}
	if !r.isDirect(context.Background(), "cn.example.com") {
		t.Fatal("cached CN domain should stay direct")
	}
}

func TestStdTransportProxySelection(t *testing.T) {
	set := &cnIPSet{v4: []ipRange{{lo: netip.MustParseAddr("1.0.1.0"), hi: netip.MustParseAddr("1.0.1.255")}}}
	route := &hostRouter{
		set:   set,
		ttl:   5 * time.Minute,
		max:   16,
		cache: map[string]routeEntry{},
		now:   time.Now,
		resolver: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("1.0.1.9")}, nil
		},
	}
	cfg := &config.Runtime{UpstreamProxy: "http://127.0.0.1:7890"}
	tr := newStdTransport(cfg, false, nil, route)

	cnReq := httptest.NewRequest("GET", "https://cn.example.com/", nil)
	if u, err := tr.Proxy(cnReq); err != nil || u != nil {
		t.Fatalf("CN host should bypass proxy, got %v err=%v", u, err)
	}
	foreignReq := httptest.NewRequest("GET", "https://foreign.example.com/", nil)
	route.resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	u, err := tr.Proxy(foreignReq)
	if err != nil || u == nil || u.Host != "127.0.0.1:7890" {
		t.Fatalf("foreign host should use proxy, got %v err=%v", u, err)
	}
}

func TestUpstreamH3RequiresRouteWhenProxySet(t *testing.T) {
	cfg := &config.Runtime{UpstreamH3: true, UpstreamProxy: "http://127.0.0.1:7890"}
	if tr := newUpstreamH3Transport(cfg, nil); tr != nil {
		t.Fatal("H3 must stay disabled when proxy is set without IP routing")
	}
	route := &hostRouter{set: &cnIPSet{}, cache: map[string]routeEntry{}}
	if tr := newUpstreamH3Transport(cfg, route); tr == nil {
		t.Fatal("H3 should be constructible when IP routing is enabled")
	}
}
