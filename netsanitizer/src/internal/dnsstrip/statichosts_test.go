package dnsstrip

import (
	"encoding/binary"
	"net"
	"testing"
)

// query 构造一条 A/AAAA 查询报文。
func query(host string, qtype uint16) []byte {
	msg := []byte{0x12, 0x34, 0x01, 0x00}
	msg = append(msg, be16(1)...) // qd
	msg = append(msg, be16(0)...) // an
	msg = append(msg, be16(0)...) // ns
	msg = append(msg, be16(0)...) // ar
	msg = append(msg, name(host)...)
	msg = append(msg, be16(qtype)...)
	msg = append(msg, be16(1)...)
	return msg
}

func TestStaticHostsParseAndLookup(t *testing.T) {
	s := New("127.0.0.1:53", nil, nil)
	s.SetStaticHosts(`
# 注释行忽略
github.com 20.205.243.166
api.github.com 20.205.243.168, 20.205.243.169
objects.githubusercontent.com=185.199.108.133
*.example.net 1.2.3.4; 5.6.7.8
broken-line-without-ip
bad 0.0.0
`)

	ips, ok := s.staticLookup("github.com")
	if !ok || len(ips) != 1 || !ips[0].Equal(net.ParseIP("20.205.243.166")) {
		t.Fatalf("github.com = %v, ok=%v", ips, ok)
	}
	// 后缀匹配：子域继承，但最长后缀优先。
	ips, ok = s.staticLookup("codeload.github.com")
	if !ok || len(ips) != 1 || !ips[0].Equal(net.ParseIP("20.205.243.166")) {
		t.Fatalf("codeload.github.com = %v, ok=%v", ips, ok)
	}
	ips, ok = s.staticLookup("API.GitHub.com.")
	if !ok || len(ips) != 2 {
		t.Fatalf("api.github.com = %v, ok=%v", ips, ok)
	}
	ips, ok = s.staticLookup("x.example.net")
	if !ok || len(ips) != 2 {
		t.Fatalf("x.example.net = %v, ok=%v", ips, ok)
	}
	if _, ok = s.staticLookup("baidu.com"); ok {
		t.Fatal("baidu.com 不应命中 hosts 列表")
	}
	if _, ok = s.staticLookup("bad"); ok {
		t.Fatal("0.0.0 不是合法地址，应被忽略")
	}
}

func TestHostAnswerAAndAAAA(t *testing.T) {
	req := query("github.com", typeA)
	out := hostAnswer(req, []net.IP{net.ParseIP("20.205.243.166"), net.ParseIP("2606:50c0:8000::153")}, typeA, staticHostTTL)
	if out == nil {
		t.Fatal("A 查询应有应答")
	}
	if out[3]&0x0F != 0 || out[2]&0x80 == 0 {
		t.Fatalf("rcode=%d 应为 NOERROR 且 QR=1", out[3]&0x0F)
	}
	// AA 必须置位：hosts 列表就是权威答案，客户端不该再向其它服务器重试。
	if out[2]&0x04 == 0 {
		t.Fatalf("AA 位未置位：flags=0x%02x", out[2])
	}
	if out[3]&0x80 == 0 {
		t.Fatalf("RA 位未置位：flags=0x%02x", out[3])
	}
	if got := binary.BigEndian.Uint16(out[6:8]); got != 1 {
		t.Fatalf("answer count=%d，A 记录应只有 1 条", got)
	}
	if out[0] != req[0] || out[1] != req[1] {
		t.Fatal("事务 ID 必须原样回填")
	}
	// 末尾 4 字节应是 IPv4 地址。
	if tail := out[len(out)-4:]; !net.IP(tail).Equal(net.ParseIP("20.205.243.166")) {
		t.Fatalf("rdata=%v", net.IP(tail))
	}

	// AAAA 查询只回 IPv6，且不带上 IPv4 记录。
	out = hostAnswer(query("github.com", typeAAAA), []net.IP{net.ParseIP("20.205.243.166"), net.ParseIP("2606:50c0:8000::153")}, typeAAAA, staticHostTTL)
	if out == nil {
		t.Fatal("AAAA 查询应有应答")
	}
	if got := binary.BigEndian.Uint16(out[6:8]); got != 1 {
		t.Fatalf("answer count=%d，AAAA 记录应只有 1 条", got)
	}
	if tail := out[len(out)-16:]; !net.IP(tail).Equal(net.ParseIP("2606:50c0:8000::153")) {
		t.Fatalf("rdata=%v", net.IP(tail))
	}

	// 只有 IPv4 时，AAAA 应答为空但仍是 NOERROR（客户端立刻回落，不等上游）。
	out = hostAnswer(query("github.com", typeAAAA), []net.IP{net.ParseIP("20.205.243.166")}, typeAAAA, staticHostTTL)
	if out == nil || binary.BigEndian.Uint16(out[6:8]) != 0 || out[3]&0x0F != 0 {
		t.Fatal("没有对应地址类型时应返回空答案的 NOERROR")
	}

	// 畸形报文不 panic。
	if hostAnswer([]byte{0x12}, nil, typeA, staticHostTTL) != nil {
		t.Fatal("畸形请求应返回 nil")
	}
}

func TestStaticHitsMetric(t *testing.T) {
	s := New("127.0.0.1:53", nil, nil)
	s.SetStaticHosts("github.com 20.205.243.166")
	resp, err := s.handle(query("api.github.com", typeA), "")
	if err != nil {
		t.Fatalf("handle err: %v", err)
	}
	if resp == nil || binary.BigEndian.Uint16(resp[6:8]) != 1 {
		t.Fatal("hosts 命中应直接返回 A 记录")
	}
	if n := s.m.StaticHits.Load(); n != 1 {
		t.Fatalf("StaticHits=%d，应为 1", n)
	}
}
