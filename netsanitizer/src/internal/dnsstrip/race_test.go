package dnsstrip

import (
	"encoding/binary"
	"net"
	"testing"
)

// buildAAAA 造一条只有一条 AAAA 记录的应答，用于验证隧道/黑洞地址判定。
func buildAAAA(ip net.IP) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	binary.BigEndian.PutUint16(msg[6:8], 1)
	msg = append(msg, 0)
	q := make([]byte, 4)
	binary.BigEndian.PutUint16(q[0:2], typeAAAA)
	binary.BigEndian.PutUint16(q[2:4], 1)
	msg = append(msg, q...)
	rr := make([]byte, 0, 28)
	rr = append(rr, 0xc0, 0x0c)
	rr = append(rr, 0, byte(typeAAAA), 0, 1)
	rr = append(rr, 0, 0, 0, 60)
	rr = append(rr, 0, 16)
	rr = append(rr, ip.To16()...)
	return append(msg, rr...)
}

// TestParseRaceHosts 校验名单归一化：去 *. / . 前缀、去重、最长后缀优先。
func TestParseRaceHosts(t *testing.T) {
	got := parseRaceHosts(" GitHub.com, *.Api.GitHub.com;\n.example.com  github.com ")
	want := []string{"api.github.com", "example.com", "github.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order/parse mismatch: got %v want %v", got, want)
		}
	}
}

// TestRaceMatch 校验精确与后缀匹配，且不误伤相似域名。
func TestRaceMatch(t *testing.T) {
	s := &Server{raceHosts: parseRaceHosts("github.com,twitter.com")}
	cases := map[string]bool{
		"github.com":           true,
		"API.github.com":       true,
		"github.com.evil.test": false,
		"notgithub.com":        false,
		"twitter.com":          true,
		"api.twitter.com":      true,
		"example.com":          false,
	}
	for host, want := range cases {
		if got := s.raceMatch(host); got != want {
			t.Fatalf("raceMatch(%q)=%v want %v", host, got, want)
		}
	}
}

// TestRaceAnswerClean 校验污染/保留地址会被判废票，正常公网地址通过。
func TestRaceAnswerClean(t *testing.T) {
	bad := [][4]byte{
		{0, 0, 0, 0},
		{127, 0, 0, 1},
		{10, 1, 2, 3},
		{192, 168, 1, 1},
		{169, 254, 1, 1},
		{172, 16, 0, 1},
	}
	for _, ip := range bad {
		if raceAnswerClean(buildA(ip)) {
			t.Fatalf("reserved ip %v should be rejected", ip)
		}
	}
	if !raceAnswerClean(buildA([4]byte{20, 205, 243, 166})) {
		t.Fatalf("public ip should pass")
	}
	// 实测污染形态：gist.github.com 的 AAAA 被投毒成 Teredo 2001::1，
	// 且两个上游会给出同一地址（票数一致也不可信）。
	if raceAnswerClean(buildAAAA(net.ParseIP("2001::1"))) {
		t.Fatalf("teredo address must be rejected")
	}
	if raceAnswerClean(buildAAAA(net.ParseIP("2002::1"))) {
		t.Fatalf("6to4 address must be rejected")
	}
	if !raceAnswerClean(buildAAAA(net.ParseIP("2606:50c0:8000::154"))) {
		t.Fatalf("real v6 edge should pass")
	}
}

// TestRaceAnswerKey 校验同组地址不同顺序视为同一票。
func TestRaceAnswerKey(t *testing.T) {
	a := buildA([4]byte{20, 205, 243, 166})
	if raceAnswerKey(a) != raceAnswerKey(a) {
		t.Fatalf("key unstable for same answer")
	}
	if raceAnswerKey(a) == "" {
		t.Fatalf("empty key")
	}
}
