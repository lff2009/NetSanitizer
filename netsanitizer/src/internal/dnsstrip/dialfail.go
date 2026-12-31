package dnsstrip

import (
	"net"
	"strings"
	"sync"
	"time"
)

// dialFailTTL 是坏 IP 的记忆窗口：上游拨号/握手把某个 IP 证伪之后，这段时间内
// 不再采信任何返回该 IP 的解析结果。
const dialFailTTL = 90 * time.Second

// dialFailBook 记录 "域名 -> 被证伪的 IP"。DNS 上游各自的口径并不一致：
// 实测 223.5.5.5 曾把 github.com 答成 57.155.223.240（443 不可达），而
// 119.29/8.8.8.8 答的是可用 IP。首答制下这种答案必然胜出并进 1 小时缓存，
// 结果整个域名被冻死。这里用真实拨号结果做反馈，把坏答案挡在缓存之外。
type dialFailBook struct {
	mu     sync.Mutex
	byHost map[string]map[string]time.Time
}

var dialFails = &dialFailBook{byHost: map[string]map[string]time.Time{}}

// NoteDialFail 记录 host 的某个 IP 在直连阶段不可达。
func NoteDialFail(host, ip string) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	ip = strings.TrimSpace(ip)
	if host == "" || net.ParseIP(ip) == nil {
		return
	}
	until := time.Now().Add(dialFailTTL)
	b := dialFails
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.byHost) > 4096 {
		b.byHost = map[string]map[string]time.Time{}
	}
	m := b.byHost[host]
	if m == nil || len(m) > 32 {
		m = map[string]time.Time{}
		b.byHost[host] = m
	}
	m[ip] = until
}

// badIPs 返回 host 当前仍被证伪的 IP 集合；没有记录时返回 nil。
func badIPs(host string) map[string]bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return nil
	}
	now := time.Now()
	b := dialFails
	b.mu.Lock()
	defer b.mu.Unlock()
	m := b.byHost[host]
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]bool, len(m))
	for ip, until := range m {
		if now.After(until) {
			delete(m, ip)
			continue
		}
		out[ip] = true
	}
	if len(m) == 0 {
		delete(b.byHost, host)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// BadIPsFor 是给 mitm 侧用的只读视图：拨号前先看该域名有哪些 IP 已被证伪。
func BadIPsFor(host string) map[string]bool {
	return badIPs(host)
}

// msgHasBadIP 判断一条 DNS 应答里是否含有被证伪的 IP。
func msgHasBadIP(msg []byte, bad map[string]bool) bool {
	if len(bad) == 0 {
		return false
	}
	for _, ip := range answerIPs(msg) {
		if bad[ip] {
			return true
		}
	}
	return false
}
