package mitm

import (
	"context"
	"errors"
	"net"
	"sort"
	"strings"
	"time"
)

type canaryHit struct {
	Rule string
	At   time.Time
}

type h2Failure struct {
	First time.Time
	Count int
}

type hostCount struct {
	Host  string `json:"host"`
	Count uint64 `json:"count"`
}

// RecordDNSCanary 由 dnsstrip 的 canary 回调调用；只保存 host 到规则的短期映射。
// 90 秒足够覆盖一次页面加载，又不会让 HTTP 层在 DNS 已恢复后继续误拦。
func (s *Server) RecordDNSCanary(host, rule, client string) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return
	}
	if rule == "" {
		rule = "dns-canary"
	}
	s.canaryMu.Lock()
	s.canaryHosts[host] = canaryHit{Rule: rule, At: time.Now()}
	s.canaryMu.Unlock()
}

func (s *Server) canaryHitFor(host string) (string, bool) {
	host = strings.ToLower(host)
	now := time.Now()
	s.canaryMu.Lock()
	defer s.canaryMu.Unlock()
	h, ok := s.canaryHosts[host]
	if !ok {
		return "", false
	}
	if now.Sub(h.At) > 90*time.Second {
		delete(s.canaryHosts, host)
		return "", false
	}
	return h.Rule, true
}

func (s *Server) canaryCount() uint64 { return s.stats.DNSCanary.Load() }

// noteError 把一次上游/客户端错误按阶段和错误文本归类，并驱动 host 级 H2 熔断。
// phase 取值：upstream、h2_header、h2_body、client、passthrough。
func (s *Server) noteError(host string, err error, phase string) {
	if err == nil {
		return
	}
	host = strings.ToLower(host)
	class := classifyError(err, phase)
	if host == "" {
		host = "-"
	}
	s.errMu.Lock()
	s.errClasses[class]++
	s.errHosts[host]++
	s.errMu.Unlock()

	if phase == "h2_header" || phase == "h2_body" || class == "h2_compression" || class == "h2_protocol" {
		s.noteH2Failure(host)
	}
}

func classifyError(err error, phase string) string {
	if err == nil {
		return "other"
	}
	if phase == "passthrough" {
		// 直通失败通常来自 dialUpstream（直连或 CONNECT 代理）。单独归类，
		// 避免与解密路径的 upstream/h2 错误混在一起，便于定位“哪类站点漏广告/失败”。
		return "passthrough"
	}
	if errors.Is(err, context.Canceled) {
		return "client_abort"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "compression_error"):
		return "h2_compression"
	case strings.Contains(msg, "protocol_error"), strings.Contains(msg, "refused_stream"):
		return "h2_protocol"
	case strings.Contains(msg, "http2:") && strings.Contains(msg, "stream"):
		return "h2_protocol"
	case strings.Contains(msg, "tls:"), strings.Contains(msg, "x509:"), strings.Contains(msg, "handshake"):
		return "tls"
	case strings.Contains(msg, "connection reset"), strings.Contains(msg, "broken pipe"), strings.Contains(msg, "eof"):
		return "upstream_eof"
	case strings.Contains(msg, "dial tcp"), strings.Contains(msg, "connect:"), strings.Contains(msg, "no route"), strings.Contains(msg, "refused"):
		return "tcp"
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline"):
		return "timeout"
	}
	switch phase {
	case "h2_header":
		return "h2_header"
	case "h2_body":
		return "h2_body"
	case "client":
		return "client_abort"
	}
	return "other"
}

// noteH2Failure 在 10 分钟窗口内连续 3 次 H2 错误后把 host 切到 H1 10 分钟。
// 只影响后续请求；正在处理的 POST 不重放，避免改变请求语义。
func (s *Server) noteH2Failure(host string) {
	now := time.Now()
	s.h2Mu.Lock()
	f := s.h2Fails[host]
	if f.First.IsZero() || now.Sub(f.First) > 10*time.Minute {
		f = h2Failure{First: now}
	}
	f.Count++
	s.h2Fails[host] = f
	if f.Count >= 3 {
		s.h2Tripped[host] = now.Add(10 * time.Minute)
	}
	s.h2Mu.Unlock()
	if f.Count >= 3 {
		s.markH1(host)
	}
}

func (s *Server) h2TrippedFor(host string) bool {
	host = strings.ToLower(host)
	now := time.Now()
	s.h2Mu.Lock()
	defer s.h2Mu.Unlock()
	until, ok := s.h2Tripped[host]
	if !ok {
		return false
	}
	if now.After(until) {
		delete(s.h2Tripped, host)
		delete(s.h2Fails, host)
		return false
	}
	return true
}

func (s *Server) h2FailureSnapshot() (map[string]uint64, []string) {
	s.h2Mu.Lock()
	defer s.h2Mu.Unlock()
	now := time.Now()
	out := map[string]uint64{}
	var active []string
	for host, until := range s.h2Tripped {
		if now.After(until) {
			delete(s.h2Tripped, host)
			delete(s.h2Fails, host)
			continue
		}
		out[host] = uint64(now.Sub(s.h2Fails[host].First).Seconds())
		active = append(active, host)
	}
	sort.Strings(active)
	return out, active
}

func (s *Server) errorSnapshot(topN int) (map[string]uint64, []hostCount) {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	classes := make(map[string]uint64, len(s.errClasses))
	for k, v := range s.errClasses {
		classes[k] = v
	}
	type kv struct {
		Host string
		N    uint64
	}
	var all []kv
	for k, v := range s.errHosts {
		all = append(all, kv{k, v})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].N == all[j].N {
			return all[i].Host < all[j].Host
		}
		return all[i].N > all[j].N
	})
	if topN > len(all) {
		topN = len(all)
	}
	out := make([]hostCount, 0, topN)
	for _, e := range all[:topN] {
		out = append(out, hostCount{Host: e.Host, Count: e.N})
	}
	return classes, out
}

// H2Active 报告某个 host 是否因 H2 错误被临时切到 H1。
// 供 transport 选择路径和状态展示共用。
func (s *Server) H2Active(host string) bool { return s.h2TrippedFor(host) }
