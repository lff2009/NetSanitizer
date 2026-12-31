package config

import (
	"net"
	"strconv"
	"strings"
)

// ParseDNSUpstreams 把 dns_upstream 配置解析成可 dial 的 "host:port" 列表。
//
// 支持 "1.1.1.1"、"8.8.8.8:53"、"1.1.1.1#53"、"[2001:db8::1]:53"、
// "2001:db8::1" 等写法，分隔符可以是逗号、分号、空白或换行；重复项去重。
// DNS 前置阻断和 netsanitizerd 自身出站解析共用这一份口径，避免两处语法漂移。
func ParseDNSUpstreams(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
	seen := make(map[string]bool, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		host, port, ok := splitUpstream(f)
		if !ok || host == "" {
			continue
		}
		addr := net.JoinHostPort(host, port)
		if seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, addr)
	}
	return out
}

func splitUpstream(s string) (host, port string, ok bool) {
	port = "53"
	if strings.Contains(s, "#") {
		parts := strings.SplitN(s, "#", 2)
		host, port = strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	} else if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	} else if net.ParseIP(s) != nil {
		host = s
	} else if strings.Count(s, ":") == 1 {
		parts := strings.SplitN(s, ":", 2)
		if net.ParseIP(parts[0]) != nil {
			host, port = parts[0], parts[1]
		}
	} else if !strings.ContainsAny(s, ":/") {
		host = s
	}
	if host == "" {
		return "", "", false
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", "", false
	}
	return strings.Trim(host, "[]"), port, true
}
