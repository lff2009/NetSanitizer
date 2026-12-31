package dnsstrip

import (
	"encoding/base64"
	"encoding/binary"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// dnsmasq --add-mac 会把请求方 MAC 放进 EDNS0 option 65001，再转发给本服务。
// 该 option 只用于本地归属显示，转发上游前必须删除，避免把 MAC 泄露给公共 DNS。
const (
	typeOPT       = 41
	ednsOptionMAC = 65001
)

// clientResolver 把 MAC 还原成局域网 IP/主机名。数据源优先 DHCP 租约，
// 其次 /etc/ethers，最后 /proc/net/arp（当前路由器 DHCPv4 关闭时只有 ARP 可用）。
type clientResolver struct {
	mu    sync.Mutex
	last  time.Time
	byMAC map[string]clientInfo
}

type clientInfo struct {
	ip   string
	host string
}

func newClientResolver() *clientResolver {
	return &clientResolver{byMAC: map[string]clientInfo{}}
}

// lookup 返回可直接展示的客户端标签：host (ip)、ip、mac:xx。
// 文件刷新做了 15 秒节流；新 MAC 在两次刷新之间出现时最多等 2 秒再读一次。
func (r *clientResolver) lookup(mac string) string {
	mac = normalizeMAC(mac)
	if mac == "" {
		return ""
	}
	now := time.Now()
	r.mu.Lock()
	if r.last.IsZero() || now.Sub(r.last) > 15*time.Second {
		r.refreshLocked(now)
	} else if _, ok := r.byMAC[mac]; !ok && now.Sub(r.last) > 2*time.Second {
		r.refreshLocked(now)
	}
	info, ok := r.byMAC[mac]
	r.mu.Unlock()
	if !ok {
		return "mac:" + mac
	}
	if info.host != "" && info.host != "*" {
		if info.ip != "" {
			return info.host + " (" + info.ip + ")"
		}
		return info.host
	}
	if info.ip != "" {
		return info.ip
	}
	return "mac:" + mac
}

func (r *clientResolver) refreshLocked(now time.Time) {
	byMAC := map[string]clientInfo{}
	readLeases(byMAC)
	readEthers(byMAC)
	readARP(byMAC)
	r.byMAC = byMAC
	r.last = now
}

func readLeases(byMAC map[string]clientInfo) {
	b, err := os.ReadFile("/tmp/dhcp.leases")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		mac := normalizeMAC(fields[1])
		if mac == "" || net.ParseIP(fields[2]) == nil {
			continue
		}
		host := strings.TrimSpace(fields[3])
		if host == "*" {
			host = ""
		}
		byMAC[mac] = clientInfo{ip: fields[2], host: host}
	}
}

func readEthers(byMAC map[string]clientInfo) {
	b, err := os.ReadFile("/etc/ethers")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		mac := normalizeMAC(fields[0])
		if mac == "" {
			continue
		}
		info := byMAC[mac]
		if net.ParseIP(fields[1]) != nil {
			info.ip = fields[1]
		} else if info.host == "" {
			info.host = fields[1]
		}
		byMAC[mac] = info
	}
}

func readARP(byMAC map[string]clientInfo) {
	b, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return
	}
	for i, line := range strings.Split(string(b), "\n") {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		ip := fields[0]
		mac := normalizeMAC(fields[3])
		if net.ParseIP(ip) == nil || mac == "" {
			continue
		}
		info := byMAC[mac]
		if info.ip == "" {
			info.ip = ip
		}
		byMAC[mac] = info
	}
}

func normalizeMAC(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" || s == "00:00:00:00:00:00" {
		return ""
	}
	if hw, err := net.ParseMAC(s); err == nil {
		return hw.String()
	}
	// 有些抓包/日志来源会写成 12 位无分隔十六进制。
	if len(s) == 12 && !strings.ContainsAny(s, ":.-") {
		var b strings.Builder
		for i := 0; i < 12; i += 2 {
			if i > 0 {
				b.WriteByte(':')
			}
			b.WriteString(s[i : i+2])
		}
		if hw, err := net.ParseMAC(b.String()); err == nil {
			return hw.String()
		}
	}
	return ""
}

// prepareRequest 从 EDNS0 里取出 dnsmasq 追加的 MAC，并在转发前删除该 option。
// 删除是必须的：否则公共上游会看到客户端 MAC，且 cacheKey 会因 OPT rdlen 非 0
// 拒绝缓存，导致每条 DNS 查询都回源。
func (s *Server) prepareRequest(req []byte, fallback string) ([]byte, string) {
	client := fallback
	if mac := ednsMAC(req); mac != "" {
		// dnsmasq 场景源地址固定 127.0.0.1/::1；只有回环地址才需要用 MAC 还原。
		if isLoopback(fallback) {
			if s.clients != nil {
				if label := s.clients.lookup(mac); label != "" {
					client = label
				}
			} else {
				client = "mac:" + mac
			}
		}
	}
	if out, changed := stripEDNSMAC(req); changed {
		req = out
	}
	return req, client
}

func isLoopback(addr string) bool {
	return addr == "" || addr == "127.0.0.1" || addr == "::1"
}

// ednsMAC 读取 OPT 中的 65001 选项；兼容 dnsmasq 的二进制 6 字节、
// base64 编码和文本 MAC 三种形式。
func ednsMAC(msg []byte) string {
	opt, ok := findOPT(msg)
	if !ok {
		return ""
	}
	for pos := opt.payloadStart; pos+4 <= opt.payloadEnd; {
		code := binary.BigEndian.Uint16(msg[pos : pos+2])
		l := int(binary.BigEndian.Uint16(msg[pos+2 : pos+4]))
		pos += 4
		if pos+l > opt.payloadEnd {
			return ""
		}
		if code == ednsOptionMAC {
			return decodeMAC(msg[pos : pos+l])
		}
		pos += l
	}
	return ""
}

func decodeMAC(b []byte) string {
	if len(b) == 6 {
		return net.HardwareAddr(b).String()
	}
	if len(b) == 0 || len(b) > 64 {
		return ""
	}
	// 文本或 base64：base64 解码后仍应是 6 字节。
	if dec, err := base64.StdEncoding.DecodeString(string(b)); err == nil && len(dec) == 6 {
		return net.HardwareAddr(dec).String()
	}
	return normalizeMAC(string(b))
}

type optRecord struct {
	rdlenPos     int
	payloadStart int
	payloadEnd   int
}

func findOPT(msg []byte) (optRecord, bool) {
	if len(msg) < 12 {
		return optRecord{}, false
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	ar := int(binary.BigEndian.Uint16(msg[10:12]))
	if qd < 1 || ar < 1 {
		return optRecord{}, false
	}
	off := 12
	for i := 0; i < qd; i++ {
		var err error
		if off, err = skipName(msg, off); err != nil || off+4 > len(msg) {
			return optRecord{}, false
		}
		off += 4
	}
	// 只看 additional；answer/authority 先跳过。
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))
	for i := 0; i < an+ns; i++ {
		var err error
		if off, err = skipName(msg, off); err != nil || off+10 > len(msg) {
			return optRecord{}, false
		}
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10 + rdlen
		if off > len(msg) {
			return optRecord{}, false
		}
	}
	for i := 0; i < ar; i++ {
		var err error
		if off, err = skipName(msg, off); err != nil || off+10 > len(msg) {
			return optRecord{}, false
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		rdlenPos := off + 8
		rdlen := int(binary.BigEndian.Uint16(msg[rdlenPos : rdlenPos+2]))
		payloadStart := off + 10
		payloadEnd := payloadStart + rdlen
		if payloadEnd > len(msg) {
			return optRecord{}, false
		}
		if typ == typeOPT {
			return optRecord{rdlenPos: rdlenPos, payloadStart: payloadStart, payloadEnd: payloadEnd}, true
		}
		off = payloadEnd
	}
	return optRecord{}, false
}

// stripEDNSMAC 删除 OPT 中所有 65001 选项，保留 DO 位和其它 EDNS 选项。
// 如果 OPT 被删空，仍保留一个 rdlen=0 的 OPT，避免改动 AR 计数。
func stripEDNSMAC(msg []byte) ([]byte, bool) {
	opt, ok := findOPT(msg)
	if !ok {
		return msg, false
	}
	payload := msg[opt.payloadStart:opt.payloadEnd]
	kept := make([]byte, 0, len(payload))
	changed := false
	for pos := 0; pos+4 <= len(payload); {
		code := binary.BigEndian.Uint16(payload[pos : pos+2])
		l := int(binary.BigEndian.Uint16(payload[pos+2 : pos+4]))
		pos += 4
		if pos+l > len(payload) {
			return msg, false
		}
		if code == ednsOptionMAC {
			changed = true
			pos += l
			continue
		}
		kept = append(kept, payload[pos-4:pos+l]...)
		pos += l
	}
	if !changed {
		return msg, false
	}
	out := make([]byte, 0, len(msg)-(len(payload)-len(kept)))
	out = append(out, msg[:opt.rdlenPos]...)
	out = append(out, byte(len(kept)>>8), byte(len(kept)))
	out = append(out, kept...)
	out = append(out, msg[opt.payloadEnd:]...)
	return out, true
}
