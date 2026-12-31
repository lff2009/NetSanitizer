package dnsstrip

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"time"
)

type cacheEntry struct {
	msg    []byte
	stored time.Time
	exp    time.Time
}

// dnsCache 是进程内的正向应答缓存：只缓存 rcode=0 且至少有一条应答记录的结果。
// 命中时按已过时间递减 TTL，并按本次请求重写事务 ID。
type dnsCache struct {
	mu     sync.Mutex
	m      map[string]cacheEntry
	max    int
	ttl    time.Duration
	minTTL time.Duration
}

func newDNSCache(max int, ttl time.Duration) *dnsCache {
	if max < 64 {
		max = 64
	}
	if max > 16384 {
		max = 16384
	}
	if ttl <= 0 {
		ttl = time.Hour
	}
	return &dnsCache{m: map[string]cacheEntry{}, max: max, ttl: ttl}
}

func (c *dnsCache) reset(max int, ttl time.Duration) {
	if max < 64 {
		max = 64
	}
	if max > 16384 {
		max = 16384
	}
	if ttl <= 0 {
		ttl = time.Hour
	}
	c.mu.Lock()
	c.m = map[string]cacheEntry{}
	c.max = max
	c.ttl = ttl
	c.mu.Unlock()
}

func (c *dnsCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// hostMap 把缓存中的 A/AAAA 应答导出成域名->IP 列表，供 DFI 把流级
// server IP 还原成域名。只读缓存，不改变任何 DNS 行为。
func (c *dnsCache) hostMap(now time.Time) map[string][]string {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	entries := make(map[string]cacheEntry, len(c.m))
	for k, v := range c.m {
		if now.Before(v.exp) {
			entries[k] = v
		}
	}
	c.mu.Unlock()

	out := map[string][]string{}
	for key, e := range entries {
		parts := strings.Split(key, "|")
		if len(parts) < 4 {
			continue
		}
		host := parts[0]
		if host == "" {
			continue
		}
		ips := answerIPs(e.msg)
		if len(ips) == 0 {
			continue
		}
		out[host] = append(out[host], ips...)
	}
	return out
}

// answerIPs 从 DNS 应答里提取 A/AAAA。压缩指针只用于跳过 owner name，
// 不解析 CNAME 链；一条应答里同时带 CNAME 和 A 时会直接取 A。
func answerIPs(msg []byte) []string {
	if len(msg) < 12 {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		var err error
		off, err = skipName(msg, off)
		if err != nil || off+4 > len(msg) {
			return nil
		}
		off += 4
	}
	var out []string
	for i := 0; i < an; i++ {
		var err error
		off, err = skipName(msg, off)
		if err != nil || off+10 > len(msg) {
			return out
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return out
		}
		switch {
		case typ == 1 && rdlen == 4:
			out = append(out, net.IP(msg[off:off+4]).String())
		case typ == 28 && rdlen == 16:
			out = append(out, net.IP(msg[off:off+16]).String())
		}
		off += rdlen
	}
	return out
}

func (c *dnsCache) get(key string, id uint16, now time.Time) []byte {
	c.mu.Lock()
	e, ok := c.m[key]
	if !ok {
		c.mu.Unlock()
		return nil
	}
	if !now.Before(e.exp) {
		delete(c.m, key)
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	out := append([]byte(nil), e.msg...)
	if len(out) < 2 {
		return nil
	}
	binary.BigEndian.PutUint16(out[:2], id)
	adjustTTL(out, uint32(now.Sub(e.stored)/time.Second))
	return out
}

func (c *dnsCache) put(key string, msg []byte, ttl uint32, now time.Time) {
	if key == "" || ttl == 0 {
		return
	}
	d := time.Duration(ttl) * time.Second
	// 长尾域名 TTL 普遍只有 30-120 秒，命中率被拉到 26% 左右；给一个下限
	// 能显著提升复用，同时仍然受 c.ttl 上限约束。
	if c.minTTL > 0 && d < c.minTTL {
		d = c.minTTL
	}
	if d > c.ttl {
		d = c.ttl
	}
	e := cacheEntry{msg: append([]byte(nil), msg...), stored: now, exp: now.Add(d)}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= c.max {
		for k, v := range c.m {
			if !now.Before(v.exp) {
				delete(c.m, k)
			}
		}
		for k := range c.m {
			if len(c.m) < c.max {
				break
			}
			// 淘汰最久未写入的条目；2k 条目的线性扫描成本很低，
			// 比 map 随机删除更接近 LRU，避免热 key 被随机挤掉。
			var oldestKey string
			var oldest time.Time
			for kk, v := range c.m {
				if oldestKey == "" || v.stored.Before(oldest) {
					oldestKey, oldest = kk, v.stored
				}
			}
			if oldestKey == "" {
				oldestKey = k
			}
			delete(c.m, oldestKey)
		}
	}
	c.m[key] = e
}

// cacheKey 返回缓存键；带非空 EDNS 选项（如 ECS）的查询不缓存，避免串应答。
func cacheKey(msg []byte) string {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return ""
	}
	off := 12
	var labels []string
	for {
		if off >= len(msg) {
			return ""
		}
		c := msg[off]
		if c == 0 {
			off++
			break
		}
		if c&0xC0 != 0 || off+1+int(c) > len(msg) {
			return ""
		}
		labels = append(labels, string(msg[off+1:off+1+int(c)]))
		off += 1 + int(c)
	}
	if off+4 > len(msg) {
		return ""
	}
	qtype := binary.BigEndian.Uint16(msg[off : off+2])
	qclass := binary.BigEndian.Uint16(msg[off+2 : off+4])
	ar := int(binary.BigEndian.Uint16(msg[10:12]))
	do := false
	if ar > 1 {
		return ""
	}
	if ar == 1 {
		p := off + 4
		var err error
		if p, err = skipName(msg, p); err != nil || p+10 > len(msg) {
			return ""
		}
		if binary.BigEndian.Uint16(msg[p:p+2]) != 41 {
			return ""
		}
		if binary.BigEndian.Uint16(msg[p+8:p+10]) != 0 {
			return ""
		}
		do = binary.BigEndian.Uint16(msg[p+4:p+6])&0x8000 != 0
	}
	return strings.ToLower(strings.Join(labels, ".")) + "|" + itoa16(qtype) + "|" + itoa16(qclass) + "|" + boolStr(do)
}

func itoa16(v uint16) string {
	if v == 0 {
		return "0"
	}
	var b [5]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func boolStr(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

// cacheTTL 返回可缓存应答的最小 TTL；不可缓存时 ok=false。
// 正向应答要求至少一条 answer；NXDOMAIN/NODATA 允许 0 条 answer，用
// authority 里的 SOA TTL 做负缓存。SERVFAIL/REFUSED 只做 10 秒短负缓存，
// 避免上游抖动时被反复打爆，又不至于长期缓存一个临时失败。
func cacheTTL(msg []byte) (uint32, bool) {
	if len(msg) < 12 {
		return 0, false
	}
	if msg[2]&0x02 != 0 {
		return 0, false
	}
	rcode := msg[3] & 0x0F
	switch rcode {
	case 0, 3:
	case 2, 5:
		return 10, true
	default:
		return 0, false
	}
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	total := an + int(binary.BigEndian.Uint16(msg[8:10])) + int(binary.BigEndian.Uint16(msg[10:12]))
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		if off, err = skipName(msg, off); err != nil || off+4 > len(msg) {
			return 0, false
		}
		off += 4
	}
	min := uint32(0)
	for i := 0; i < total; i++ {
		if off, err = skipName(msg, off); err != nil || off+10 > len(msg) {
			return 0, false
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		ttl := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		if off+10+rdlen > len(msg) {
			return 0, false
		}
		if typ != 41 && (min == 0 || ttl < min) {
			min = ttl
		}
		off += 10 + rdlen
	}
	if min == 0 {
		if rcode == 3 || (rcode == 0 && an == 0) {
			return 60, true
		}
		return 0, false
	}
	return min, true
}

// adjustTTL 把应答里每条记录的 TTL 减去已缓存秒数，最低保留 1 秒。
func adjustTTL(msg []byte, elapsed uint32) {
	if elapsed == 0 || len(msg) < 12 {
		return
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	total := int(binary.BigEndian.Uint16(msg[6:8])) +
		int(binary.BigEndian.Uint16(msg[8:10])) +
		int(binary.BigEndian.Uint16(msg[10:12]))
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		if off, err = skipName(msg, off); err != nil || off+4 > len(msg) {
			return
		}
		off += 4
	}
	for i := 0; i < total; i++ {
		if off, err = skipName(msg, off); err != nil || off+10 > len(msg) {
			return
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		if off+10+rdlen > len(msg) {
			return
		}
		if typ != 41 {
			ttl := binary.BigEndian.Uint32(msg[off+4 : off+8])
			if ttl > elapsed {
				binary.BigEndian.PutUint32(msg[off+4:off+8], ttl-elapsed)
			} else {
				binary.BigEndian.PutUint32(msg[off+4:off+8], 1)
			}
		}
		off += 10 + rdlen
	}
}

// SetMinTTL 设置缓存 TTL 下限（0 表示关闭）。无锁读取，只在启动/重载时写入。
func (c *dnsCache) SetMinTTL(d time.Duration) {
	if d < 0 {
		d = 0
	}
	c.mu.Lock()
	c.minTTL = d
	c.mu.Unlock()
}
