package dnsstrip

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestDNSCacheHitTTLAndID(t *testing.T) {
	req := buildQuery("example.com", 1)
	key := cacheKey(req)
	if key == "" {
		t.Fatal("expected cache key")
	}
	resp := buildResponse(1, []byte{1, 2, 3, 4})
	if ttl, ok := cacheTTL(resp); !ok || ttl != 7200 {
		t.Fatalf("cacheTTL = %d, %v", ttl, ok)
	}
	c := newDNSCache(64, 100*time.Second)
	now := time.Now()
	c.put(key, resp, ttlOf(resp), now)

	out := c.get(key, 0xBEEF, now.Add(5*time.Second))
	if out == nil {
		t.Fatal("cache miss")
	}
	if binary.BigEndian.Uint16(out[:2]) != 0xBEEF {
		t.Fatalf("transaction id not rewritten: %x", out[:2])
	}
	qend := 12 + len(name("example.com")) + 4
	got := binary.BigEndian.Uint32(out[qend+2+4 : qend+2+8])
	if got != 7195 {
		t.Fatalf("ttl not decremented: %d", got)
	}
	if c.get(key, 1, now.Add(200*time.Second)) != nil {
		t.Fatal("expired entry returned")
	}
}

func ttlOf(msg []byte) uint32 {
	ttl, _ := cacheTTL(msg)
	return ttl
}

func TestCacheKeyRejectsEDNSOptions(t *testing.T) {
	req := buildQuery("example.com", 1)
	if cacheKey(req) == "" {
		t.Fatal("plain EDNS query should be cacheable")
	}
	// 把 OPT 的 rdlen 改为 4 并塞入一个伪 option，模拟 ECS：不应缓存。
	opt := len(req) - 11
	binary.BigEndian.PutUint16(req[opt+2:opt+4], 4)
	req = append(req, 0, 10, 0, 4)
	if cacheKey(req) != "" {
		t.Fatal("query with EDNS options must not be cached")
	}
}

func TestCacheTTLRejectsTruncatedAndAllowsNXDOMAIN(t *testing.T) {
	resp := buildResponse(1, []byte{1, 2, 3, 4})
	resp[2] |= 0x02
	if _, ok := cacheTTL(resp); ok {
		t.Fatal("truncated response cached")
	}
	resp[2] &^= 0x02
	resp[3] = 0x81 | 0x03
	ttl, ok := cacheTTL(resp)
	if !ok || ttl == 0 {
		t.Fatalf("NXDOMAIN should be negatively cached, got ttl=%d ok=%v", ttl, ok)
	}
}

func TestCacheTTLAllowsNODATAAndServfail(t *testing.T) {
	// NODATA：rcode=0、answer=0、没有 SOA，给 60 秒短负缓存。
	resp := buildResponse(1, nil)
	resp[6], resp[7] = 0, 0
	if ttl, ok := cacheTTL(resp); !ok || ttl != 60 {
		t.Fatalf("NODATA cacheTTL = %d, %v; want 60,true", ttl, ok)
	}

	// SERVFAIL：只做 10 秒短负缓存，避免长期缓存临时故障。
	resp[3] = 0x80 | 0x02
	if ttl, ok := cacheTTL(resp); !ok || ttl != 10 {
		t.Fatalf("SERVFAIL cacheTTL = %d, %v; want 10,true", ttl, ok)
	}
}
