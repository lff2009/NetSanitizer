package rules

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

func benchDNSSet() *Set {
	s := New()
	for i := 0; i < 187000; i++ {
		s.AddLine(fmt.Sprintf("||ads%d.example.com^", i))
	}
	for i := 0; i < 2000; i++ {
		s.AddLine(fmt.Sprintf("@@||allow%d.example.com^", i))
	}
	s.Finalize()
	return s
}

func benchDNSHosts() []string {
	r := rand.New(rand.NewSource(1))
	hosts := make([]string, 0, 4096)
	for i := 0; i < 3072; i++ {
		hosts = append(hosts, fmt.Sprintf("www%d.normal%d.com", r.Intn(1000), i))
	}
	for i := 0; i < 1024; i++ {
		hosts = append(hosts, fmt.Sprintf("cdn%d.site%d.ads%d.example.com", r.Intn(10), i%100, i))
	}
	r.Shuffle(len(hosts), func(i, j int) { hosts[i], hosts[j] = hosts[j], hosts[i] })
	return hosts
}

func dnsBlockLegacy(s *Set, host string) (string, bool) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return "", false
	}
	for start := 0; ; {
		if s.allow[host[start:]] {
			return "", false
		}
		i := strings.IndexByte(host[start:], '.')
		if i < 0 {
			break
		}
		start += i + 1
	}
	for start := 0; ; {
		if src, ok := s.block[host[start:]]; ok {
			return src, true
		}
		i := strings.IndexByte(host[start:], '.')
		if i < 0 {
			break
		}
		start += i + 1
	}
	return "", false
}

func TestDNSIndexMatchesLegacy(t *testing.T) {
	s := benchDNSSet()
	nodes, block, allow := s.dnsIndex().counts()
	t.Logf("dns index: nodes=%d block=%d allow=%d", nodes, block, allow)
	for _, h := range benchDNSHosts() {
		wantSrc, wantOK := dnsBlockLegacy(s, h)
		gotSrc, gotOK := s.DNSBlock(h, true)
		if gotOK != wantOK || gotSrc != wantSrc {
			t.Fatalf("%s: got (%q,%v) want (%q,%v)", h, gotSrc, gotOK, wantSrc, wantOK)
		}
	}
}

func BenchmarkDNSBlockLegacy(b *testing.B) {
	s := benchDNSSet()
	hosts := benchDNSHosts()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dnsBlockLegacy(s, hosts[i%len(hosts)])
	}
}

func BenchmarkDNSBlockIndex(b *testing.B) {
	s := benchDNSSet()
	hosts := benchDNSHosts()
	s.DNSBlock(hosts[0], true)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.DNSBlock(hosts[i%len(hosts)], true)
	}
}
