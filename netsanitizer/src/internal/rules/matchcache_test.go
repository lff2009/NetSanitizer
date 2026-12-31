package rules

import (
	"fmt"
	"sync"
	"testing"
)

func TestMatchCacheHitAndStats(t *testing.T) {
	s := New()
	s.AddLine(`||ads.example.com^`)
	s.Finalize()

	first := s.MatchRequest("ads.example.com", "https://ads.example.com/a.js", "script", "https://example.com/", "GET")
	if !first.Block || first.Cached {
		t.Fatalf("first match: block=%v cached=%v", first.Block, first.Cached)
	}
	second := s.MatchRequest("ads.example.com", "https://ads.example.com/a.js", "script", "https://example.com/", "GET")
	if !second.Block || !second.Cached {
		t.Fatalf("second match should be cached: block=%v cached=%v", second.Block, second.Cached)
	}
	hits, misses, size := s.CacheStats()
	if hits != 1 || misses != 1 || size != 1 {
		t.Fatalf("cache stats: hits=%d misses=%d size=%d", hits, misses, size)
	}
}

func TestMatchCacheShardEvictionIsBounded(t *testing.T) {
	s := New()
	for i := 0; i < matchCacheShardCap*4; i++ {
		s.matchCachePut(fmt.Sprintf("key-%d", i), matchOutcome{})
	}
	var total int
	for i := range s.matchShards {
		sh := &s.matchShards[i]
		sh.mu.Lock()
		if len(sh.m) > matchCacheShardCap {
			t.Fatalf("shard %d size=%d > cap=%d", i, len(sh.m), matchCacheShardCap)
		}
		total += len(sh.m)
		sh.mu.Unlock()
	}
	if total == 0 {
		t.Fatalf("cache is empty after inserts")
	}
}

func TestMatchCacheConcurrent(t *testing.T) {
	s := New()
	s.AddLine(`||ads.example.com^`)
	s.Finalize()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				s.MatchRequest("ads.example.com", "https://ads.example.com/a.js", "script", "https://example.com/", "GET")
			}
		}()
	}
	wg.Wait()
	hits, misses, size := s.CacheStats()
	if hits+misses == 0 || size != 1 {
		t.Fatalf("cache stats after concurrent match: hits=%d misses=%d size=%d", hits, misses, size)
	}
}
