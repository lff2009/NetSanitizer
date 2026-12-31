package rules

import (
	"strconv"
	"sync"
	"testing"
)

func TestMatchCacheIncludesExactQuery(t *testing.T) {
	s := New()
	s.AddLine("/advertising/")
	s.Finalize()
	first := s.MatchRequest("cdn.example.com", "https://cdn.example.com/advertising/a.js?id=1", "script", "", "GET")
	second := s.MatchRequest("cdn.example.com", "https://cdn.example.com/advertising/a.js?id=1", "script", "", "GET")
	third := s.MatchRequest("cdn.example.com", "https://cdn.example.com/advertising/a.js?id=2", "script", "", "GET")
	if !first.Block || first.Cached || !second.Block || !second.Cached || third.Cached {
		t.Fatalf("query cache sequence first=%+v second=%+v third=%+v", first, second, third)
	}
}

func TestCandidateBatchConcurrentReuse(t *testing.T) {
	s := New()
	s.AddLine("/advertising/*")
	s.AddLine("@@/advertising/public/")
	s.Finalize()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				suffix := "?j=" + strconv.Itoa(j)
				blocked := s.MatchRequest("cdn.example.com", "https://cdn.example.com/advertising/a.js"+suffix, "script", "", "GET")
				allowed := s.MatchRequest("cdn.example.com", "https://cdn.example.com/advertising/public/a.js"+suffix, "script", "", "GET")
				if !blocked.Block || allowed.Block || allowed.Rule != "exception" {
					t.Errorf("concurrent mismatch blocked=%+v allowed=%+v", blocked, allowed)
					return
				}
			}
		}()
	}
	wg.Wait()
}
