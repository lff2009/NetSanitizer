package mitm

import (
	"encoding/json"
	"os"
	"strings"
	"sync"
	"time"
)

// urlCandidateEntry 是 DFI URL 线性模型产出的高置信端点。
// 只按 host+path 精确匹配，不带 query，避免把同一接口的不同参数当成
// 不同规则；执行粒度仍是单个 URL，不会升级成整域阻断。
type urlCandidateEntry struct {
	URL         string    `json:"url"`
	Host        string    `json:"host"`
	Path        string    `json:"path"`
	Probability float64   `json:"probability"`
	Score       int       `json:"score"`
	Reason      string    `json:"reason,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type urlCandidateFile struct {
	GeneratedAt time.Time           `json:"generated_at"`
	Mode        string              `json:"mode"`
	Ready       bool                `json:"ready"`
	Threshold   float64             `json:"threshold"`
	Total       int                 `json:"total"`
	Entries     []urlCandidateEntry `json:"entries"`
}

type urlCandidateList struct {
	mu      sync.RWMutex
	loaded  time.Time
	ready   bool
	mode    string
	entries map[string]urlCandidateEntry
}

func newURLCandidateList() *urlCandidateList {
	return &urlCandidateList{entries: map[string]urlCandidateEntry{}}
}

func urlCandidateKey(host, path string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), ".")) + "\x00" + path
}

func (b *urlCandidateList) replace(f urlCandidateFile) {
	now := time.Now()
	// DFI 每 5 秒重写候选表；超过 5 分钟不更新说明侧车已停，旧候选必须失效。
	if !f.GeneratedAt.IsZero() && now.Sub(f.GeneratedAt) > 5*time.Minute {
		f.Entries = nil
	}
	m := make(map[string]urlCandidateEntry, len(f.Entries))
	for _, e := range f.Entries {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e.Host), "."))
		if host == "" || e.Path == "" {
			continue
		}
		if !e.ExpiresAt.IsZero() && now.After(e.ExpiresAt) {
			continue
		}
		e.Host = host
		m[urlCandidateKey(host, e.Path)] = e
	}
	b.mu.Lock()
	b.entries = m
	b.loaded = now
	b.ready = f.Ready
	b.mode = strings.ToLower(strings.TrimSpace(f.Mode))
	b.mu.Unlock()
}

func (b *urlCandidateList) lookup(host, path string) (urlCandidateEntry, bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || path == "" {
		return urlCandidateEntry{}, false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	e, ok := b.entries[urlCandidateKey(host, path)]
	if !ok {
		return urlCandidateEntry{}, false
	}
	if !e.ExpiresAt.IsZero() && time.Now().After(e.ExpiresAt) {
		return urlCandidateEntry{}, false
	}
	return e, true
}

func (b *urlCandidateList) stats() (int, bool, string, time.Time) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.entries), b.ready, b.mode, b.loaded
}

func (s *Server) initURLModel(path string) {
	if s == nil || s.cfg == nil || !s.cfg.URLModelEnabled || path == "" {
		return
	}
	s.urlCands = newURLCandidateList()
	s.refreshURLModel(path)
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for range t.C {
			s.refreshURLModel(path)
		}
	}()
}

func (s *Server) refreshURLModel(path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var f urlCandidateFile
	if json.Unmarshal(b, &f) != nil {
		return
	}
	if s.urlCands != nil {
		s.urlCands.replace(f)
	}
}

// urlModelHit 返回 URL 级候选。调用方再结合配置的 shadow/enforce 模式
// 决定是记账还是真正阻断；模型未 ready 时一律只观察。
func (s *Server) urlModelHit(host, path string) (urlCandidateEntry, bool) {
	if s == nil || s.urlCands == nil || s.cfg == nil || !s.cfg.URLModelEnabled {
		return urlCandidateEntry{}, false
	}
	return s.urlCands.lookup(host, path)
}

func (s *Server) urlModelReady() bool {
	if s == nil || s.urlCands == nil {
		return false
	}
	_, ready, _, _ := s.urlCands.stats()
	return ready
}

func (s *Server) urlModelStats() (int, bool, string, time.Time) {
	if s == nil || s.urlCands == nil {
		return 0, false, "", time.Time{}
	}
	return s.urlCands.stats()
}
