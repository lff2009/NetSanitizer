package dfi

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ContextEntry 是 Go 边缘为 DFI 写出的请求级旁路。
// 它只记录元数据和各引擎结论，不写响应体，避免额外拷贝大对象。
type ContextEntry struct {
	Time        int64  `json:"time"` // unix 秒
	Client      string `json:"client,omitempty"`
	Host        string `json:"host"`
	Method      string `json:"method,omitempty"`
	Path        string `json:"path,omitempty"`
	Query       string `json:"query,omitempty"`
	Status      int    `json:"status,omitempty"`
	ContentType string `json:"ctype,omitempty"`
	Length      int64  `json:"len,omitempty"`
	HTML        int    `json:"html,omitempty"`
	CSS         int    `json:"css,omitempty"`
	Semantic    int    `json:"semantic,omitempty"`
	Rule        string `json:"rule,omitempty"`
	Engine      string `json:"engine,omitempty"`
	YARA        bool   `json:"yara,omitempty"`
	Media       bool   `json:"media,omitempty"`
}

// ContextLog 是边缘侧单例写入器：按 client+host+path 做 1 秒节流，
// 文件超过 maxBytes 时轮转一次，保证路由器 flash/内存不被写爆。
type ContextLog struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	n        atomic.Uint64
	last     map[string]int64
}

func NewContextLog(path string) *ContextLog {
	if path == "" {
		return nil
	}
	return &ContextLog{path: path, maxBytes: 4 << 20, last: map[string]int64{}}
}

func (l *ContextLog) Note(e ContextEntry) {
	if l == nil || e.Host == "" {
		return
	}
	now := time.Now().Unix()
	if e.Time == 0 {
		e.Time = now
	}
	key := e.Client + "|" + e.Host + "|" + e.Path
	l.mu.Lock()
	if t, ok := l.last[key]; ok && now-t < 1 {
		l.mu.Unlock()
		return
	}
	if len(l.last) > 4096 {
		for k, t := range l.last {
			if now-t > 300 {
				delete(l.last, k)
			}
		}
	}
	l.last[key] = now
	l.mu.Unlock()

	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.n.Add(1)%256 == 0 {
		if fi, err := os.Stat(l.path); err == nil && fi.Size() > l.maxBytes {
			_ = os.Rename(l.path, l.path+".1")
		}
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()
}

// ContextStore 是 DFI 侧的只读视图，按 client+host 保存最近一条请求上下文。
// 文件缺失时返回空视图，不影响原有流级决策。
type ContextStore struct {
	mu       sync.RWMutex
	byClient map[string]ContextEntry
	byHost   map[string]ContextEntry
	updated  time.Time
	loadedAt time.Time
	path     string
	window   time.Duration
	records  uint64
}

func NewContextStore(path string, window time.Duration) *ContextStore {
	if window <= 0 {
		window = 5 * time.Minute
	}
	s := &ContextStore{
		byClient: map[string]ContextEntry{},
		byHost:   map[string]ContextEntry{},
		path:     path,
		window:   window,
	}
	s.Reload()
	return s
}

func (s *ContextStore) Reload() {
	if s == nil || s.path == "" {
		return
	}
	if time.Since(s.loadedAt) < 30*time.Second {
		return
	}
	s.loadedAt = time.Now()
	cutoff := time.Now().Add(-s.window).Unix()
	byClient := map[string]ContextEntry{}
	byHost := map[string]ContextEntry{}
	var records uint64
	f, err := os.Open(s.path)
	if err != nil {
		s.mu.Lock()
		s.byClient, s.byHost = byClient, byHost
		s.updated = time.Now()
		s.records = 0
		s.mu.Unlock()
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var e ContextEntry
		if json.Unmarshal(sc.Bytes(), &e) != nil || e.Host == "" || e.Time < cutoff {
			continue
		}
		records++
		host := normContextHost(e.Host)
		e.Host = host
		if old, ok := byHost[host]; !ok || e.Time >= old.Time {
			byHost[host] = e
		}
		if e.Client != "" {
			key := e.Client + "|" + host
			if old, ok := byClient[key]; !ok || e.Time >= old.Time {
				byClient[key] = e
			}
		}
	}
	s.mu.Lock()
	s.byClient, s.byHost = byClient, byHost
	s.updated = time.Now()
	s.records = records
	s.mu.Unlock()
}

func normContextHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}

// Lookup 优先取同 client+host 的最新请求；没有时退回该 host 的最近请求。
// 返回副本，调用方可以安全读取。
func (s *ContextStore) Lookup(client, host string) (ContextEntry, bool) {
	if s == nil {
		return ContextEntry{}, false
	}
	host = normContextHost(host)
	if host == "" {
		return ContextEntry{}, false
	}
	s.Reload()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if client != "" {
		if e, ok := s.byClient[client+"|"+host]; ok {
			return e, true
		}
	}
	e, ok := s.byHost[host]
	return e, ok
}

func (s *ContextStore) Stats() (records uint64, hosts int, updated time.Time) {
	if s == nil {
		return 0, 0, time.Time{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.records, len(s.byHost), s.updated
}

// AdPath 判断请求路径/查询是否带明显的广告/追踪语义。
// 只做词法判断，不依赖外部 API；命中后仍由规则/上下文证据共同决定。
func (e ContextEntry) AdPath() bool {
	p := strings.ToLower(e.Path + "?" + e.Query)
	if p == "" {
		return false
	}
	for _, tok := range []string{
		"/ad/", "/ads/", "/adv/", "/advert", "/adserver", "/adservice",
		"/banner", "/promo", "/sponsor", "/track", "/tracking", "/analytics",
		"/impression", "/click", "/log", "/stats", "ad_id=", "adid=", "adslot",
		"adunit", "creative", "campaign", "utm_source", "gdt", "beacon",
	} {
		if strings.Contains(p, tok) {
			return true
		}
	}
	return false
}

// AdEvidence 是“这个请求确实是广告”的强证据：规则命中、HTML 删除、
// 语义删除、YARA 或 media-tap 判广告。单纯的 host 信誉不算。
// AdEvidence 只认广告内容证据：HTML/语义删除、媒体广告判定、广告 path。
// Rule/YARA 单独命中可能是安全或策略拦截（例如 OCSP、DoH、系统更新），
// 不能直接当广告正例，否则 holdout 会被 OCSP 这类流污染。
func (e ContextEntry) AdEvidence() bool {
	if e.HTML > 0 || e.Semantic > 0 || e.Media {
		return true
	}
	return e.AdPath()
}

func (e ContextEntry) JSON() bool {
	return strings.Contains(strings.ToLower(e.ContentType), "json")
}

func (e ContextEntry) HTMLContent() bool {
	return strings.Contains(strings.ToLower(e.ContentType), "html")
}

func (e ContextEntry) Video() bool {
	ct := strings.ToLower(e.ContentType)
	return strings.Contains(ct, "video") || strings.Contains(ct, "audio") ||
		strings.Contains(ct, "mpegurl") || strings.Contains(ct, "octet-stream")
}

// AddContextFeatures 把请求上下文写入特征表。缺失上下文时全部为 0，
// 模型会自然退回流级特征，不会因为字段缺失产生额外偏差。
//
// Rule/HTML/Semantic/YARA/Media 是标签证据，不能同时作为特征，
// 否则模型只会复读规则命中，holdout 会虚高到 95% 以上。这里只保留
// 可观测的路径词法、内容类型、响应大小和状态码。
func AddContextFeatures(x map[string]float64, e ContextEntry, ok bool) {
	if !ok {
		return
	}
	x["c:seen"] = 1
	if e.AdPath() {
		x["c:adpath"] = 1
	}
	if e.JSON() {
		x["c:json"] = 1
	}
	if e.HTMLContent() {
		x["c:htmlresp"] = 1
	}
	if e.Video() {
		x["c:video"] = 1
	}
	if e.Length > 0 && e.Length < 4096 {
		x["c:small"] = 1
	}
	if e.Status >= 400 {
		x["c:status4xx"] = 1
	}
	if strings.EqualFold(e.Method, "GET") {
		x["c:get"] = 1
	}
}
