// Package stats 维护跨重启保留的按日统计，供概览页展示“近 N 天”的拦截总量与命中排行。
package stats

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dateLayout = "2006-01-02"
	// MinRetain 与 MaxRetain 是概览页可选保留天数的边界。
	MinRetain = 7
	MaxRetain = 30
	// maxKeysPerDay 限制单日排行的键数量，避免长期运行时 map 无界增长。
	maxKeysPerDay = 800
)

// Counters 是一次同步里的累计计数快照（来自内存原子计数器）。
type Counters struct {
	Block         uint64
	SNIBlock      uint64
	BlockedURLs   uint64
	TotalURLs     uint64
	DNSBlock      uint64
	Rewrites      uint64
	CSSPages      uint64
	CSSRules      uint64
	SemPages      uint64
	SemDropped    uint64
	SemJSON       uint64
	SemCandidates uint64
	SemShadow     uint64
	SemSkipped    uint64
	SemPrescreen  uint64
	SemStrong     uint64
}

// Day 是某一天的统计桶。
type Day struct {
	Block         uint64            `json:"block"`
	SNIBlock      uint64            `json:"sni_block,omitempty"`
	BlockedURLs   uint64            `json:"blocked_urls"`
	TotalURLs     uint64            `json:"total_urls"`
	DNSBlock      uint64            `json:"dns_block,omitempty"`
	Rewrites      uint64            `json:"rewrites"`
	CSSPages      uint64            `json:"css_pages"`
	CSSRules      uint64            `json:"css_rules"`
	SemPages      uint64            `json:"semantic_pages"`
	SemDropped    uint64            `json:"semantic_dropped"`
	SemJSON       uint64            `json:"semantic_json"`
	SemCandidates uint64            `json:"semantic_candidates"`
	SemShadow     uint64            `json:"semantic_shadow"`
	SemSkipped    uint64            `json:"semantic_skipped"`
	SemPrescreen  uint64            `json:"semantic_prescreened,omitempty"`
	SemStrong     uint64            `json:"semantic_strong"`
	Hosts         map[string]uint64 `json:"hosts,omitempty"`
	Rules         map[string]uint64 `json:"rules,omitempty"`
}

// Item 是排行中的一项。
type Item struct {
	Name  string `json:"name"`
	Count uint64 `json:"count"`
}

// Window 是“近 N 天”的聚合结果。
type Window struct {
	Days          int    `json:"days"`
	DaysCovered   int    `json:"days_covered"`
	Since         string `json:"since"`
	Block         uint64 `json:"block"`
	SNIBlock      uint64 `json:"sni_block"`
	BlockedURLs   uint64 `json:"blocked_urls"`
	TotalURLs     uint64 `json:"total_urls"`
	DNSBlock      uint64 `json:"dns_block"`
	Rewrites      uint64 `json:"rewrites"`
	CSSPages      uint64 `json:"css_pages"`
	CSSRules      uint64 `json:"css_rules"`
	SemPages      uint64 `json:"semantic_pages"`
	SemDropped    uint64 `json:"semantic_dropped"`
	SemJSON       uint64 `json:"semantic_json"`
	SemCandidates uint64 `json:"semantic_candidates"`
	SemShadow     uint64 `json:"semantic_shadow"`
	SemSkipped    uint64 `json:"semantic_skipped"`
	SemPrescreen  uint64 `json:"semantic_prescreened"`
	SemStrong     uint64 `json:"semantic_strong"`
	TopHosts      []Item `json:"top_hosts"`
	TopRules      []Item `json:"top_rules"`
}

// Store 是统计存储，文件格式为 {"days":{"2026-12-03":{...}}}。
type Store struct {
	mu         sync.Mutex
	path       string
	retainPath string
	days       map[string]*Day
	retain     int
	last       Counters
	seeded     bool

	retainMtime time.Time
}

// New 加载已有统计文件；文件损坏时从空开始，不影响主流程。
func New(path, retainPath string, retain int) *Store {
	s := &Store{
		path:       path,
		retainPath: retainPath,
		days:       map[string]*Day{},
		retain:     clamp(retain),
	}
	if b, err := os.ReadFile(path); err == nil {
		var f struct {
			Days map[string]*Day `json:"days"`
		}
		if json.Unmarshal(b, &f) == nil && f.Days != nil {
			s.days = f.Days
		}
	}
	// 旧版 Day 没有 sni_block 字段。历史规则命中里已经保存了
	// "sni:||host^$sni" 的计数，用它回填历史 SNI 阻断量，
	// 避免概览把 SNI 前置阻断当成 HTTP 请求拦截。
	s.backfillLegacySNILocked()
	s.readRetainLocked()
	s.pruneLocked(time.Now())
	return s
}

func (s *Store) backfillLegacySNILocked() {
	for _, d := range s.days {
		if d.SNIBlock != 0 || len(d.Rules) == 0 {
			continue
		}
		var n uint64
		for rule, count := range d.Rules {
			if strings.HasPrefix(rule, "sni:") {
				n += count
			}
		}
		d.SNIBlock = n
	}
}

func clamp(n int) int {
	if n <= 0 {
		return MaxRetain
	}
	if n < MinRetain {
		return MinRetain
	}
	if n > MaxRetain {
		return MaxRetain
	}
	return n
}

// Retain 返回当前保留天数，文件变化时热更新（UI 改完无需重启）。
func (s *Store) Retain() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readRetainLocked()
	return s.retain
}

func (s *Store) readRetainLocked() {
	if s.retainPath == "" {
		return
	}
	st, err := os.Stat(s.retainPath)
	if err != nil || st.ModTime().Equal(s.retainMtime) {
		return
	}
	b, err := os.ReadFile(s.retainPath)
	if err != nil {
		return
	}
	s.retainMtime = st.ModTime()
	if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n > 0 {
		s.retain = clamp(n)
	}
}

// Hit 记录一次命中，用于按日累计域名 / 规则排行。
func (s *Store) Hit(host, rule string) {
	if host == "" && rule == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	today := s.dayLocked(time.Now())
	if host != "" {
		bump(today.Hosts, host)
	}
	if rule != "" {
		bump(today.Rules, rule)
	}
}

func bump(m map[string]uint64, k string) {
	if _, ok := m[k]; ok || len(m) < maxKeysPerDay {
		m[k]++
	}
}

func (s *Store) dayLocked(t time.Time) *Day {
	key := t.Format(dateLayout)
	d, ok := s.days[key]
	if !ok {
		d = &Day{Hosts: map[string]uint64{}, Rules: map[string]uint64{}}
		s.days[key] = d
	}
	if d.Hosts == nil {
		d.Hosts = map[string]uint64{}
	}
	if d.Rules == nil {
		d.Rules = map[string]uint64{}
	}
	return d
}

// Sync 把内存累计值相对上次同步的增量写入“今天”的桶，并落盘。
func (s *Store) Sync(c Counters) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readRetainLocked()

	if !s.seeded {
		// 首次同步只建立基线，避免把启动前的历史值重复计入
		s.last = c
		s.seeded = true
		s.pruneLocked(time.Now())
		return nil
	}

	d := s.dayLocked(time.Now())
	d.Block += delta(c.Block, s.last.Block)
	d.SNIBlock += delta(c.SNIBlock, s.last.SNIBlock)
	d.BlockedURLs += delta(c.BlockedURLs, s.last.BlockedURLs)
	d.TotalURLs += delta(c.TotalURLs, s.last.TotalURLs)
	d.DNSBlock += delta(c.DNSBlock, s.last.DNSBlock)
	d.Rewrites += delta(c.Rewrites, s.last.Rewrites)
	d.CSSPages += delta(c.CSSPages, s.last.CSSPages)
	d.CSSRules += delta(c.CSSRules, s.last.CSSRules)
	d.SemPages += delta(c.SemPages, s.last.SemPages)
	d.SemDropped += delta(c.SemDropped, s.last.SemDropped)
	d.SemJSON += delta(c.SemJSON, s.last.SemJSON)
	d.SemCandidates += delta(c.SemCandidates, s.last.SemCandidates)
	d.SemShadow += delta(c.SemShadow, s.last.SemShadow)
	d.SemSkipped += delta(c.SemSkipped, s.last.SemSkipped)
	d.SemPrescreen += delta(c.SemPrescreen, s.last.SemPrescreen)
	d.SemStrong += delta(c.SemStrong, s.last.SemStrong)
	s.last = c
	s.pruneLocked(time.Now())
	return s.saveLocked()
}

func delta(cur, last uint64) uint64 {
	if cur > last {
		return cur - last
	}
	return 0
}

// pruneLocked 只保留最近 retain 天（含今天）。
func (s *Store) pruneLocked(now time.Time) {
	cut := now.AddDate(0, 0, -(s.retain - 1)).Format(dateLayout)
	for k := range s.days {
		if k < cut {
			delete(s.days, k)
		}
	}
}

// Pending 返回自上次 Sync 以来尚未写入按日桶的增量，供状态接口叠加，避免概览比实时值滞后。
func (s *Store) Pending(c Counters) Counters {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.seeded {
		return Counters{}
	}
	return Counters{
		Block:         delta(c.Block, s.last.Block),
		SNIBlock:      delta(c.SNIBlock, s.last.SNIBlock),
		BlockedURLs:   delta(c.BlockedURLs, s.last.BlockedURLs),
		TotalURLs:     delta(c.TotalURLs, s.last.TotalURLs),
		DNSBlock:      delta(c.DNSBlock, s.last.DNSBlock),
		Rewrites:      delta(c.Rewrites, s.last.Rewrites),
		CSSPages:      delta(c.CSSPages, s.last.CSSPages),
		CSSRules:      delta(c.CSSRules, s.last.CSSRules),
		SemPages:      delta(c.SemPages, s.last.SemPages),
		SemDropped:    delta(c.SemDropped, s.last.SemDropped),
		SemJSON:       delta(c.SemJSON, s.last.SemJSON),
		SemCandidates: delta(c.SemCandidates, s.last.SemCandidates),
		SemShadow:     delta(c.SemShadow, s.last.SemShadow),
		SemSkipped:    delta(c.SemSkipped, s.last.SemSkipped),
		SemPrescreen:  delta(c.SemPrescreen, s.last.SemPrescreen),
		SemStrong:     delta(c.SemStrong, s.last.SemStrong),
	}
}

// Save 无条件落盘，供退出前调用。
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0755); err != nil {
		return err
	}
	b, err := json.Marshal(struct {
		Days map[string]*Day `json:"days"`
	}{Days: s.days})
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Window 聚合最近 days 天的数据（days 超过当前的保留天数时按保留天数算）。
func (s *Store) Window(days int) Window {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readRetainLocked()

	if days <= 0 {
		days = s.retain
	}
	if days > s.retain {
		days = s.retain
	}
	now := time.Now()
	cut := now.AddDate(0, 0, -(days - 1)).Format(dateLayout)

	w := Window{Days: days}
	hosts := map[string]uint64{}
	rules := map[string]uint64{}
	since := ""
	for k, d := range s.days {
		if k < cut {
			continue
		}
		w.DaysCovered++
		if since == "" || k < since {
			since = k
		}
		w.Block += d.Block
		w.SNIBlock += d.SNIBlock
		w.BlockedURLs += d.BlockedURLs
		w.TotalURLs += d.TotalURLs
		w.DNSBlock += d.DNSBlock
		w.Rewrites += d.Rewrites
		w.CSSPages += d.CSSPages
		w.CSSRules += d.CSSRules
		w.SemPages += d.SemPages
		w.SemDropped += d.SemDropped
		w.SemJSON += d.SemJSON
		w.SemCandidates += d.SemCandidates
		w.SemShadow += d.SemShadow
		w.SemSkipped += d.SemSkipped
		w.SemPrescreen += d.SemPrescreen
		w.SemStrong += d.SemStrong
		for n, c := range d.Hosts {
			hosts[n] += c
		}
		for n, c := range d.Rules {
			rules[n] += c
		}
	}
	w.Since = since
	w.TopHosts = topN(hosts, 6)
	w.TopRules = topN(rules, 6)
	return w
}

func topN(m map[string]uint64, n int) []Item {
	items := make([]Item, 0, len(m))
	for k, v := range m {
		items = append(items, Item{Name: k, Count: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		return items[i].Name < items[j].Name
	})
	if len(items) > n {
		items = items[:n]
	}
	return items
}
