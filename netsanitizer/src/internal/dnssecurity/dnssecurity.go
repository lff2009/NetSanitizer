// Package dnssecurity 在 DNS 转发路径上做轻量安全观察。
//
// 设计目标：低流量家庭/小型办公环境可解释、可回滚。
// - 默认 shadow，只记录并写状态，不影响解析；
// - 只有 block 模式且分数达到 block_score 才返回 NXDOMAIN；
// - 只使用查询元数据，不保存域名解析内容；状态文件供 LuCI/CLI 读取。
package dnssecurity

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	actionAlert = "alert"
	actionBlock = "block"
)

type Config struct {
	Enabled    bool
	Mode       string // shadow / block
	Window     time.Duration
	BlockScore int
	AlertScore int
	MaxClients int
	StatusPath string
	EventPath  string
	// AllowParents 是不参与 DGA/隧道阻断的父域，仍保留观测。
	AllowParents []string
}

func DefaultConfig() Config {
	return Config{
		Enabled:    true,
		Mode:       "shadow",
		Window:     5 * time.Minute,
		BlockScore: 85,
		AlertScore: 65,
		MaxClients: 256,
		StatusPath: "/tmp/netsanitizer-security/dns.json",
		EventPath:  "/tmp/netsanitizer-security/events.jsonl",
		AllowParents: []string{
			// 常见系统/浏览器遥测与 CDN 父域：这些域更容易出现随机子域，
			// 但不应因为“看起来随机”被直接封禁。
			"google.com", "gstatic.com", "googleapis.com",
			"apple.com", "icloud.com", "microsoft.com", "windows.com",
			"cloudflare.com", "cloudfront.net", "akamai.net", "akamaized.net",
			"bing.com", "baidu.com", "qq.com", "tencent.com", "weixin.qq.com",
			"alibaba.com", "aliyun.com", "alicdn.com", "taobao.com", "tmall.com",
			// 运营商/云电脑：云电脑登录会查询大量 cloudpc.* 子域，
			// 高查询率 + 随机子域容易被 DNS 安全层误判；直通名单只覆盖 MITM，
			// 这里必须同步放行 DNS 安全层。
			"jd.com", "10086.cn", "189.cn", "10010.com",
			"bilibili.com", "hdslb.com", "iqiyi.com", "qiyi.com",
			"douyin.com", "bytedance.com", "byteimg.com", "snssdk.com",
		},
	}
}

type Decision struct {
	Block  bool
	Score  int
	Reason string
}

type queryEvent struct {
	At    time.Time
	Name  string
	QType uint16
}

type answerState struct {
	Public  bool
	Private bool
	Updated time.Time
}

type clientState struct {
	Name      string
	Queries   []queryEvent
	Subs      map[string]map[string]time.Time
	Answers   map[string]*answerState
	Total     uint64
	NX        uint64
	Alerts    uint64
	Blocks    uint64
	LastScore int
	LastWhy   string
	LastHost  string
	LastAt    time.Time
	lastEvent map[string]time.Time
}

func newClient(name string) *clientState {
	return &clientState{
		Name:      name,
		Subs:      map[string]map[string]time.Time{},
		Answers:   map[string]*answerState{},
		lastEvent: map[string]time.Time{},
	}
}

type Monitor struct {
	cfg Config

	mu      sync.Mutex
	clients map[string]*clientState
	started time.Time

	queries uint64
	alerts  uint64
	blocks  uint64
	skipped uint64

	eventsMu sync.Mutex
	events   *os.File

	flushMu sync.Mutex
}

func New(cfg Config) *Monitor {
	if cfg.Window <= 0 {
		cfg.Window = 5 * time.Minute
	}
	if cfg.BlockScore <= 0 || cfg.BlockScore > 100 {
		cfg.BlockScore = 85
	}
	if cfg.AlertScore <= 0 || cfg.AlertScore >= cfg.BlockScore {
		cfg.AlertScore = cfg.BlockScore - 20
	}
	if cfg.MaxClients <= 0 {
		cfg.MaxClients = 256
	}
	if cfg.Mode != "block" {
		cfg.Mode = "shadow"
	}
	if cfg.StatusPath == "" {
		cfg.StatusPath = "/tmp/netsanitizer-security/dns.json"
	}
	if cfg.EventPath == "" {
		cfg.EventPath = "/tmp/netsanitizer-security/events.jsonl"
	}
	m := &Monitor{
		cfg:     cfg,
		clients: map[string]*clientState{},
		started: time.Now(),
	}
	if cfg.Enabled && cfg.EventPath != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.EventPath), 0o755); err == nil {
			if f, err := os.OpenFile(cfg.EventPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
				m.events = f
			}
		}
	}
	return m
}

// Start 周期落盘状态；进程退出时由操作系统回收文件句柄。
func (m *Monitor) Start() {
	if m == nil || !m.cfg.Enabled {
		return
	}
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for range t.C {
		m.Flush()
	}
}

func (m *Monitor) Enabled() bool { return m != nil && m.cfg.Enabled }

// Query 在向递归上游发起查询前调用。返回 block=true 时由 DNS 层返回 NXDOMAIN。
func (m *Monitor) Query(name string, qtype uint16, client string) Decision {
	if m == nil || !m.cfg.Enabled {
		return Decision{}
	}
	name = normalizeName(name)
	if name == "" {
		return Decision{}
	}
	client = normalizeClient(client)
	now := time.Now()

	m.mu.Lock()
	cs := m.client(client)
	if cs == nil {
		m.mu.Unlock()
		return Decision{}
	}
	cs.Total++
	m.queries++
	cs.Queries = append(cs.Queries, queryEvent{At: now, Name: name, QType: qtype})
	pruneQueries(cs, now, m.cfg.Window)
	parent, sub := splitName(name)
	cs.Subs = observeSub(cs.Subs, parent, sub, now, m.cfg.Window)

	score, reasons := m.scoreLocked(cs, name, qtype, now)
	d := m.finishLocked(cs, name, qtype, client, score, reasons, now)
	m.mu.Unlock()
	m.record(client, name, qtype, d, now)
	return d
}

// Answer 在收到上游/缓存应答后调用。用于发现同一域名同时返回公网与内网地址
// 的 DNS rebinding 行为，以及在返回前阻断高置信度应答。
func (m *Monitor) Answer(name string, qtype uint16, client string, rcode int, ips []string) Decision {
	if m == nil || !m.cfg.Enabled {
		return Decision{}
	}
	name = normalizeName(name)
	if name == "" {
		return Decision{}
	}
	client = normalizeClient(client)
	now := time.Now()

	m.mu.Lock()
	cs := m.client(client)
	if cs == nil {
		m.mu.Unlock()
		return Decision{}
	}
	if rcode == 3 {
		cs.NX++
	}
	if qtype == 1 || qtype == 28 {
		st := cs.Answers[name]
		if st == nil {
			st = &answerState{}
			cs.Answers[name] = st
		}
		st.Updated = now
		for _, raw := range ips {
			ip := net.ParseIP(strings.TrimSpace(raw))
			if ip == nil {
				continue
			}
			if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				st.Private = true
			} else {
				st.Public = true
			}
		}
	}
	pruneAnswers(cs, now, m.cfg.Window)

	score, reasons := m.scoreLocked(cs, name, qtype, now)
	d := m.finishLocked(cs, name, qtype, client, score, reasons, now)
	m.mu.Unlock()
	if d.Score >= m.cfg.AlertScore {
		m.record(client, name, qtype, d, now)
	}
	return d
}

func (m *Monitor) client(name string) *clientState {
	if cs, ok := m.clients[name]; ok {
		return cs
	}
	if len(m.clients) >= m.cfg.MaxClients {
		// 低流量场景直接淘汰最久未活动的客户端，避免无界增长。
		var oldestKey string
		var oldest time.Time
		for k, cs := range m.clients {
			if oldest.IsZero() || (!cs.LastAt.IsZero() && cs.LastAt.Before(oldest)) {
				oldestKey, oldest = k, cs.LastAt
			}
		}
		if oldestKey != "" {
			delete(m.clients, oldestKey)
		}
	}
	cs := newClient(name)
	m.clients[name] = cs
	return cs
}

func (m *Monitor) scoreLocked(cs *clientState, name string, qtype uint16, now time.Time) (int, []string) {
	score := 0
	var reasons []string
	add := func(n int, why string) {
		if n <= 0 {
			return
		}
		score += n
		if why != "" {
			reasons = append(reasons, why)
		}
	}

	windowMin := m.cfg.Window.Minutes()
	if windowMin <= 0 {
		windowMin = 1
	}
	rate := float64(len(cs.Queries)) / windowMin
	switch {
	case rate >= 300:
		add(45, fmt.Sprintf("query-rate:%.0f/min", rate))
	case rate >= 150:
		add(25, fmt.Sprintf("query-rate:%.0f/min", rate))
	case rate >= 80:
		add(8, fmt.Sprintf("query-rate:%.0f/min", rate))
	}

	parent, sub := splitName(name)
	uniq, avgLen, maxEnt := parentStats(cs.Subs[parent], now, m.cfg.Window)
	// 单标签 DGA：长度、熵、元音比例同时异常才计分。
	labelEnt := entropy(sub)
	vowel := vowelRatio(sub)
	if len(sub) >= 10 && labelEnt >= 3.3 && vowel < 0.28 {
		add(35, fmt.Sprintf("dga-label:ent=%.1f,vowel=%.0f%%", labelEnt, vowel*100))
	} else if len(sub) >= 16 && labelEnt >= 3.6 {
		add(15, "random-label")
	}

	// DNS 隧道/批量随机子域：唯一子域数、平均长度、熵三个条件同时满足。
	if uniq >= 25 && avgLen >= 16 && maxEnt >= 3.5 {
		why := fmt.Sprintf("dns-tunnel:subs=%d,avg=%.0f", uniq, avgLen)
		if qtype == 16 { // TXT 更可疑
			add(60, why+",txt")
		} else if rate >= 80 {
			add(55, why)
		} else {
			add(40, why)
		}
	} else if uniq >= 18 && avgLen >= 18 && maxEnt >= 3.8 {
		add(30, fmt.Sprintf("dns-subdomain-burst:subs=%d", uniq))
	}

	if cs.Total >= 20 {
		nxRatio := float64(cs.NX) / float64(cs.Total)
		if nxRatio >= 0.70 {
			add(20, fmt.Sprintf("nxdomain-ratio:%.0f%%", nxRatio*100))
		} else if nxRatio >= 0.50 {
			add(10, fmt.Sprintf("nxdomain-ratio:%.0f%%", nxRatio*100))
		}
	}

	if st := cs.Answers[name]; st != nil && st.Public && st.Private && !localName(name) {
		add(90, "dns-rebinding:public+private")
	}

	if m.allowParent(parent) {
		// 父域白名单只降低启发式误报，不隐藏 rebinding 证据。
		if score > 0 {
			reasons = append(reasons, "allow-parent")
		}
		score -= 25
		if score < 0 {
			score = 0
		}
	}
	if score > 100 {
		score = 100
	}
	return score, reasons
}

func (m *Monitor) finishLocked(cs *clientState, name string, qtype uint16, client string, score int, reasons []string, now time.Time) Decision {
	why := strings.Join(reasons, "; ")
	if why == "" {
		why = "signal"
	}
	cs.LastScore = score
	cs.LastWhy = why
	cs.LastHost = name
	cs.LastAt = now

	if score >= m.cfg.BlockScore && m.cfg.Mode == "block" && !m.allowParent(splitParent(name)) {
		cs.Blocks++
		m.blocks++
		return Decision{Block: true, Score: score, Reason: why}
	}
	if score >= m.cfg.AlertScore {
		return Decision{Score: score, Reason: why}
	}
	return Decision{Score: score, Reason: why}
}

func (m *Monitor) record(client, name string, qtype uint16, d Decision, now time.Time) {
	if d.Score < m.cfg.AlertScore || m.events == nil {
		return
	}
	m.mu.Lock()
	cs := m.clients[client]
	if cs == nil {
		m.mu.Unlock()
		return
	}
	// 同一客户端 30 秒内只落一条事件，避免隧道/扫描把 JSONL 写爆。
	if last, ok := cs.lastEvent["event"]; ok && now.Sub(last) < 30*time.Second {
		m.mu.Unlock()
		return
	}
	cs.lastEvent["event"] = now
	cs.Alerts++
	m.alerts++
	m.mu.Unlock()
	action := actionAlert
	if d.Block {
		action = actionBlock
	}
	m.eventsMu.Lock()
	defer m.eventsMu.Unlock()
	b, err := json.Marshal(map[string]any{
		"time":   now.Format(time.RFC3339),
		"engine": "dns-security",
		"client": client,
		"host":   name,
		"qtype":  qtype,
		"score":  d.Score,
		"action": action,
		"reason": d.Reason,
	})
	if err != nil {
		return
	}
	_, _ = m.events.Write(append(b, '\n'))
}

func (m *Monitor) allowParent(parent string) bool {
	parent = strings.TrimSuffix(strings.ToLower(parent), ".")
	for _, allow := range m.cfg.AllowParents {
		allow = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(allow)), ".")
		if allow == "" {
			continue
		}
		if parent == allow || strings.HasSuffix(parent, "."+allow) {
			return true
		}
	}
	return false
}

type Top struct {
	Client  string `json:"client"`
	Score   int    `json:"score"`
	Reason  string `json:"reason,omitempty"`
	Host    string `json:"host,omitempty"`
	Queries uint64 `json:"queries"`
	Alerts  uint64 `json:"alerts"`
	Blocks  uint64 `json:"blocks"`
}

type Status struct {
	Running    bool      `json:"running"`
	Enabled    bool      `json:"enabled"`
	Mode       string    `json:"mode"`
	WindowSec  int       `json:"window_sec"`
	BlockScore int       `json:"block_score"`
	AlertScore int       `json:"alert_score"`
	Queries    uint64    `json:"queries"`
	Alerts     uint64    `json:"alerts"`
	Blocks     uint64    `json:"blocks"`
	Clients    int       `json:"clients"`
	Top        []Top     `json:"top"`
	StartedAt  time.Time `json:"started_at"`
	UpdatedAt  time.Time `json:"updated_at"`
	Note       string    `json:"note,omitempty"`
}

func (m *Monitor) Status() Status {
	if m == nil {
		return Status{Running: false, Enabled: false, UpdatedAt: time.Now()}
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{
		Running:    m.cfg.Enabled,
		Enabled:    m.cfg.Enabled,
		Mode:       m.cfg.Mode,
		WindowSec:  int(m.cfg.Window.Seconds()),
		BlockScore: m.cfg.BlockScore,
		AlertScore: m.cfg.AlertScore,
		Queries:    m.queries,
		Alerts:     m.alerts,
		Blocks:     m.blocks,
		Clients:    len(m.clients),
		StartedAt:  m.started,
		UpdatedAt:  now,
	}
	if !m.cfg.Enabled {
		st.Note = "disabled"
	}
	for _, cs := range m.clients {
		if cs.LastScore <= 0 && cs.Alerts == 0 {
			continue
		}
		st.Top = append(st.Top, Top{
			Client:  cs.Name,
			Score:   cs.LastScore,
			Reason:  cs.LastWhy,
			Host:    cs.LastHost,
			Queries: cs.Total,
			Alerts:  cs.Alerts,
			Blocks:  cs.Blocks,
		})
	}
	sort.Slice(st.Top, func(i, j int) bool {
		if st.Top[i].Score != st.Top[j].Score {
			return st.Top[i].Score > st.Top[j].Score
		}
		return st.Top[i].Alerts > st.Top[j].Alerts
	})
	if len(st.Top) > 8 {
		st.Top = st.Top[:8]
	}
	return st
}

func (m *Monitor) Flush() {
	if m == nil || !m.cfg.Enabled || m.cfg.StatusPath == "" {
		return
	}
	m.flushMu.Lock()
	defer m.flushMu.Unlock()
	st := m.Status()
	b, err := json.MarshalIndent(&st, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(m.cfg.StatusPath), 0o755); err != nil {
		return
	}
	tmp := m.cfg.StatusPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, m.cfg.StatusPath)
}

func pruneQueries(cs *clientState, now time.Time, window time.Duration) {
	cut := now.Add(-window)
	i := 0
	for i < len(cs.Queries) && cs.Queries[i].At.Before(cut) {
		i++
	}
	if i > 0 {
		cs.Queries = cs.Queries[i:]
	}
	if len(cs.Queries) > 512 {
		cs.Queries = cs.Queries[len(cs.Queries)-512:]
	}
}

func observeSub(subs map[string]map[string]time.Time, parent, sub string, now time.Time, window time.Duration) map[string]map[string]time.Time {
	if parent == "" || sub == "" {
		return subs
	}
	set := subs[parent]
	if set == nil {
		if len(subs) >= 128 {
			for k := range subs {
				delete(subs, k)
				break
			}
		}
		set = map[string]time.Time{}
		subs[parent] = set
	}
	set[sub] = now
	for k, at := range set {
		if now.Sub(at) > window {
			delete(set, k)
		}
	}
	if len(set) == 0 {
		delete(subs, parent)
	}
	return subs
}

func pruneAnswers(cs *clientState, now time.Time, window time.Duration) {
	for name, st := range cs.Answers {
		if now.Sub(st.Updated) > window {
			delete(cs.Answers, name)
		}
	}
	if len(cs.Answers) > 256 {
		for name := range cs.Answers {
			delete(cs.Answers, name)
			if len(cs.Answers) <= 256 {
				break
			}
		}
	}
}

func parentStats(set map[string]time.Time, now time.Time, window time.Duration) (int, float64, float64) {
	if len(set) == 0 {
		return 0, 0, 0
	}
	n := 0
	totalLen := 0
	maxEnt := 0.0
	for sub, at := range set {
		if now.Sub(at) > window {
			continue
		}
		n++
		totalLen += len(sub)
		if e := entropy(sub); e > maxEnt {
			maxEnt = e
		}
	}
	if n == 0 {
		return 0, 0, 0
	}
	return n, float64(totalLen) / float64(n), maxEnt
}

func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	for _, r := range strings.ToLower(s) {
		counts[r]++
	}
	n := float64(len(s))
	var e float64
	for _, c := range counts {
		p := float64(c) / n
		e -= p * math.Log2(p)
	}
	return e
}

func vowelRatio(s string) float64 {
	if s == "" {
		return 0
	}
	v := 0
	letters := 0
	for _, r := range strings.ToLower(s) {
		if r < 'a' || r > 'z' {
			continue
		}
		letters++
		switch r {
		case 'a', 'e', 'i', 'o', 'u':
			v++
		}
	}
	if letters == 0 {
		return 1
	}
	return float64(v) / float64(letters)
}

func normalizeName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

func normalizeClient(client string) string {
	client = strings.TrimSpace(client)
	if client == "" {
		return "unknown"
	}
	return client
}

func splitName(name string) (parent, sub string) {
	name = normalizeName(name)
	if name == "" {
		return "", ""
	}
	parts := strings.Split(name, ".")
	if len(parts) == 1 {
		return name, name
	}
	sub = parts[0]
	if len(parts) >= 2 {
		parent = strings.Join(parts[len(parts)-2:], ".")
	}
	return parent, sub
}

func splitParent(name string) string {
	parent, _ := splitName(name)
	return parent
}

func localName(name string) bool {
	name = normalizeName(name)
	for _, suffix := range []string{".local", ".lan", ".home.arpa", ".internal"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

// QueryHook 适配 dnsstrip 的查询钩子：只有在 block 模式且高置信时才返回 true。
func (m *Monitor) QueryHook(name string, qtype uint16, client string) (string, bool) {
	d := m.Query(name, qtype, client)
	if !d.Block {
		return "", false
	}
	return "security:" + d.Reason, true
}

// AnswerHook 适配 dnsstrip 的应答钩子，用于 DNS rebinding 返回前阻断。
func (m *Monitor) AnswerHook(name string, qtype uint16, client string, rcode int, ips []string) (string, bool) {
	d := m.Answer(name, qtype, client, rcode, ips)
	if !d.Block {
		return "", false
	}
	return "security:" + d.Reason, true
}
