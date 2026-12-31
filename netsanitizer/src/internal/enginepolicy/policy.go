// Package enginepolicy 管理 DFI/IPS/YARA 等引擎产出的候选规则。
//
// 它的职责不是直接改 rules.d，而是把“发现了什么、验证了几次、是否
// 可以进入人工复核”持久化下来。真正写入规则目录必须走显式的
// Promote/导出流程，避免引擎自己把误报变成阻断规则。
package enginepolicy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// State 是候选规则的生命周期。
type State string

const (
	StateVerified  State = "verified"  // DFI/IPS 单次或低置信命中
	StateConfirmed State = "confirmed" // 多次命中且没有放行/负样本
	StatePromoted  State = "promoted"  // 人工确认，可导出为规则
	StateRejected  State = "rejected"  // 人工拒绝或观察期内误报
)

// Entry 是一条跨引擎候选。Key 稳定，便于 LuCI 和 CLI 引用。
type Entry struct {
	Key         string  `json:"key"`
	Engine      string  `json:"engine"`
	Scope       string  `json:"scope,omitempty"` // host/url
	Host        string  `json:"host"`
	Path        string  `json:"path,omitempty"`
	Rule        string  `json:"rule,omitempty"`
	State       State   `json:"state"`
	Score       int     `json:"score"`
	Probability float64 `json:"probability"`
	Hits        uint64  `json:"hits"`
	Allows      uint64  `json:"allows"`
	Ready       bool    `json:"ready"`
	// Promotable 表示该候选能生成安全的网络过滤规则。semantic 等只提供
	// 页面证据的引擎没有可阻断目标，不能晋级成整域规则。
	Promotable bool              `json:"promotable,omitempty"`
	Reason     string            `json:"reason,omitempty"`
	Sources    []string          `json:"sources,omitempty"`
	SourceHits map[string]uint64 `json:"source_hits,omitempty"`
	// DayHits 按 YYYY-MM-DD 记录命中，用于“连续 N 天命中”的自动毕业门。
	DayHits   map[string]uint64 `json:"day_hits,omitempty"`
	Auto      bool              `json:"auto,omitempty"`
	AutoAt    time.Time         `json:"auto_at,omitempty"`
	FirstSeen time.Time         `json:"first_seen"`
	LastSeen  time.Time         `json:"last_seen"`
	UpdatedAt time.Time         `json:"updated_at"`
}

// Snapshot 是状态页读取的稳定视图；Entries 只返回有限条，避免 status.json 膨胀。
type Snapshot struct {
	Total       int       `json:"total"`
	Verified    int       `json:"verified"`
	Confirmed   int       `json:"confirmed"`
	Promoted    int       `json:"promoted"`
	Auto        int       `json:"auto"`
	AutoToday   int       `json:"auto_today"`
	Rejected    int       `json:"rejected"`
	Ready       int       `json:"ready"`
	MultiSource int       `json:"multi_source"`
	Entries     []Entry   `json:"entries,omitempty"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`
}

type file struct {
	Version int                  `json:"version"`
	Entries []Entry              `json:"entries"`
	AutoLog map[string]time.Time `json:"auto_log,omitempty"`
}

// Store 是单进程内共享的候选表；Save 由后台定时器合并写入。
type Store struct {
	mu       sync.Mutex
	path     string
	entries  map[string]*Entry
	autoLog  map[string]time.Time
	dirty    bool
	lastErr  string
	lastMod  time.Time
	updated  time.Time
	readOnly bool
}

func New(path string) *Store {
	return &Store{path: path, entries: map[string]*Entry{}, autoLog: map[string]time.Time{}, updated: time.Now()}
}

// NewReadOnly 用于多实例部署中的非 0 号实例：它仍然加载、观察和向 UI
// 暴露候选，但不落盘，避免多个 netsanitizerd 用固定 .tmp 路径互相覆盖。
func NewReadOnly(path string) *Store {
	s := New(path)
	s.readOnly = true
	return s
}

func (s *Store) Path() string { return s.path }

// Load 读取旧候选。文件不存在不是错误，首次运行从空表开始。
func (s *Store) Load() error {
	if s == nil || s.path == "" {
		return nil
	}
	return s.loadReplace()
}

// ReloadIfChanged 在文件 mtime 比本进程最后一次 Load/Save 更新时，整体
// 替换内存表。这样 LuCI/CLI 的 promote/reject/编辑规则可以即时生效，
// 又不会在每次定时 Save 后重复累加 SourceHits。
func (s *Store) ReloadIfChanged() bool {
	if s == nil || s.path == "" {
		return false
	}
	st, err := os.Stat(s.path)
	if err != nil {
		return false
	}
	s.mu.Lock()
	last := s.lastMod
	s.mu.Unlock()
	if !last.IsZero() && !st.ModTime().After(last) {
		return false
	}
	return s.loadReplace() == nil
}

func (s *Store) loadReplace() error {
	b, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("parse %s: %w", s.path, err)
	}
	entries := make(map[string]*Entry, len(f.Entries))
	for _, e := range f.Entries {
		e.Host = normalizeHost(e.Host)
		if e.Host == "" {
			continue
		}
		if len(e.Sources) == 0 {
			e.Sources = sourceSet(e.Engine)
		}
		if e.SourceHits == nil {
			e.SourceHits = map[string]uint64{}
			if e.Engine != "" && e.Hits > 0 {
				e.SourceHits[strings.ToLower(strings.TrimSpace(e.Engine))] = e.Hits
			}
		}
		if e.DayHits == nil {
			e.DayHits = map[string]uint64{}
		}
		e.Key = CanonicalKey(e.Scope, e.Host, e.Path)
		if old := entries[e.Key]; old != nil {
			mergeLoaded(old, &e)
			continue
		}
		copy := e
		entries[copy.Key] = &copy
	}
	var mod time.Time
	if st, statErr := os.Stat(s.path); statErr == nil {
		mod = st.ModTime()
	}
	s.mu.Lock()
	s.entries = entries
	if f.AutoLog != nil {
		s.autoLog = f.AutoLog
	} else if s.autoLog == nil {
		s.autoLog = map[string]time.Time{}
	}
	s.dirty = false
	s.updated = time.Now()
	s.lastMod = mod
	s.mu.Unlock()
	return nil
}

// Observe 记录一次引擎命中。verified 连续命中 3 次后自动进入 confirmed；
// 但 promoted/rejected 是人工状态，不会被自动覆盖。
func (s *Store) Observe(engine, scope, host, path, rule, state string, score int, prob float64, reason string) {
	if s == nil {
		return
	}
	host = normalizeHost(host)
	if host == "" {
		return
	}
	if why := candidateNoiseReason(host, path); why != "" {
		// 图片/字体/媒体分片被“拦”只会让页面缺图缺字、播放失败，没有任何过滤
		// 收益；测试域名则是自测数据误入生产候选池。这类候选根本不入池，
		// 否则人工复核会被噪音淹没（曾出现 woff2 字体、用户头像、优酷分片）。
		return
	}
	if scope == "" {
		scope = "host"
	}
	if state == "" {
		state = string(StateVerified)
	}
	engine = strings.ToLower(strings.TrimSpace(engine))
	key := CanonicalKey(scope, host, path)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[key]
	if e == nil {
		e = &Entry{Key: key, Engine: engine, Scope: scope, Host: host, Path: path,
			Rule: rule, State: StateVerified, Score: score, Probability: prob,
			Reason: reason, Sources: sourceSet(engine),
			SourceHits: map[string]uint64{}, FirstSeen: now, LastSeen: now}
		if evidenceOnlyEngine(engine) {
			// YARA/HLS/semantic/IPS 的内部标签只是内容证据，不能成为
			// 独立的网络规则候选。若已有 DFI 等候选，下面仍会继续补充
			// Sources/SourceHits，保留多引擎仲裁价值。
			if _, ok := e.ruleFor(); !ok {
				return
			}
		}
		s.entries[key] = e
	}
	if e.Engine == "" {
		e.Engine = engine
	}
	if !hasSource(e, engine) {
		e.Sources = append(e.Sources, engine)
	}
	if e.SourceHits == nil {
		e.SourceHits = map[string]uint64{}
	}
	e.SourceHits[engine]++
	if e.State != StatePromoted && e.State != StateRejected {
		e.State = nextMonotonicState(e.State, parseState(state))
	}
	status := strings.ToLower(strings.TrimSpace(state))
	if status == "allow" || status == "pass" || status == "exception" {
		// 同一候选被明确放行过，说明它不能自动 ready；Allows 也是 isReady 的保护位。
		e.Allows++
		e.Ready = false
	}
	e.Hits++
	if e.DayHits == nil {
		e.DayHits = map[string]uint64{}
	}
	day := now.Format("2006-01-02")
	e.DayHits[day]++
	trimDayHits(e.DayHits, now, 14)
	e.LastSeen = now
	e.UpdatedAt = now
	if score > e.Score {
		e.Score = score
	}
	if prob > e.Probability {
		e.Probability = prob
	}
	if rule != "" {
		// 同一 host/path 可能先由 DFI 写入 ||host^，再被 YARA/IPS 的
		// 内部标签覆盖。只有“能安全导出”的规则才允许替换已有有效规则，
		// 否则保留先到的可执行规则。
		newOK := validPolicyRule(rule, e.Host)
		oldOK := validPolicyRule(e.Rule, e.Host)
		if newOK || !oldOK {
			e.Rule = rule
		}
	}
	if reason != "" {
		e.Reason = reason
	}
	if e.State == StateVerified && e.Hits >= 3 {
		e.State = StateConfirmed
	}
	e.Ready = e.isReady(now)
	s.dirty = true
	s.updated = now
}

func (e *Entry) isReady(now time.Time) bool {
	if e == nil || e.State != StateConfirmed && e.State != StatePromoted {
		return false
	}
	if e.Allows > 0 || e.Hits < 2 {
		return false
	}
	if !e.LastSeen.IsZero() && now.Sub(e.LastSeen) > 24*time.Hour {
		return false
	}
	// 只有能生成“只针对该 host/路径”的规则时才算可复核。semantic 的
	// semantic-html/semantic-json 只是证据标签，不是过滤器语法。
	if _, ok := e.ruleFor(); !ok {
		return false
	}
	// 整站（无 path）候选必须带词法/多引擎证据，否则一个流量异常就能把整个
	// 网站关掉。bbs.kafan.cn 曾以“突发下载 1.95x / 播放间隙 30719ms”进入
	// confirmed，这种证据只能说明流量形态异常。
	if e.Scope == "host" && strings.TrimSpace(e.Path) == "" && !hostwideEvidenceOK(e) {
		return false
	}
	// 静态资源/测试域名不能变成阻断规则，人工和自动两条路都要挡。
	if candidateNoiseReason(e.Host, e.Path) != "" {
		return false
	}
	return true
}

// candidateNoiseReason 判断某条候选是否属于不该进入人工复核池的噪声。
//
// 拦一个 .woff2 字体、一张头像、一段视频分片，结果只会是页面缺字、头像裂开、
// 视频播不动，没有任何过滤收益；测试域名（probe.local、test.example.com）
// 则说明自测数据混进了生产候选池。
func candidateNoiseReason(host, path string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return "empty-host"
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return "test-domain"
	}
	for _, suf := range []string{".local", ".test", ".invalid", ".example", ".example.com", ".example.net", ".example.org"} {
		if strings.HasSuffix(h, suf) {
			return "test-domain"
		}
	}
	p := strings.ToLower(strings.TrimSpace(path))
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if mediaSegmentName(p) {
		return "media-segment"
	}
	for _, ext := range []string{
		".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico", ".bmp",
		".woff", ".woff2", ".ttf", ".otf", ".eot",
		".mp4", ".m4s", ".ts", ".mp3", ".m4a", ".aac", ".flac", ".webm", ".mkv", ".flv", ".mov",
		".css", ".map",
	} {
		if strings.HasSuffix(p, ext) {
			return "static-asset"
		}
	}
	return ""
}

// mediaSegmentName 识别“长十六进制串”形式的媒体分片名。
// 优酷/TX/爱奇艺的分片形如 67756D60.../0500CC00006B097B...-5345-4D98-...，
// 这类路径没有任何扩展名，只能靠十六进制串特征识别。
func mediaSegmentName(p string) bool {
	run := 0
	hasAlpha := false
	for i := 0; i < len(p); i++ {
		c := p[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			run = 0
			hasAlpha = false
			continue
		}
		run++
		if c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' {
			hasAlpha = true
		}
		if run >= 32 && hasAlpha {
			return true
		}
	}
	return false
}

// hostwideEvidenceOK 判断整站（无 path）候选是否带足证据。
//
// 整站封禁的代价是一个域名下所有服务全断。DFI 的“体量差/突发下载/播放间隙”
// 只是流量关联，不是广告证据——bbs.kafan.cn 就是这样进的候选池。所以整站
// 候选必须满足其一：域名本身带广告语义标签，或除 dfi 之外还有别的引擎背书。
func hostwideEvidenceOK(e *Entry) bool {
	if e == nil {
		return false
	}
	for _, label := range strings.Split(strings.ToLower(e.Host), ".") {
		switch label {
		case "ad", "ads", "adx", "adv", "adserver", "doubleclick", "gg":
			return true
		}
		if strings.HasPrefix(label, "ad-") || strings.HasPrefix(label, "ad_") ||
			strings.HasSuffix(label, "-ad") || strings.HasSuffix(label, "-ads") {
			return true
		}
	}
	for _, s := range e.Sources {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "", "dfi", "hls", "semantic", "yara", "ips", "c2":
			// 这几类都是“从流量/内容形态推断”，不是词法证据。
			continue
		default:
			return true
		}
	}
	return false
}

// PruneNoise 清理候选池里的静态资源噪声，并把缺少证据的整站候选判为拒绝。
// 人工 promoted/rejected 状态一律保留，不覆盖人的决定。
func (s *Store) PruneNoise() (removed, rejected int) {
	if s == nil {
		return 0, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, e := range s.entries {
		if e == nil || e.State == StatePromoted || e.State == StateRejected {
			continue
		}
		if candidateNoiseReason(e.Host, e.Path) != "" {
			delete(s.entries, k)
			removed++
			continue
		}
		if e.Scope == "host" && strings.TrimSpace(e.Path) == "" && !hostwideEvidenceOK(e) {
			e.State = StateRejected
			e.Ready = false
			e.Promotable = false
			if !strings.Contains(e.Reason, "整站候选缺少词法证据") {
				if e.Reason != "" {
					e.Reason += "; "
				}
				e.Reason += "整站候选缺少词法证据，已自动拒绝"
			}
			rejected++
		}
	}
	return removed, rejected
}

func evidenceOnlyEngine(engine string) bool {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "semantic", "yara", "hls", "ips", "c2":
		return true
	default:
		return false
	}
}

// PruneEvidenceOnly 清理历史上由内容型引擎创建、且无法生成安全网络规则
// 的伪候选。人工 promoted/rejected 状态保留；携带合法规则的条目也保留。
func (s *Store) PruneEvidenceOnly() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, e := range s.entries {
		if e == nil || !evidenceOnlyEngine(e.Engine) {
			continue
		}
		if e.State == StatePromoted || e.State == StateRejected {
			continue
		}
		if _, ok := e.ruleFor(); ok {
			continue
		}
		delete(s.entries, k)
		n++
	}
	if n > 0 {
		s.dirty = true
		s.updated = time.Now()
	}
	return n
}

// PruneSemanticEvidence 保留旧内部接口；现在同时清理 YARA/HLS/IPS 等
// 同类内容证据，避免换一类引擎又产生永久 ready=false 的候选。
func (s *Store) PruneSemanticEvidence() int { return s.PruneEvidenceOnly() }

// PromoteWithReason 是人工确认的带原因版本。晋级前必须能生成安全规则，
// 否则拒绝，避免把 semantic 页面证据升级成整域阻断。
func (s *Store) PromoteWithReason(key string) error {
	if s == nil {
		return fmt.Errorf("nil store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[key]
	if e == nil {
		return fmt.Errorf("candidate not found")
	}
	if _, ok := e.ruleFor(); !ok {
		return fmt.Errorf("candidate %s has no safe network rule (engine=%s scope=%s path=%s)",
			key, e.Engine, e.Scope, e.Path)
	}
	if e.Hits < 1 {
		return fmt.Errorf("candidate %s has no observed traffic (hits=0); refuse to promote", key)
	}
	e.State = StatePromoted
	e.Ready = true
	e.Promotable = true
	e.UpdatedAt = time.Now()
	s.dirty = true
	return nil
}

// Promote 是人工确认；只改候选状态，不写规则目录。
func (s *Store) Promote(key string) bool { return s.PromoteWithReason(key) == nil }

// Reject 是人工拒绝，后续同一 host 仍有命中也不会自动回到 confirmed。
func (s *Store) Reject(key string) bool { return s.setState(key, StateRejected) }

// SetRule 修改一条已晋级候选的导出规则。只允许单行文本，避免把多行
// 规则直接注入导出文件；空规则、未晋级条目均拒绝。
func (s *Store) SetRule(q, rule string) (string, error) {
	if s == nil {
		return "", fmt.Errorf("nil store")
	}
	key, ok := s.Find(q)
	if !ok {
		return "", fmt.Errorf("candidate not found")
	}
	rule = strings.TrimSpace(rule)
	if rule == "" {
		return "", fmt.Errorf("empty rule")
	}
	if len(rule) > 2048 || strings.ContainsAny(rule, "\r\n") {
		return "", fmt.Errorf("rule must be one line and <= 2048 bytes")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[key]
	if e == nil {
		return "", fmt.Errorf("candidate not found")
	}
	if e.State != StatePromoted {
		return "", fmt.Errorf("candidate is not promoted")
	}
	if !validPolicyRule(rule, e.Host) {
		return "", fmt.Errorf("rule must target candidate host %q with ||host... or |http(s)://host...", e.Host)
	}
	e.Rule = rule
	e.UpdatedAt = time.Now()
	e.Ready = e.isReady(time.Now())
	e.Promotable = true
	s.dirty = true
	return key, nil
}

func (s *Store) setState(key string, state State) bool {
	if s == nil || key == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[key]
	if e == nil {
		return false
	}
	e.State = state
	e.Ready = state == StatePromoted || e.isReady(time.Now())
	e.UpdatedAt = time.Now()
	s.dirty = true
	return true
}

// RuleFor 返回可安全导出的规则。优先级：
//  1. 引擎给出的、确实指向该 host 的过滤规则（如 ||host^）；
//  2. DFI 的 host 级候选可生成 ||host^；
//  3. 其它情况返回空串，表示该候选只能作为证据，不能晋级成网络规则。
//
// 绝不能把 semantic-html/semantic-json 或 HLS 的 spec 标签当规则导出，
// 也不能把只命中某个路径的候选外扩成整域规则。
func (e Entry) RuleFor() string {
	r, _ := e.ruleFor()
	return r
}

func (e *Entry) ruleFor() (string, bool) {
	if e == nil {
		return "", false
	}
	host := normalizeHost(e.Host)
	if host == "" {
		return "", false
	}
	engine := strings.ToLower(strings.TrimSpace(e.Engine))
	if engine == "" && len(e.Sources) > 0 {
		engine = strings.ToLower(strings.TrimSpace(e.Sources[0]))
	}
	scope := strings.ToLower(strings.TrimSpace(e.Scope))
	if scope == "" {
		scope = "host"
	}
	if r := strings.TrimSpace(e.Rule); r != "" {
		if validPolicyRule(r, host) {
			// host 级规则不能用于只命中某个路径的候选，否则 /osjson.aspx
			// 会被外扩成整个 www.bing.com。
			if strings.TrimSpace(e.Path) != "" && hostOnlyRule(r, host) {
				return "", false
			}
			return r, true
		}
		// 多引擎合并时 DFI 的有效规则可能被 semantic/yara 的内部标签覆盖。
		// 只有 DFI 的 host 级候选可以退回 ||host^；path 级候选绝不外扩。
		if engine == "dfi" && scope == "host" && strings.TrimSpace(e.Path) == "" {
			return "||" + host + "^", true
		}
		return "", false
	}
	if (engine == "dfi" || engine == "url-model") && scope == "host" && strings.TrimSpace(e.Path) == "" {
		return "||" + host + "^", true
	}
	return "", false
}

func hostOnlyRule(rule, host string) bool {
	low := strings.ToLower(strings.TrimSpace(rule))
	return low == "||"+host+"^" || low == "||"+host
}

// validPolicyRule 只接受明确锚定候选 host 的简单网络规则，拒绝例外规则、
// 修饰符、正则和别的域名，避免候选库被写成任意规则注入点。
func validPolicyRule(rule, host string) bool {
	rule = strings.TrimSpace(rule)
	host = normalizeHost(host)
	if rule == "" || host == "" || len(rule) > 2048 {
		return false
	}
	if strings.ContainsAny(rule, "\r\n\x00") || strings.HasPrefix(rule, "@@") {
		return false
	}
	if strings.Contains(rule, "$") || strings.Contains(rule, "##") ||
		strings.Contains(rule, "#@#") || strings.Contains(rule, "#%#") {
		return false
	}
	low := strings.ToLower(rule)
	if strings.HasPrefix(low, "||") {
		rest := low[2:]
		cut := len(rest)
		for i, c := range rest {
			if c == '^' || c == '/' {
				cut = i
				break
			}
		}
		h := strings.Trim(rest[:cut], ".")
		return h == host && !strings.Contains(h, "*")
	}
	if strings.HasPrefix(low, "|") {
		low = low[1:]
	}
	for _, scheme := range []string{"https://", "http://"} {
		if !strings.HasPrefix(low, scheme) {
			continue
		}
		rest := low[len(scheme):]
		if !strings.HasPrefix(rest, host) {
			return false
		}
		tail := rest[len(host):]
		return tail == "" || strings.HasPrefix(tail, "/") || strings.HasPrefix(tail, "^")
	}
	return false
}

// Snapshot 返回按 ready/hits 排序的有限视图。
func (s *Store) Snapshot(limit int) Snapshot {
	if s == nil {
		return Snapshot{}
	}
	if limit <= 0 {
		limit = 80
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := Snapshot{Total: len(s.entries), UpdatedAt: s.updated}
	all := make([]Entry, 0, len(s.entries))
	now := time.Now()
	for _, e := range s.entries {
		cp := *e
		cp.Ready = cp.isReady(now)
		cp.Promotable = cp.Ready
		all = append(all, cp)
		switch e.State {
		case StateVerified:
			out.Verified++
		case StateConfirmed:
			out.Confirmed++
		case StatePromoted:
			out.Promoted++
			if e.Auto {
				out.Auto++
			}
		case StateRejected:
			out.Rejected++
		}
		if cp.Ready {
			out.Ready++
		}
		if len(e.Sources) > 1 {
			out.MultiSource++
		}
	}
	today := now.Format("2006-01-02")
	for _, at := range s.autoLog {
		if at.Format("2006-01-02") == today {
			out.AutoToday++
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Ready != all[j].Ready {
			return all[i].Ready
		}
		if all[i].Hits != all[j].Hits {
			return all[i].Hits > all[j].Hits
		}
		return all[i].LastSeen.After(all[j].LastSeen)
	})
	if len(all) > limit {
		all = all[:limit]
	}
	out.Entries = all
	return out
}

// Save 原子写入磁盘。没有变化时直接返回，避免状态页轮询造成无意义写盘。
func (s *Store) Save() error {
	if s == nil || s.path == "" || s.readOnly {
		return nil
	}
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	entries := make([]Entry, 0, len(s.entries))
	for _, e := range s.entries {
		entries = append(entries, *e)
	}
	autoLog := make(map[string]time.Time, len(s.autoLog))
	for k, v := range s.autoLog {
		autoLog[k] = v
	}
	s.dirty = false
	s.mu.Unlock()
	fail := func(err error) error {
		s.mu.Lock()
		s.dirty = true
		s.lastErr = err.Error()
		s.mu.Unlock()
		return err
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Ready != entries[j].Ready {
			return entries[i].Ready
		}
		return entries[i].LastSeen.After(entries[j].LastSeen)
	})
	b, err := json.MarshalIndent(file{Version: 2, Entries: entries, AutoLog: autoLog}, "", "  ")
	if err != nil {
		return fail(err)
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return fail(err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return fail(err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fail(err)
	}
	var mod time.Time
	if st, err := os.Stat(s.path); err == nil {
		mod = st.ModTime()
	}
	s.mu.Lock()
	s.lastErr = ""
	s.lastMod = mod
	s.mu.Unlock()
	return nil
}

// Rules 返回所有已晋级且能安全生成规则的行，已排序去重，保证导出文件稳定。
func (s *Store) Rules() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	rs := make([]string, 0, len(s.entries))
	seen := make(map[string]struct{}, len(s.entries))
	for _, e := range s.entries {
		if e.State != StatePromoted {
			continue
		}
		r, ok := e.ruleFor()
		if !ok || r == "" {
			continue
		}
		if _, dup := seen[r]; dup {
			continue
		}
		seen[r] = struct{}{}
		rs = append(rs, r)
	}
	s.mu.Unlock()
	sort.Strings(rs)
	return rs
}

// NoteAllowed 记录“已晋级规则本应命中、但被更高优先级例外/直通放行”的次数。
// 这是回滚的真实信号：没有显式例外时，阻断规则不会走到这里。
func (s *Store) NoteAllowed(host, path string) {
	if s == nil {
		return
	}
	host = normalizeHost(host)
	if host == "" {
		return
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, e := range s.entries {
		if e.State != StatePromoted {
			continue
		}
		if _, ok := e.ruleFor(); !ok {
			continue
		}
		if !entryMatchesHostPath(e, host, path) {
			continue
		}
		e.Allows++
		e.Ready = false
		e.UpdatedAt = now
		changed = true
	}
	if changed {
		s.dirty = true
		s.updated = now
	}
}

// AutoRollback 执行已晋级规则的安全阀：放行次数远高于命中次数时自动拒绝。
// 由常驻 watch 进程调用，不再依赖 LuCI 是否打开。
func (s *Store) AutoRollback() []string {
	if s == nil {
		return nil
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	var rejected []string
	for key, e := range s.entries {
		if e.State != StatePromoted {
			continue
		}
		bad := false
		if _, ok := e.ruleFor(); !ok {
			bad = true
		} else if e.Auto {
			// 自动晋级没有人工兜底，回滚更敏感：3 次放行且占命中四分之一，
			// 或累计 5 次放行，就撤销，避免自动规则越跑越偏。
			if (e.Allows >= 3 && e.Allows*4 >= e.Hits) || e.Allows >= 5 {
				bad = true
			}
		} else if e.Allows >= 20 && e.Allows > e.Hits*5 {
			bad = true
		}
		if !bad {
			continue
		}
		e.State = StateRejected
		e.Ready = false
		e.UpdatedAt = now
		e.Reason = fmt.Sprintf("auto rollback: allows=%d hits=%d", e.Allows, e.Hits)
		rejected = append(rejected, key)
	}
	if len(rejected) > 0 {
		sort.Strings(rejected)
		s.dirty = true
		s.updated = now
	}
	return rejected
}

// AutoOptions 是自动毕业的门槛。默认值刻意保守：只允许 DFI/HLS 的
// host 级广告证据，连续多天命中且从未被放行才自动晋级。
type AutoOptions struct {
	MinAge    time.Duration
	MinDays   int
	MinHits   uint64
	MinScore  int
	MaxPerDay int
	Enabled   bool
}

func DefaultAutoOptions() AutoOptions {
	return AutoOptions{MinAge: 24 * time.Hour, MinDays: 2, MinHits: 6, MinScore: 70, MaxPerDay: 3, Enabled: true}
}

func trimDayHits(m map[string]uint64, now time.Time, keepDays int) {
	if len(m) == 0 || keepDays <= 0 {
		return
	}
	cutoff := now.AddDate(0, 0, -keepDays).Format("2006-01-02")
	for day := range m {
		if day < cutoff {
			delete(m, day)
		}
	}
}

func consecutiveDays(m map[string]uint64, now time.Time, days int) bool {
	if days <= 0 {
		return true
	}
	for i := 0; i < days; i++ {
		if m[now.AddDate(0, 0, -i).Format("2006-01-02")] == 0 {
			return false
		}
	}
	return true
}

func autoEngineAllowed(e *Entry) bool {
	if e == nil || e.Scope != "host" || strings.TrimSpace(e.Path) != "" {
		return false
	}
	switch strings.ToLower(e.Engine) {
	case "dfi", "hls":
	default:
		return false
	}
	for _, src := range e.Sources {
		src = strings.ToLower(strings.TrimSpace(src))
		if src != "dfi" && src != "hls" {
			return false
		}
	}
	rule, ok := e.ruleFor()
	if !ok || rule == "" {
		return false
	}
	// host 级规则形如 ||host^；含 / 说明规则带了路径，不能按整站放行。
	if strings.Contains(strings.TrimPrefix(rule, "||"), "/") {
		return false
	}
	return true
}

// AutoGraduate 把满足高置信条件的候选直接晋级，减少人工复核。它只在
// watch 进程里调用；任何一条不满足都保持原状态，不做“部分晋级”。
func (s *Store) AutoGraduate(opt AutoOptions) []string {
	if s == nil || !opt.Enabled {
		return nil
	}
	if opt.MinAge <= 0 {
		opt.MinAge = 24 * time.Hour
	}
	if opt.MinDays < 2 {
		opt.MinDays = 2
	}
	if opt.MinHits == 0 {
		opt.MinHits = 6
	}
	if opt.MaxPerDay <= 0 {
		opt.MaxPerDay = 3
	}
	now := time.Now()
	today := now.Format("2006-01-02")
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.autoLog == nil {
		s.autoLog = map[string]time.Time{}
	}
	adopted := 0
	for _, at := range s.autoLog {
		if at.Format("2006-01-02") == today {
			adopted++
		}
	}
	if adopted >= opt.MaxPerDay {
		return nil
	}
	var out []string
	for key, e := range s.entries {
		if e.State != StateConfirmed || e.Auto || e.Allows != 0 {
			continue
		}
		if e.Hits < opt.MinHits || e.Score < opt.MinScore {
			continue
		}
		if e.FirstSeen.IsZero() || now.Sub(e.FirstSeen) < opt.MinAge {
			continue
		}
		if e.LastSeen.IsZero() || now.Sub(e.LastSeen) > 24*time.Hour {
			continue
		}
		if !consecutiveDays(e.DayHits, now, opt.MinDays) || !autoEngineAllowed(e) {
			continue
		}
		// 自动通道必须过与人工同一套安全门。此前这里只比数值阈值（hits/score/
		// 天数），任何 confirmed 候选都能被自动写成阻断规则；isReady 里才有
		// 整站证据、静态资源噪声、Allows、可生成规则这些真正的护栏。
		if !e.isReady(now) {
			continue
		}
		e.State = StatePromoted
		e.Auto = true
		e.AutoAt = now
		e.Ready = true
		e.Promotable = true
		e.UpdatedAt = now
		e.Reason = fmt.Sprintf("auto graduate: hits=%d days=%d score=%d allows=0", e.Hits, opt.MinDays, e.Score)
		s.autoLog[key] = now
		out = append(out, key)
		adopted++
		if adopted >= opt.MaxPerDay {
			break
		}
	}
	if len(out) > 0 {
		sort.Strings(out)
		s.dirty = true
		s.updated = now
	}
	return out
}

func entryMatchesHostPath(e *Entry, host, path string) bool {
	if e == nil {
		return false
	}
	eh := normalizeHost(e.Host)
	if eh == "" {
		return false
	}
	if host != eh && !strings.HasSuffix(host, "."+eh) {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(e.Scope), "url") {
		p := strings.TrimSpace(e.Path)
		if p != "" && !strings.HasPrefix(path, p) {
			return false
		}
	}
	return true
}

// Apply 把已晋级规则原子写入独立文件。返回写入条数和内容是否变化。
// 文件带固定注释头，内容只随规则集合变化，便于 watch 只在真正变化时 reload。
func (s *Store) Apply(path string) (int, bool, error) {
	if s == nil || path == "" {
		return 0, false, fmt.Errorf("empty apply path")
	}
	rules := s.Rules()
	var b strings.Builder
	b.WriteString("! NetSanitizer policy candidates (auto-generated; do not edit)\n")
	for _, r := range rules {
		b.WriteString(r)
		b.WriteByte('\n')
	}
	next := b.String()
	if old, err := os.ReadFile(path); err == nil && string(old) == next {
		return len(rules), false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, false, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(next), 0o644); err != nil {
		return 0, false, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return 0, false, err
	}
	return len(rules), true, nil
}

// Export 把已 promoted 的候选导出为规则文本，不直接写入 rules.d。
// 调用方应输出到独立文件，由人工复核后再并入规则目录。
func (s *Store) Export(path string) (int, error) {
	if s == nil || path == "" {
		return 0, fmt.Errorf("empty export path")
	}
	rules := s.Rules()
	var b strings.Builder
	for _, r := range rules {
		b.WriteString(r)
		b.WriteByte('\n')
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o644); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return 0, err
	}
	return len(rules), nil
}

// CanonicalKey 是跨引擎去重键：同一 host/path 无论来自 DFI、YARA 还是
// IPS，都落在同一条候选里，用 Sources 记录来源。
func CanonicalKey(scope, host, path string) string {
	scope = strings.ToLower(strings.TrimSpace(scope))
	if scope == "" {
		scope = "host"
	}
	return scope + "|" + normalizeHost(host) + "|" + strings.TrimSpace(path)
}

// Key 保留旧调用签名，但返回去重后的规范键；engine 只作为来源记录，
// 不再参与候选表主键。
func Key(engine, scope, host, path string) string {
	_ = engine
	return CanonicalKey(scope, host, path)
}

func sourceSet(engine string) []string {
	engine = strings.ToLower(strings.TrimSpace(engine))
	if engine == "" {
		return nil
	}
	return []string{engine}
}

func hasSource(e *Entry, engine string) bool {
	engine = strings.ToLower(strings.TrimSpace(engine))
	if e == nil || engine == "" {
		return false
	}
	for _, s := range e.Sources {
		if strings.EqualFold(s, engine) {
			return true
		}
	}
	return false
}

// mergeLoaded 合并旧文件中同一 host/path 的多引擎条目。人工 promote/reject
// 优先保留；命中、来源、分数取并集/最大值。
func mergeLoaded(dst, src *Entry) {
	if dst == nil || src == nil {
		return
	}
	if dst.State != StatePromoted && dst.State != StateRejected {
		if src.State == StatePromoted || src.State == StateRejected {
			dst.State = src.State
		} else if src.State == StateConfirmed {
			dst.State = StateConfirmed
		}
	}
	dst.Hits += src.Hits
	dst.Allows += src.Allows
	if src.Score > dst.Score {
		dst.Score = src.Score
	}
	if src.Probability > dst.Probability {
		dst.Probability = src.Probability
	}
	if dst.Rule == "" || src.State == StatePromoted && src.Rule != "" {
		dst.Rule = src.Rule
	}
	if dst.Reason == "" {
		dst.Reason = src.Reason
	}
	if src.FirstSeen.Before(dst.FirstSeen) || dst.FirstSeen.IsZero() {
		dst.FirstSeen = src.FirstSeen
	}
	if src.LastSeen.After(dst.LastSeen) {
		dst.LastSeen = src.LastSeen
	}
	if src.UpdatedAt.After(dst.UpdatedAt) {
		dst.UpdatedAt = src.UpdatedAt
	}
	for _, engine := range src.Sources {
		if !hasSource(dst, engine) {
			dst.Sources = append(dst.Sources, engine)
		}
	}
	if dst.SourceHits == nil {
		dst.SourceHits = map[string]uint64{}
	}
	for engine, n := range src.SourceHits {
		dst.SourceHits[engine] += n
	}
	dst.Ready = dst.isReady(time.Now())
}

func normalizeHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}

func parseState(v string) State {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case string(StatePromoted), "promote":
		return StatePromoted
	case string(StateRejected), "reject":
		return StateRejected
	case string(StateConfirmed), "confirm":
		return StateConfirmed
	default:
		return StateVerified
	}
}

// nextMonotonicState 只允许候选状态向前走：verified→confirmed→promoted。
// rejected 是人工终态。Ingest 每秒重读同一个文件，不能把已经自动升到
// confirmed 的条目重新按文件里的 verified 降回去。
func nextMonotonicState(cur State, incoming State) State {
	if cur == StatePromoted || cur == StateRejected {
		return cur
	}
	if incoming == StatePromoted || incoming == StateRejected {
		return incoming
	}
	if incoming == StateConfirmed {
		return StateConfirmed
	}
	return cur
}

// Ingest 把引擎状态文件中的候选同步到策略表，但不增加命中次数。
// 用于启动/刷新时让 UI 先看到候选，真正命中仍走 Observe。
func (s *Store) Ingest(engine, scope, host, path, rule, state string, score int, prob float64, reason string) {
	if s == nil {
		return
	}
	host = normalizeHost(host)
	if host == "" {
		return
	}
	if scope == "" {
		scope = "host"
	}
	engine = strings.ToLower(strings.TrimSpace(engine))
	key := CanonicalKey(scope, host, path)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[key]
	if e == nil {
		e = &Entry{Key: key, Engine: engine, Scope: scope, Host: host, Path: path,
			Rule: rule, State: parseState(state), Score: score, Probability: prob,
			Reason: reason, Sources: sourceSet(engine),
			SourceHits: map[string]uint64{}, FirstSeen: now, LastSeen: now, UpdatedAt: now}
		s.entries[key] = e
		s.dirty = true
		s.updated = now
		return
	}
	changed := false
	if e.Engine == "" {
		e.Engine = engine
		changed = true
	}
	if !hasSource(e, engine) {
		e.Sources = append(e.Sources, engine)
		changed = true
	}
	if e.SourceHits == nil {
		e.SourceHits = map[string]uint64{}
	}
	if _, ok := e.SourceHits[engine]; !ok {
		e.SourceHits[engine] = 0
		changed = true
	}
	next := nextMonotonicState(e.State, parseState(state))
	if next != e.State {
		e.State = next
		changed = true
	}
	if score > e.Score {
		e.Score = score
		changed = true
	}
	if prob > e.Probability {
		e.Probability = prob
		changed = true
	}
	if rule != "" && rule != e.Rule {
		e.Rule = rule
		changed = true
	}
	if reason != "" && reason != e.Reason {
		e.Reason = reason
		changed = true
	}
	// Ingest 只反映候选文件当前内容，不是一次真实命中；不能每秒刷新
	// LastSeen，否则 24 小时过期保护永远不会生效。
	if changed {
		e.UpdatedAt = now
	}
	e.Ready = e.isReady(now)
	if changed {
		s.dirty = true
		s.updated = now
	}
}

// Find 支持用完整 key 或 host 定位候选；host 匹配只返回第一条，
// CLI/UI 应优先传 key，避免同 host 多路径时歧义。
// Peek 返回 key 对应候选的副本，供 CLI 在 promote 前做危险操作确认。
func (s *Store) Peek(q string) (*Entry, bool) {
	if s == nil {
		return nil, false
	}
	k, ok := s.Find(q)
	if !ok {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[k]
	if e == nil {
		return nil, false
	}
	cp := *e
	return &cp, true
}

func (s *Store) Find(q string) (string, bool) {
	if s == nil {
		return "", false
	}
	q = strings.TrimSpace(q)
	if q == "" {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.entries[q]; ok {
		return q, true
	}
	h := normalizeHost(q)
	for k, e := range s.entries {
		if e.Host == h {
			return k, true
		}
	}
	return "", false
}

// Prune 删除某个引擎已经不再上报的候选，但保留人工 promoted/rejected 记录，
// 避免 DFI 进程重启或候选过期后，旧影子条目永远留在策略表里。
func (s *Store) Prune(engine string, keep map[string]bool) int {
	if s == nil {
		return 0
	}
	engine = strings.ToLower(strings.TrimSpace(engine))
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	for k, e := range s.entries {
		if !hasSource(e, engine) || keep[k] {
			continue
		}
		if e.State == StatePromoted || e.State == StateRejected {
			continue
		}
		// 先移除这个来源；如果条目还有 YARA/IPS 等其他来源，保留条目，
		// 只把 DFI 从来源集合和命中计数里剥离。
		next := make([]string, 0, len(e.Sources))
		for _, src := range e.Sources {
			if !strings.EqualFold(src, engine) {
				next = append(next, src)
			}
		}
		e.Sources = next
		if e.SourceHits != nil {
			delete(e.SourceHits, engine)
		}
		if len(e.Sources) == 0 {
			delete(s.entries, k)
			removed++
			continue
		}
		if e.Engine == "" || strings.EqualFold(e.Engine, engine) {
			e.Engine = e.Sources[0]
		}
		var hits uint64
		for _, n := range e.SourceHits {
			hits += n
		}
		e.Hits = hits
		e.Ready = e.isReady(time.Now())
		s.dirty = true
		removed++
	}
	if removed > 0 {
		s.dirty = true
		s.updated = time.Now()
	}
	return removed
}
