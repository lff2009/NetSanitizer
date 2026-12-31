// Package pageguard 统一页面端反拦截与交互行为观察。
//
// 它刻意不改变页面 DOM：当前版本是 shadow 观察层，只把“检测到了什么”
// 回传给 MITM 进程，由 cross 账本与 LuCI 展示。这样即使页面脚本失效，
// 也不会因为注入逻辑本身造成页面破损。
package pageguard

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxRecent = 24

// Event 是页面端通过 /.well-known/netsanitizer-page/event 上报的最小事件。
type Event struct {
	Type    string `json:"type"`             // anti / behavior / break
	Kind    string `json:"kind"`             // loader / global / blank / dom / click / dwell / occlusion
	Host    string `json:"host,omitempty"`   // 页面 host
	URL     string `json:"url,omitempty"`    // 只保留媒体/脚本 URL 的 host+path
	Detail  string `json:"detail,omitempty"` // 规则名或通用原因，不传页面文本
	DwellMS int    `json:"dwell_ms,omitempty"`
	Count   int    `json:"count,omitempty"`
	AreaPct int    `json:"area_pct,omitempty"` // 遮挡元素占视口百分比，仅几何特征
	Z       int    `json:"z,omitempty"`        // 遮挡元素 z-index，仅几何特征
	Mode    string `json:"mode,omitempty"`
}

// RiskHost 是页面端风险累积快照，供 LuCI/status 判断影子模式是否够格转 enforce。
type RiskHost struct {
	Host     string `json:"host"`
	Score    int    `json:"score"`
	Anti     int    `json:"anti"`
	Behavior int    `json:"behavior"`
	Latent   int    `json:"latent"`
	Breaks   int    `json:"breaks"`
	Enforce  bool   `json:"enforce"`
	Last     string `json:"last,omitempty"`
}

// Stats 是暴露到 status.json / LuCI 的快照。
type Stats struct {
	Enabled         bool       `json:"enabled"`
	AntiEnabled     bool       `json:"anti_enabled"`
	BehaviorEnabled bool       `json:"behavior_enabled"`
	AntiMode        string     `json:"anti_mode"`
	BehaviorMode    string     `json:"behavior_mode"`
	Events          uint64     `json:"events"`
	AntiHits        uint64     `json:"anti_hits"`
	AntiLoaders     uint64     `json:"anti_loaders"`
	AntiGlobals     uint64     `json:"anti_globals"`
	Surrogates      uint64     `json:"surrogates"`
	BlankIframes    uint64     `json:"blank_iframes"`
	BehaviorSamples uint64     `json:"behavior_samples"`
	DomBursts       uint64     `json:"dom_bursts"`
	Occlusions      uint64     `json:"occlusions"`
	ClickAds        uint64     `json:"click_ads"`
	DwellAds        uint64     `json:"dwell_ads"`
	PageBreaks      uint64     `json:"page_breaks"`
	AutoEnforce     bool       `json:"auto_enforce"`
	EnforceScore    int        `json:"enforce_score"`
	Promotions      uint64     `json:"promotions"`
	RiskHosts       int        `json:"risk_hosts"`
	EnforcedHosts   int        `json:"enforced_hosts"`
	Risk            []RiskHost `json:"risk,omitempty"`
	Recent          []Event    `json:"recent,omitempty"`
}

type hostRisk struct {
	score    int
	anti     int
	behavior int
	latent   int
	breaks   int
	enforce  bool
	until    time.Time
	last     time.Time
}

type Engine struct {
	mu     sync.Mutex
	stats  Stats
	seen   map[string]time.Time
	recent []Event

	risk         map[string]*hostRisk
	autoEnforce  bool
	enforceScore int
	riskWindow   time.Duration
	promotions   uint64
	sharedPath   string

	sharedMu     sync.Mutex
	sharedAt     time.Time
	sharedMod    time.Time
	sharedSize   int64
	sharedByHost map[string]sharedRisk
}

func New() *Engine {
	return &Engine{
		seen:         map[string]time.Time{},
		stats:        Stats{Enabled: true},
		risk:         map[string]*hostRisk{},
		enforceScore: 8,
		riskWindow:   10 * time.Minute,
	}
}

func (e *Engine) SetRiskConfig(auto bool, score, windowSec int) {
	if e == nil {
		return
	}
	if score < 3 {
		score = 3
	}
	if score > 20 {
		score = 20
	}
	if windowSec < 60 {
		windowSec = 60
	}
	if windowSec > 3600 {
		windowSec = 3600
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.autoEnforce = auto
	e.enforceScore = score
	e.riskWindow = time.Duration(windowSec) * time.Second
	e.stats.AutoEnforce = auto
	e.stats.EnforceScore = score
}

// SetRiskStatePath 让 A/B 两个进程共享同一份页面风险证据。
// 页面事件 POST 由 SO_REUSEPORT 分散到两个实例，若只看进程内计数，
// 同一页面 3 条证据可能被拆成 2+1，及格线永远不触发。
func (e *Engine) SetRiskStatePath(path string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sharedPath = strings.TrimSpace(path)
}

func (e *Engine) SetConfig(anti, behavior bool, antiMode, behaviorMode string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stats.Enabled = true
	e.stats.AntiEnabled = anti
	e.stats.BehaviorEnabled = behavior
	e.stats.AntiMode = antiMode
	e.stats.BehaviorMode = behaviorMode
}

// Valid 只做端点侧字段校验，用来区分“无效事件”和“被限流的重复事件”。
func (ev Event) Valid() bool {
	t := strings.ToLower(strings.TrimSpace(ev.Type))
	k := strings.ToLower(strings.TrimSpace(ev.Kind))
	if t == "" || k == "" || strings.TrimSpace(ev.Host) == "" {
		return false
	}
	switch t {
	case "anti", "behavior", "break":
		return true
	}
	return false
}

func normalizeRiskHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	return strings.TrimPrefix(host, "www.")
}

// Record 写入一次页面事件。返回 false 表示被限流或字段非法。
// 同一 host+kind+detail 一分钟只记录一次，避免页面循环刷计数。
func (e *Engine) Record(ev Event) bool {
	if e == nil {
		return false
	}
	ev.Type = strings.ToLower(strings.TrimSpace(ev.Type))
	ev.Kind = strings.ToLower(strings.TrimSpace(ev.Kind))
	ev.Host = normalizeRiskHost(ev.Host)
	ev.Detail = truncate(strings.TrimSpace(ev.Detail), 80)
	ev.URL = truncate(strings.TrimSpace(ev.URL), 240)
	if ev.Type == "" || ev.Kind == "" || ev.Host == "" {
		return false
	}
	switch ev.Type {
	case "anti", "behavior", "break":
	default:
		return false
	}
	if ev.Count < 0 || ev.Count > 10000 {
		ev.Count = 0
	}
	if ev.AreaPct < 0 || ev.AreaPct > 100 {
		ev.AreaPct = 0
	}
	if ev.Z < 0 || ev.Z > 1000000 {
		ev.Z = 0
	}
	key := ev.Host + "|" + ev.Type + "|" + ev.Kind + "|" + ev.Detail
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if last, ok := e.seen[key]; ok && now.Sub(last) < time.Minute {
		return false
	}
	if len(e.seen) > 4096 {
		for k, t := range e.seen {
			if now.Sub(t) > 10*time.Minute {
				delete(e.seen, k)
			}
		}
	}
	e.seen[key] = now

	e.stats.Events++
	switch ev.Type {
	case "anti":
		e.stats.AntiHits++
		switch ev.Kind {
		case "loader":
			e.stats.AntiLoaders++
		case "global":
			e.stats.AntiGlobals++
		case "blank":
			e.stats.BlankIframes++
		case "surrogate":
			e.stats.Surrogates++
		}
	case "behavior":
		e.stats.BehaviorSamples++
		switch ev.Kind {
		case "dom":
			e.stats.DomBursts++
		case "occlusion":
			e.stats.Occlusions++
		case "click":
			e.stats.ClickAds++
		case "dwell":
			e.stats.DwellAds++
		}
	case "break":
		e.stats.PageBreaks++
	}
	e.observeRiskLocked(ev, now)
	e.appendSharedLocked(ev, now)
	e.recent = append(e.recent, ev)
	if len(e.recent) > maxRecent {
		e.recent = e.recent[len(e.recent)-maxRecent:]
	}
	return true
}

func (e *Engine) Snapshot() Stats {
	if e == nil {
		return Stats{}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	out := e.stats
	out.Risk = e.riskSnapshotLocked()
	out.Promotions = e.promotions
	out.RiskHosts = e.stats.RiskHosts
	out.EnforcedHosts = e.stats.EnforcedHosts
	out.Recent = append([]Event(nil), e.recent...)
	for i, j := 0, len(out.Recent)-1; i < j; i, j = i+1, j-1 {
		out.Recent[i], out.Recent[j] = out.Recent[j], out.Recent[i]
	}
	if len(out.Recent) > 12 {
		out.Recent = out.Recent[:12]
	}
	return out
}

// NoteLatent 由潜在特征影子模型调用；它只增加页面 host 的风险分，
// 不产生页面事件。这样 latent diff 可以与 anti/behavior 共同触发 DFI 复核。
func (e *Engine) NoteLatent(host string, score float64) {
	if e == nil || host == "" {
		return
	}
	host = normalizeRiskHost(host)
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	r := e.riskHostLocked(host, now)
	if r == nil {
		return
	}
	r.latent++
	add := 2
	if score >= 0.85 {
		add = 3
	}
	r.score += add
	e.clampRiskLocked(r, now)
	e.appendSharedLocked(Event{Type: "latent", Kind: "diff", Host: host, Detail: fmt.Sprintf("%.2f", score)}, now)
}

// riskCategories 统计 anti/behavior/latent 中非零的类别数。
// 页面守卫只靠单一类别的分数连续累加很容易把正常弹窗/埋点误判成反广告；
// 至少两类独立证据才允许自动转 enforce。
func riskCategories(anti, behavior, latent int) int {
	n := 0
	if anti > 0 {
		n++
	}
	if behavior > 0 {
		n++
	}
	if latent > 0 {
		n++
	}
	return n
}

// ShouldEnforce 返回该 host 是否已越过影子模式的及格线。
// 只影响 anti surrogate 与页面 enforce 片段，不改 URL/DFI 的放行决策。
// A/B 两个实例共享同一份风险证据，避免 3 条证据被拆成 2+1 而永远不达标。
func (e *Engine) ShouldEnforce(host string) bool {
	if e == nil {
		return false
	}
	host = normalizeRiskHost(host)
	if host == "" {
		return false
	}
	now := time.Now()
	e.mu.Lock()
	r := e.risk[host]
	if r != nil && r.enforce && now.Before(r.until) {
		e.mu.Unlock()
		return true
	}
	auto := e.autoEnforce
	threshold := e.enforceScore
	window := e.riskWindow
	e.mu.Unlock()
	if !auto {
		return false
	}
	s, ok := e.sharedRisk(host, now, window)
	if !ok || s.score < threshold || s.anti+s.behavior+s.latent < 3 || riskCategories(s.anti, s.behavior, s.latent) < 2 {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	r = e.riskHostLocked(host, now)
	if r == nil {
		return false
	}
	if r.enforce && now.Before(r.until) {
		return true
	}
	if r.score < s.score {
		r.score = s.score
	}
	if r.anti < s.anti {
		r.anti = s.anti
	}
	if r.behavior < s.behavior {
		r.behavior = s.behavior
	}
	if r.latent < s.latent {
		r.latent = s.latent
	}
	if r.breaks < s.breaks {
		r.breaks = s.breaks
	}
	e.clampRiskLocked(r, now)
	if !r.enforce {
		r.enforce = true
		r.until = now.Add(30 * time.Minute)
		e.promotions++
		e.stats.Promotions = e.promotions
	}
	return true
}

type sharedRisk struct {
	score, anti, behavior, latent, breaks int
	last                                  time.Time
}

func (e *Engine) sharedRisk(host string, now time.Time, window time.Duration) (sharedRisk, bool) {
	var out sharedRisk
	if e.sharedPath == "" {
		return out, false
	}
	host = normalizeRiskHost(host)
	if host == "" {
		return out, false
	}
	e.sharedMu.Lock()
	defer e.sharedMu.Unlock()
	st, err := os.Stat(e.sharedPath)
	if err != nil {
		return out, false
	}
	// 每个 HTML 响应都扫描整份风险文件会把 TTFB 越拖越差。按文件
	// mtime/size 做 2 秒缓存，同一批请求只解析一次。
	if !e.sharedAt.IsZero() && now.Sub(e.sharedAt) < 2*time.Second &&
		st.ModTime().Equal(e.sharedMod) && st.Size() == e.sharedSize {
		out, ok := e.sharedByHost[host]
		return out, ok
	}
	byHost := make(map[string]sharedRisk)
	f, err := os.Open(e.sharedPath)
	if err != nil {
		return out, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 256*1024)
	for sc.Scan() {
		parts := strings.SplitN(sc.Text(), "\t", 5)
		if len(parts) != 5 {
			continue
		}
		ts, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil {
			continue
		}
		at := time.Unix(ts, 0)
		if now.Sub(at) > window || now.Sub(at) < -time.Minute {
			continue
		}
		h := normalizeRiskHost(parts[1])
		if h == "" {
			continue
		}
		typ, kind, detail := parts[2], parts[3], parts[4]
		r := byHost[h]
		r.score += riskScore(typ, kind, detail)
		switch typ {
		case "anti":
			r.anti++
		case "behavior":
			r.behavior++
		case "latent":
			r.latent++
		case "break":
			r.breaks++
		}
		if at.After(r.last) {
			r.last = at
		}
		byHost[h] = r
	}
	e.sharedAt = now
	e.sharedMod = st.ModTime()
	e.sharedSize = st.Size()
	e.sharedByHost = byHost
	out, ok := byHost[host]
	return out, ok
}

func riskScore(typ, kind, detail string) int {
	typ = strings.ToLower(typ)
	kind = strings.ToLower(kind)
	detail = strings.ToLower(detail)
	switch typ {
	case "anti":
		switch kind {
		case "loader":
			return 3
		case "global", "surrogate":
			return 2
		default:
			return 1
		}
	case "behavior":
		if kind == "occlusion" {
			if strings.Contains(detail, "adblock") || strings.Contains(detail, "anti-ad") || strings.Contains(detail, "cover-invisible") {
				return 4
			}
		}
		return 1
	case "latent":
		if v, err := strconv.ParseFloat(detail, 64); err == nil && v >= 0.85 {
			return 3
		}
		return 2
	case "break":
		return -4
	}
	return 0
}

func (e *Engine) appendSharedLocked(ev Event, now time.Time) {
	if e.sharedPath == "" {
		return
	}
	clean := func(s string) string {
		s = strings.ReplaceAll(s, "\t", " ")
		s = strings.ReplaceAll(s, "\n", " ")
		return strings.ReplaceAll(s, "\r", " ")
	}
	line := fmt.Sprintf("%d\t%s\t%s\t%s\t%s\n", now.Unix(), clean(ev.Host), clean(ev.Type), clean(ev.Kind), clean(ev.Detail))
	e.rotateSharedLocked(now)
	f, err := os.OpenFile(e.sharedPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line)
	_ = f.Close()
}

// rotateSharedLocked 把共享风险文件限制在 16MB 内，只保留最近 1 小时。
// 旧实现只追加不压缩，长 uptime 后每次 ShouldEnforce 都要扫全部历史。
func (e *Engine) rotateSharedLocked(now time.Time) {
	if e.sharedPath == "" {
		return
	}
	st, err := os.Stat(e.sharedPath)
	if err != nil || st.Size() < 16<<20 {
		return
	}
	in, err := os.Open(e.sharedPath)
	if err != nil {
		return
	}
	cutoff := now.Add(-time.Hour).Unix()
	var b strings.Builder
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 4096), 256*1024)
	for sc.Scan() {
		line := sc.Text()
		tab := strings.IndexByte(line, '\t')
		if tab <= 0 {
			continue
		}
		ts, err := strconv.ParseInt(line[:tab], 10, 64)
		if err != nil || ts < cutoff {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	_ = in.Close()
	tmp := e.sharedPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, e.sharedPath)
}

func (e *Engine) riskHostLocked(host string, now time.Time) *hostRisk {
	host = normalizeRiskHost(host)
	if host == "" {
		return nil
	}
	if e.risk == nil {
		e.risk = map[string]*hostRisk{}
	}
	if len(e.risk) > 2048 {
		for h, r := range e.risk {
			if r != nil && now.Sub(r.last) > 20*time.Minute {
				delete(e.risk, h)
			}
		}
	}
	r := e.risk[host]
	if r == nil {
		r = &hostRisk{}
		e.risk[host] = r
	}
	// 窗口外的旧证据衰减，避免一次异常永久拉黑；enforce 有效期单独控制。
	if !r.last.IsZero() && now.Sub(r.last) > e.riskWindow {
		r.score, r.anti, r.behavior, r.latent, r.breaks = 0, 0, 0, 0, 0
	}
	if r.enforce && now.After(r.until) {
		r.enforce = false
	}
	r.last = now
	return r
}

func (e *Engine) observeRiskLocked(ev Event, now time.Time) {
	r := e.riskHostLocked(ev.Host, now)
	if r == nil {
		return
	}
	switch ev.Type {
	case "anti":
		r.anti++
		switch ev.Kind {
		case "loader":
			r.score += 3
		case "global":
			r.score += 2
		case "surrogate":
			r.score += 2
		default:
			r.score++
		}
	case "behavior":
		r.behavior++
		if ev.Kind == "occlusion" {
			// 只对带反拦截语义的遮挡加高分；普通登录/同意弹窗只记低分。
			if strings.Contains(strings.ToLower(ev.Detail), "adblock") ||
				strings.Contains(strings.ToLower(ev.Detail), "anti-ad") ||
				strings.Contains(strings.ToLower(ev.Detail), "cover-invisible") {
				r.score += 4
			} else {
				r.score++
			}
		} else {
			r.score++
		}
	case "break":
		r.breaks++
		r.score -= 4
	}
	e.clampRiskLocked(r, now)
}

func (e *Engine) clampRiskLocked(r *hostRisk, now time.Time) {
	if r.score < 0 {
		r.score = 0
	}
	if r.score > 20 {
		r.score = 20
	}
	if !e.autoEnforce || r.enforce {
		return
	}
	total := r.anti + r.behavior + r.latent
	if r.score < e.enforceScore || total < 3 || riskCategories(r.anti, r.behavior, r.latent) < 2 {
		return
	}
	r.enforce = true
	r.until = now.Add(30 * time.Minute)
	e.promotions++
	e.stats.Promotions = e.promotions
}

func (e *Engine) riskSnapshotLocked() []RiskHost {
	out := make([]RiskHost, 0, len(e.risk))
	enforced := 0
	for host, r := range e.risk {
		if r == nil {
			continue
		}
		if r.enforce {
			enforced++
		}
		out = append(out, RiskHost{
			Host: host, Score: r.score, Anti: r.anti, Behavior: r.behavior,
			Latent: r.latent, Breaks: r.breaks, Enforce: r.enforce,
			Last: r.last.Format("15:04:05"),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Host < out[j].Host
	})
	if len(out) > 16 {
		out = out[:16]
	}
	e.stats.RiskHosts = len(e.risk)
	e.stats.EnforcedHosts = enforced
	return out
}

func (e *Engine) Kinds() []string {
	st := e.Snapshot()
	m := map[string]int{}
	for _, ev := range st.Recent {
		m[ev.Type+"/"+ev.Kind]++
	}
	out := make([]string, 0, len(m))
	for k, n := range m {
		out = append(out, fmt.Sprintf("%s:%d", k, n))
	}
	sort.Strings(out)
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// Script 返回注入到 HTML 的页面代理。token 只放在同源 POST 的查询参数，
// 事件体只包含分类结果，不包含页面文本、选择器或用户标识。
func (e *Engine) Script(token string, anti, behavior bool, antiMode string) string {
	return e.ScriptForHost(token, anti, behavior, antiMode, "")
}

// ScriptForHost 在全局 shadow 时也允许对已越过风险线的 host 单独启用 enforce。
func (e *Engine) ScriptForHost(token string, anti, behavior bool, antiMode, host string) string {
	if e == nil || (!anti && !behavior) {
		return ""
	}
	antiJS := "0"
	behaviorJS := "0"
	if anti {
		antiJS = "1"
	}
	if behavior {
		behaviorJS = "1"
	}
	enforce := "0"
	if antiMode == "enforce" || e.ShouldEnforce(host) {
		enforce = "1"
	}
	return strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(pageJS,
		"__TOKEN__", token), "__ANTI__", antiJS), "__BEHAVIOR__", behaviorJS) + strings.ReplaceAll(pageJSEnforce, "__ENFORCE__", enforce)
}

// Surrogate 返回已知动态 loader 的惰性替代脚本。它保留常见全局对象，
// 让站点的 typeof/属性探测仍然看到“库存在”，但检测函数返回未拦截。
func Surrogate(kind string) string {
	switch strings.ToLower(kind) {
	case "aclib":
		return `(function(){var a=window.aclib=window.aclib||{};a.detect=function(){return false};a.check=function(){return false};a.isAdBlocked=function(){return false};a.version="0.0-netsanitizer";})();`
	case "ferocitycandour":
		return `(function(){var f=window.ferocitycandour=window.ferocitycandour||{};f.check=function(){return false};f.detected=function(){return false};f.isBlocked=function(){return false};})();`
	default:
		return `(function(){window.adblockDetected=false;window.canRunAds=true;window.adblockDetect=function(){return false};})();`
	}
}

// SurrogateKind 从 URL 识别已知 loader；只认明确文件名/路径，避免把
// 普通包含 ad 的路径误当反拦截库。
func SurrogateKind(rawurl string) string {
	u := strings.ToLower(rawurl)
	switch {
	case strings.Contains(u, "aclib"):
		return "aclib"
	case strings.Contains(u, "ferocitycandour"):
		return "ferocitycandour"
	case strings.Contains(u, "blockadblock"), strings.Contains(u, "adblock-detector"), strings.Contains(u, "anti-adblock"), strings.Contains(u, "aoaddetect"), strings.Contains(u, "adblockdetect"), strings.Contains(u, "adblock-detect"):
		return "generic"
	default:
		return ""
	}
}

var _ = json.Marshal

const pageJS = `(function(){
if(window.top!==window.self||window.__netsanitizerPage)return;window.__netsanitizerPage=1;
var API="/.well-known/netsanitizer-page/event",TOKEN="__TOKEN__",ANTI=__ANTI__,BEHAVIOR=__BEHAVIOR__,seen={};
function send(type,kind,detail,extra){
 try{var b={type:type,kind:kind,host:location.hostname.replace(/^www\./,""),detail:String(detail||"").slice(0,80),mode:"shadow"};
 if(extra)for(var k in extra)b[k]=extra[k];
 var s=JSON.stringify(b);if(navigator.sendBeacon){navigator.sendBeacon(API+"?token="+encodeURIComponent(TOKEN),new Blob([s],{type:"application/json"}));return}
 fetch(API+"?token="+encodeURIComponent(TOKEN),{method:"POST",headers:{"Content-Type":"application/json"},body:s,keepalive:true}).catch(function(){});
 }catch(e){}
}
function once(k,f){if(seen[k])return;seen[k]=1;f()}
function loader(u){u=String(u||"").toLowerCase();return /(aclib|ferocitycandour|blockadblock|adblock-detector|anti-adblock|aoaddetect|adblockdetect|adblock-detect)/.test(u)}
function scan(root){
 if(!ANTI||!root||!root.querySelectorAll)return;
 var scripts=root.querySelectorAll("script[src],iframe[src]");
 for(var i=0;i<scripts.length;i++){
  var u=scripts[i].getAttribute("src")||"";
  if(loader(u))once("l:"+u,function(){send("anti","loader","dynamic-loader",{url:u.slice(0,240)})});
  if(scripts[i].tagName==="IFRAME"&&u==="about:blank")once("b:"+(scripts[i].id||scripts[i].className||"blank"),function(){send("anti","blank","about-blank")});
 }
}
function globals(){
 if(!ANTI)return;
 ["aclib","ferocitycandour","AdblockDetector","adblockDetected","canRunAds","blockAdBlock","adblockDetect","FuckAdBlock","fuckAdBlock","BlockAdBlock"].forEach(function(n){
  try{if(n in window)once("g:"+n,function(){send("anti","global",n)})}catch(e){}
 });
}
function overlay(){
 if(!BEHAVIOR)return;
 try{
  var vw=window.innerWidth||document.documentElement.clientWidth||0;
  var vh=window.innerHeight||document.documentElement.clientHeight||0;
  if(!vw||!vh)return;
  var all=document.querySelectorAll("body *"),n=0,ad=0,best=0,bestZ=0,bestHidden=0,limit=Math.min(all.length,3000);
  for(var i=0;i<limit;i++){
   var el=all[i],cs=window.getComputedStyle?getComputedStyle(el):null;
   if(!cs||cs.display==="none"||cs.visibility==="hidden")continue;
   var op=parseFloat(cs.opacity||"1");
   var pos=cs.position;if(pos!=="fixed"&&pos!=="absolute")continue;
   var z=parseInt(cs.zIndex||"0",10)||0;
   var r=el.getBoundingClientRect(),area=Math.max(0,r.width)*Math.max(0,r.height);
   var mark=/(adblock|blockad|anti-ad|ad-cover|ad-overlay)/i.test((el.id||"")+" "+(el.className||""));
   var min=mark?0.15:0.45;
   if(area<vw*vh*min)continue;
   // 透明遮挡也要抓：opacity 低但 pointer-events 仍可拦截点击时算隐藏遮挡。
   var hidden=op<0.05;
   if(hidden&&(cs.pointerEvents==="none"||area<vw*vh*0.8))continue;
   if(!mark&&z<1000)continue;
   n++;ad=ad||mark;if(area>best){best=area;bestZ=z;bestHidden=hidden?1:0}
  }
  if(n>0&&(ad||bestZ>=1000))send("behavior","occlusion",ad?"cover-adblock":(bestHidden?"cover-invisible":"cover-overlay"),{count:n,area_pct:Math.round(best/(vw*vh)*100),z:bestZ});
 }catch(e){}
}
if(ANTI){
 globals();scan(document);setTimeout(globals,1000);setTimeout(globals,4000);
 try{new MutationObserver(function(ms){for(var i=0;i<ms.length;i++){for(var j=0;j<ms[i].addedNodes.length;j++)scan(ms[i].addedNodes[j])}}).observe(document.documentElement||document,{childList:true,subtree:true})}catch(e){}
}
if(BEHAVIOR){
 var mutations=0,timer=0,clickAt=0;
 function adNodes(){var n=0;try{var all=document.querySelectorAll("[id*=ad],[class*=ad],[data-ad],[data-ad-slot]");for(var i=0;i<all.length;i++){var r=all[i].getBoundingClientRect();if(r.width>1&&r.height>1)n++}}catch(e){}return n}
 function check(kind,why){var n=adNodes();if(n>0){var e={count:n};if(kind==="click"||kind==="dwell")e.dwell_ms=Math.max(0,Date.now()-clickAt);send("behavior",kind,why,e)}}
 try{new MutationObserver(function(ms){
  mutations+=ms.length;
  if(!timer)timer=setTimeout(function(){timer=0;if(mutations>80){send("behavior","dom","mutation-burst",{count:mutations});check("dom","after-mutation");overlay()}mutations=0},1000);
 }).observe(document.documentElement||document,{childList:true,subtree:true})}catch(e){}
 document.addEventListener("click",function(){clickAt=Date.now();setTimeout(function(){check("click","after-click")},15000);setTimeout(function(){check("click","after-click-30s")},30000)},true);
 setTimeout(function(){clickAt=Date.now()-30000;check("dwell","after-dwell")},30000);
 setTimeout(overlay,1500);setTimeout(overlay,5000);setTimeout(overlay,12000);
 setTimeout(function(){try{var t=(document.body&&document.body.innerText||"").trim(),v=document.querySelectorAll("img,video,canvas,iframe").length;if(t.length<30&&v===0)send("break","empty","body-empty")}catch(e){}},8000);
}
})();`

// 单独的 enforce 片段保持很小；shadow 不执行任何 DOM 删除。
const pageJSEnforce = `;(function(){if(__ENFORCE__!==1||window.top!==window.self)return;
try{document.querySelectorAll("script[src]").forEach(function(s){var u=(s.getAttribute("src")||"").toLowerCase();if(/(aclib|ferocitycandour|blockadblock|adblock-detector|anti-adblock|aoaddetect|adblockdetect|adblock-detect)/.test(u)){s.type="text/plain";s.removeAttribute("src")}})}catch(e){}
})();`
