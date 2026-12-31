// Package orchestrator 统一管理请求/响应阶段的引擎预算、健康状态和证据记录。
//
// 这里不替代各引擎自己的判定，只回答三个问题：该引擎现在能不能跑、这次
// 调用是否超预算、失败后是否应该暂时摘除。真正的规则/内容判定仍由 rust、
// yara、HLS、语义等引擎完成。
package orchestrator

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Engine 是参与调度的引擎标识。使用稳定小写名，便于 JSON 和 LuCI 展示。
type Engine string

const (
	EngineRust      Engine = "rust"
	EngineYARA      Engine = "yara"
	EngineHLS       Engine = "hls"
	EngineSemantic  Engine = "semantic"
	EngineDFI       Engine = "dfi"
	EngineURL       Engine = "url"
	EngineIPS       Engine = "ips"
	EnginePolicy    Engine = "policy"
	EngineLatent    Engine = "latent"
	EngineMedia     Engine = "media"
	EnginePageGuard Engine = "pageguard"
	EngineHTML      Engine = "html"
	EngineC2        Engine = "c2"
	EngineDNS       Engine = "dns"
)

// Outcome 是一次引擎调用的结果分类。
type Outcome string

const (
	OutcomeOK      Outcome = "ok"
	OutcomeError   Outcome = "error"
	OutcomeTimeout Outcome = "timeout"
	OutcomeSkip    Outcome = "skip"
)

// Health 是可直接序列化到 status.json 的引擎健康快照。
type Health struct {
	Name          string    `json:"name"`
	Enabled       bool      `json:"enabled"`
	CircuitOpen   bool      `json:"circuit_open"`
	CircuitUntil  time.Time `json:"circuit_until,omitempty"`
	Fails         uint64    `json:"fails"`
	Skips         uint64    `json:"skips"`
	Timeouts      uint64    `json:"timeouts"`
	SlowCalls     uint64    `json:"slow_calls,omitempty"`
	DeferRate     float64   `json:"defer_rate"`
	DeferAllowed  uint64    `json:"defer_allowed,omitempty"`
	DeferDropped  uint64    `json:"defer_dropped,omitempty"`
	BudgetMS      float64   `json:"budget_ms,omitempty"`
	LastLatencyMS float64   `json:"last_latency_ms"`
	AvgLatencyMS  float64   `json:"avg_latency_ms"`
	P95LatencyMS  float64   `json:"p95_latency_ms"`
	Samples       int       `json:"samples"`
	LastError     string    `json:"last_error,omitempty"`
	LastSeen      time.Time `json:"last_seen,omitempty"`
}

// Evidence 是跨引擎的统一证据记录。当前只入账和暴露计数，不直接改变裁决；
// 后续 Policy Resolver 可以消费同一结构，而不需要理解每个引擎的私有字段。
type Evidence struct {
	Engine     Engine    `json:"engine"`
	Stage      string    `json:"stage"`
	Scope      string    `json:"scope"`
	Action     string    `json:"action"`
	Confidence float64   `json:"confidence"`
	Reason     string    `json:"reason"`
	Count      uint64    `json:"count,omitempty"`
	At         time.Time `json:"at"`
}

type engineState struct {
	mu           sync.Mutex
	enabled      bool
	circuitOpen  bool
	probe        bool
	budget       time.Duration
	until        time.Time
	failStreak   int
	fails        uint64
	skips        uint64
	timeouts     uint64
	slowCalls    uint64
	lastLatency  int64
	lastError    string
	lastSeen     time.Time
	latencies    []int64 // 最近 64 次调用耗时（微秒），用于均价/p95；不参与正式裁决
	deferCredit  float64
	deferRate    float64
	deferSeq     uint64
	deferAllowed uint64
	deferDropped uint64
}

type Manager struct {
	mu        sync.Mutex // 只保护 engines map；引擎状态各自有锁
	budget    time.Duration
	failLimit int
	backoff   time.Duration
	engines   map[Engine]*engineState

	evidence atomic.Uint64
	evMu     sync.Mutex
	evCounts map[Engine]uint64
	evRecent []Evidence
}

// New 创建编排器。bodyBudget<=0 时使用 600ms 的安全默认值。
func New(bodyBudget time.Duration) *Manager {
	if bodyBudget <= 0 {
		bodyBudget = 600 * time.Millisecond
	}
	return &Manager{
		budget:    bodyBudget,
		failLimit: 3,
		backoff:   5 * time.Second,
		engines:   map[Engine]*engineState{},
		evCounts:  map[Engine]uint64{},
	}
}

// BodyBudget 是单次响应体处理的总预算。
func (m *Manager) BodyBudget() time.Duration {
	if m == nil || m.budget <= 0 {
		return 600 * time.Millisecond
	}
	return m.budget
}

// defaultEngineBudget 是单引擎的子预算。总预算仍由 BodyBudget 兜底，
// 这里只防止某个慢引擎吃掉整页时间。0 表示异步引擎，不设请求预算。
func defaultEngineBudget(e Engine) time.Duration {
	switch e {
	case EngineRust:
		return 150 * time.Millisecond
	case EngineYARA:
		return 120 * time.Millisecond
	case EngineHLS:
		return 300 * time.Millisecond
	case EngineSemantic:
		return 250 * time.Millisecond
	case EngineHTML, EnginePageGuard:
		return 200 * time.Millisecond
	case EngineLatent, EngineMedia:
		return 150 * time.Millisecond
	case EngineURL:
		return 80 * time.Millisecond
	default:
		return 0
	}
}

// BudgetFor 返回某个引擎的单次调用预算。
func (m *Manager) BudgetFor(e Engine) time.Duration {
	if m == nil {
		return defaultEngineBudget(e)
	}
	m.mu.Lock()
	st := m.state(e)
	m.mu.Unlock()
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.budget
}

// SetBudget 覆盖单引擎预算；d<=0 表示不限制，仅受父 context 约束。
func (m *Manager) SetBudget(e Engine, d time.Duration) {
	if m == nil {
		return
	}
	m.mu.Lock()
	st := m.state(e)
	m.mu.Unlock()
	st.mu.Lock()
	st.budget = d
	st.mu.Unlock()
}

// Context 在父 context 上叠加单引擎预算。异步引擎（预算 0）只继承父
// deadline，不会额外缩短请求。
func (m *Manager) Context(e Engine, parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	d := m.BudgetFor(e)
	if d <= 0 {
		return context.WithCancel(parent)
	}
	return context.WithTimeout(parent, d)
}

// slowLimit 是慢调用熔断阈值：单引擎预算的 2 倍，最低 200ms。
func (m *Manager) slowLimit(e Engine) time.Duration {
	d := m.BudgetFor(e)
	if d <= 0 {
		return 500 * time.Millisecond
	}
	d *= 2
	if d < 200*time.Millisecond {
		d = 200 * time.Millisecond
	}
	return d
}

// SetEnabled 打开/关闭某个引擎；关闭时立即清除熔断状态。
func (m *Manager) SetEnabled(e Engine, enabled bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	st := m.state(e)
	m.mu.Unlock()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.enabled = enabled
	if !enabled {
		st.circuitOpen = false
		st.probe = false
		st.until = time.Time{}
		st.failStreak = 0
	}
}

// Enabled 返回引擎是否启用。
func (m *Manager) Enabled(e Engine) bool {
	if m == nil {
		return true
	}
	m.mu.Lock()
	st := m.state(e)
	m.mu.Unlock()
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.enabled
}

// Allow 判断引擎当前是否允许调用：启用且熔断器未打开。half-open 只允许
// 一个探测请求进入，避免恢复瞬间所有并发请求同时打到刚失败的引擎。
func (m *Manager) Allow(e Engine) bool {
	if m == nil {
		return true
	}
	m.mu.Lock()
	st := m.state(e)
	m.mu.Unlock()
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.enabled {
		return false
	}
	if st.circuitOpen {
		if time.Now().Before(st.until) {
			return false
		}
		if st.probe {
			return false
		}
		st.probe = true
		return true
	}
	return true
}

// AdmitDeferred 只控制影子/后台引擎的采样准入，不改变正式引擎裁决顺序。
// 最近 p95 接近或超过单引擎预算时按固定步长降低采样率；空闲或样本不足时
// 自动恢复全量。信用计数器让抽样均匀分布，避免一次突发连续放行/丢弃。
func (m *Manager) AdmitDeferred(e Engine) bool {
	if m == nil {
		return true
	}
	if !m.Allow(e) {
		return false
	}
	m.mu.Lock()
	st := m.state(e)
	m.mu.Unlock()
	st.mu.Lock()
	defer st.mu.Unlock()
	rate := deferredRateLocked(st, time.Now())
	st.deferRate = rate
	st.deferSeq++
	st.deferCredit += rate
	if st.deferCredit < 1 {
		st.deferDropped++
		return false
	}
	st.deferCredit--
	st.deferAllowed++
	return true
}

func deferredRateLocked(st *engineState, now time.Time) float64 {
	if st == nil || st.budget <= 0 || len(st.latencies) < 8 || st.lastSeen.IsZero() || now.Sub(st.lastSeen) > 30*time.Second {
		return 1
	}
	_, p95MS := latencyStats(st.latencies)
	ratio := p95MS * float64(time.Millisecond) / float64(st.budget)
	switch {
	case ratio > 1:
		return 0.10
	case ratio > 0.80:
		return 0.25
	case ratio > 0.55:
		return 0.50
	case ratio > 0.35:
		return 0.75
	default:
		return 1
	}
}

// Record 记录一次调用结果。连续失败/超时/慢调用达到阈值后打开熔断器。
func (m *Manager) Record(e Engine, outcome Outcome, latency time.Duration, errText string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	st := m.state(e)
	m.mu.Unlock()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.probe = false
	st.lastSeen = time.Now()
	// 以微秒记录：YARA/DFI 等亚毫秒引擎如果按毫秒截断会恒为 0，
	// 页面上看起来“条不动”，也分不清是没跑还是很快。
	st.lastLatency = latency.Microseconds()
	if outcome != OutcomeSkip {
		st.latencies = append(st.latencies, latency.Microseconds())
		if len(st.latencies) > 64 {
			st.latencies = st.latencies[len(st.latencies)-64:]
		}
	}
	slowLimit := st.budget * 2
	if slowLimit <= 0 {
		slowLimit = 500 * time.Millisecond
	}
	if slowLimit < 200*time.Millisecond {
		slowLimit = 200 * time.Millisecond
	}
	slow := outcome == OutcomeOK && latency > slowLimit
	switch outcome {
	case OutcomeOK:
		if slow {
			st.slowCalls++
			// 只有硬预算引擎把“成功但超预算”当失败处理。语义/HTML 是
			// 纯 CPU 同步调用，大页面天然可能超过 500ms，若也计入熔断，
			// 会因页面体积把语义引擎误熔断，反而丢掉广告清理能力。
			if e == EngineRust || e == EngineYARA || e == EngineHLS {
				st.timeouts++
				st.failStreak++
				st.lastError = fmt.Sprintf("slow call %s > %s", latency.Round(time.Millisecond), slowLimit.Round(time.Millisecond))
			}
			break
		}
		st.failStreak = 0
		st.circuitOpen = false
		st.until = time.Time{}
		st.lastError = ""
	case OutcomeTimeout:
		st.timeouts++
		st.failStreak++
	case OutcomeError:
		st.fails++
		st.failStreak++
	case OutcomeSkip:
		st.skips++
		return
	default:
		return
	}
	if errText != "" && (outcome == OutcomeError || outcome == OutcomeTimeout) {
		st.lastError = errText
	}
	if st.failStreak >= m.failLimit {
		st.circuitOpen = true
		st.probe = false
		st.until = time.Now().Add(m.backoff)
	}
}

// Observe 记录一条跨引擎证据，返回当前累计条数。
func (m *Manager) Observe(ev Evidence) uint64 {
	if m == nil {
		return 0
	}
	if ev.At.IsZero() {
		ev.At = time.Now()
	}
	m.evMu.Lock()
	m.evCounts[ev.Engine]++
	// 同一引擎同一阶段/动作/原因的连续事件在 1 分钟内折叠成一条计数，
	// 避免 DFI 候选反复命中时把 32 条最近证据全部刷掉。
	if n := len(m.evRecent); n > 0 {
		last := &m.evRecent[n-1]
		if last.Engine == ev.Engine && last.Stage == ev.Stage && last.Scope == ev.Scope &&
			last.Action == ev.Action && last.Reason == ev.Reason && ev.At.Sub(last.At) <= time.Minute {
			last.Count++
			last.At = ev.At
			m.evMu.Unlock()
			return m.evidence.Add(1)
		}
	}
	ev.Count = 1
	m.evRecent = append(m.evRecent, ev)
	if len(m.evRecent) > 32 {
		m.evRecent = m.evRecent[len(m.evRecent)-32:]
	}
	m.evMu.Unlock()
	return m.evidence.Add(1)
}

// EvidenceStats 返回按引擎的证据计数和最近证据。状态页只读取快照，
// 不直接遍历编排器内部 map，避免 UI 轮询与引擎热路径争锁。
func (m *Manager) EvidenceStats() (map[string]uint64, []Evidence) {
	if m == nil {
		return nil, nil
	}
	m.evMu.Lock()
	defer m.evMu.Unlock()
	counts := make(map[string]uint64, len(m.evCounts))
	for e, n := range m.evCounts {
		counts[string(e)] = n
	}
	recent := make([]Evidence, len(m.evRecent))
	copy(recent, m.evRecent)
	return counts, recent
}

// EvidenceCount 返回已记录的证据条数。
func (m *Manager) EvidenceCount() uint64 {
	if m == nil {
		return 0
	}
	return m.evidence.Load()
}

// Snapshot 返回稳定的健康快照，按固定顺序排列，避免 UI 顺序抖动。
func (m *Manager) Snapshot() []Health {
	if m == nil {
		return nil
	}
	order := []Engine{EngineRust, EngineHLS, EngineYARA, EngineSemantic, EngineHTML, EngineURL, EngineDFI, EngineIPS,
		EnginePageGuard, EngineLatent, EngineMedia, EngineC2, EngineDNS}
	m.mu.Lock()
	states := make([]*engineState, len(order))
	for i, e := range order {
		states[i] = m.state(e)
	}
	m.mu.Unlock()
	out := make([]Health, 0, len(order))
	for i, e := range order {
		st := states[i]
		st.mu.Lock()
		now := time.Now()
		// 超过 5 分钟没有调用就清空延迟窗口，避免空闲后 UI 仍显示
		// 上一次高峰期的 p95，把“空闲”误读成“当前很慢/很快”。
		if !st.lastSeen.IsZero() && now.Sub(st.lastSeen) > 5*time.Minute {
			st.latencies = nil
			st.lastLatency = 0
		}
		open := st.circuitOpen && now.Before(st.until)
		avg, p95 := latencyStats(st.latencies)
		deferRate := st.deferRate
		if deferRate == 0 {
			deferRate = deferredRateLocked(st, now)
		}
		h := Health{
			Name: string(e), Enabled: st.enabled, CircuitOpen: open,
			Fails: st.fails, Skips: st.skips, Timeouts: st.timeouts, SlowCalls: st.slowCalls,
			DeferRate: deferRate, DeferAllowed: st.deferAllowed, DeferDropped: st.deferDropped,
			BudgetMS:      usToMS(int64(st.budget / time.Microsecond)),
			LastLatencyMS: usToMS(st.lastLatency), AvgLatencyMS: avg, P95LatencyMS: p95,
			Samples: len(st.latencies), LastError: st.lastError, LastSeen: st.lastSeen,
		}
		if open {
			h.CircuitUntil = st.until
		}
		st.mu.Unlock()
		out = append(out, h)
	}
	return out
}

func (m *Manager) state(e Engine) *engineState {
	if m.engines == nil {
		m.engines = map[Engine]*engineState{}
	}
	st := m.engines[e]
	if st == nil {
		st = &engineState{enabled: true, budget: defaultEngineBudget(e)}
		m.engines[e] = st
	}
	return st
}

// latencyStats 返回最近窗口的均价和 p95。样本上限 64，排序成本可忽略。
// usToMS 把微秒换算成毫秒，保留亚毫秒精度。
func usToMS(us int64) float64 {
	return float64(us) / 1000
}

func latencyStats(in []int64) (avg, p95 float64) {
	if len(in) == 0 {
		return 0, 0
	}
	var sum int64
	for _, v := range in {
		sum += v
	}
	avg = usToMS(sum / int64(len(in)))
	cp := append([]int64(nil), in...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(float64(len(cp)-1) * 0.95)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return avg, usToMS(cp[idx])
}
