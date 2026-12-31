// Package cross 维护 NetSanitizer 多引擎的交叉验证账本。
//
// 它不改变拦截决策，只回答三个问题：
//   - 同一次请求里，哪些引擎各自给出了结论（URL/DFI/HLS/语义/DNS）；
//   - 这些结论是一致、补漏，还是只有单一引擎在说话；
//   - 哪些“规则放行但疑似媒体”的请求需要交给 DFI 做流级复核。
//
// 账本只保留内存计数与最近事件，不写数据库；focus 队列单独落 JSONL，
// 由 netsanitizer-dfi 读取后提高对应 host 的流分析优先级。
package cross

import (
	"encoding/json"
	"os"
	"strings"
	"sync"
	"time"
)

// 引擎标识。HLS 同时承担“规则预判”和“清单确认”两个阶段，因此单独区分。
const (
	EngineDNS      = "dns"
	EngineURL      = "url"
	EngineDFI      = "dfi"
	EngineHLS      = "hls"
	EngineSemantic = "semantic"
	EngineRust     = "rust"
	EngineAnti     = "anti"
	EngineBehavior = "behavior"
	EngineLatent   = "latent"
	EngineYARA     = "yara"
	EngineIPS      = "ips"
	EngineMedia    = "media"
	EngineHTML     = "html"
)

const (
	recentMax = 24
	hostMax   = 8192
)

// Signal 是账本里的一条引擎结论。
type Signal struct {
	Time    string `json:"time"`
	Host    string `json:"host"`
	URL     string `json:"url,omitempty"`
	Engine  string `json:"engine"`
	Verdict string `json:"verdict"` // block / confirm / predict / defer / match / diff
	Rule    string `json:"rule,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// Stats 是暴露到 status.json / LuCI 的交叉验证快照。
type Stats struct {
	Enabled       bool              `json:"enabled"`
	Requests      uint64            `json:"requests"`
	Signals       uint64            `json:"signals"`
	URLPass       uint64            `json:"url_pass"`
	RuleBlocks    uint64            `json:"rule_blocks"`
	SameReqPairs  uint64            `json:"same_request_pairs"`
	DNSBlocks     uint64            `json:"dns_blocks"`
	DFIBlocks     uint64            `json:"dfi_blocks"`
	DFIFill       uint64            `json:"dfi_fill"`
	HLSConfirms   uint64            `json:"hls_confirms"`
	HLSPredicts   uint64            `json:"hls_predicts"`
	HLSDeferred   uint64            `json:"hls_deferred"`
	SemanticDrops uint64            `json:"semantic_drops"`
	YARAHits      uint64            `json:"yara_hits"`
	YARABlocks    uint64            `json:"yara_blocks"`
	YARADefers    uint64            `json:"yara_defers"`
	MediaHits     uint64            `json:"media_hits"`
	MediaBlocks   uint64            `json:"media_blocks"`
	IPSBans       uint64            `json:"ips_bans"`
	IPSHits       uint64            `json:"ips_blocked_hits"`
	IPSTriggers   uint64            `json:"ips_triggers"`
	AntiHits      uint64            `json:"anti_hits"`
	AntiFill      uint64            `json:"anti_fill"`
	AntiToDFI     uint64            `json:"anti_to_dfi"`
	BehaviorHits  uint64            `json:"behavior_hits"`
	BehaviorDefer uint64            `json:"behavior_defer"`
	BehaviorToDFI uint64            `json:"behavior_to_dfi"`
	LatentDiffs   uint64            `json:"latent_diffs"`
	LatentCross   uint64            `json:"latent_cross"`
	LatentToDFI   uint64            `json:"latent_to_dfi"`
	PageBreaks    uint64            `json:"page_breaks"`
	MultiEngine   uint64            `json:"multi_engine"`
	SingleEngine  uint64            `json:"single_engine"`
	ShadowDiffs   uint64            `json:"shadow_diffs"`
	FocusEvents   uint64            `json:"focus_events"`
	FocusHosts    int               `json:"focus_hosts"`
	AgreeHosts    int               `json:"agree_hosts"`
	ConflictHosts int               `json:"conflict_hosts"`
	MultiHosts    int               `json:"multi_hosts"`
	SingleHosts   int               `json:"single_hosts"`
	Pairs         map[string]uint64 `json:"pairs,omitempty"`
	Recent        []Signal          `json:"recent,omitempty"`
}

type hostState struct {
	engines  map[string]time.Time
	verdicts map[string]string
	first    time.Time
	last     time.Time
}

type counters struct {
	requests      uint64
	signals       uint64
	ruleBlocks    uint64
	urlPass       uint64
	sameReqPairs  uint64
	dnsBlocks     uint64
	dfiBlocks     uint64
	dfiFill       uint64
	hlsConfirms   uint64
	hlsPredicts   uint64
	hlsDeferred   uint64
	semanticDrops uint64
	antiHits      uint64
	antiFill      uint64
	antiToDFI     uint64
	behaviorHits  uint64
	behaviorDefer uint64
	behaviorToDFI uint64
	latentDiffs   uint64
	latentCross   uint64
	latentToDFI   uint64
	pageBreaks    uint64
	yaraHits      uint64
	yaraBlocks    uint64
	yaraDefers    uint64
	mediaHits     uint64
	mediaBlocks   uint64
	ipsBans       uint64
	ipsHits       uint64
	ipsTriggers   uint64
	multiEngine   uint64
	singleEngine  uint64
	pairs         map[string]uint64
}

// Ledger 是进程内共享的交叉验证账本。
type Ledger struct {
	enabled bool
	window  time.Duration

	mu      sync.Mutex
	c       counters
	hosts   map[string]*hostState
	recent  []Signal
	focusAt map[string]time.Time

	focusPath string
	focusMu   sync.Mutex
	focusN    uint64
	focusAnti uint64
	focusBeh  uint64
	focusLat  uint64
}

// New 创建账本；enabled=false 时只保留空快照，不产生额外开销。
func New(enabled bool, focusPath string) *Ledger {
	return &Ledger{
		enabled:   enabled,
		window:    10 * time.Minute,
		c:         counters{pairs: map[string]uint64{}},
		hosts:     map[string]*hostState{},
		focusAt:   map[string]time.Time{},
		focusPath: focusPath,
	}
}

// Tx 是一次请求内的临时账本。调用方按阶段 Note，最后 End 结算。
type Tx struct {
	l       *Ledger
	Host    string
	URL     string
	Client  string
	engines map[string]string
	details map[string]string
	signals []Signal
}

func (l *Ledger) Begin(host, url, client string) *Tx {
	if l == nil || !l.enabled {
		return nil
	}
	l.mu.Lock()
	l.c.requests++
	l.mu.Unlock()
	return &Tx{
		l:       l,
		Host:    strings.ToLower(strings.TrimSuffix(host, ".")),
		URL:     url,
		Client:  client,
		engines: map[string]string{},
		details: map[string]string{},
	}
}

// Signals 返回本次请求已经记录的引擎证据副本，供统一 Trace 汇总。
// Tx 只在单个请求生命周期内使用，因此这里不需要额外加锁。
func (tx *Tx) Signals() []Signal {
	if tx == nil || len(tx.signals) == 0 {
		return nil
	}
	out := make([]Signal, len(tx.signals))
	copy(out, tx.signals)
	return out
}

// Note 记录一次引擎结论。同一引擎在同一请求里保留最强结论：
// block/confirm > predict > defer > match。
func (tx *Tx) Note(engine, verdict, rule, detail string) {
	if tx == nil {
		return
	}
	if old, ok := tx.engines[engine]; ok && verdictRank(old) >= verdictRank(verdict) {
		if old == verdict {
			tx.details[engine] = detail
			for i := len(tx.signals) - 1; i >= 0; i-- {
				if tx.signals[i].Engine == engine {
					tx.signals[i].Detail = detail
					break
				}
			}
		}
		return
	}
	tx.engines[engine] = verdict
	tx.details[engine] = detail
	tx.signals = append(tx.signals, Signal{
		Time:    time.Now().Format("15:04:05"),
		Host:    tx.Host,
		URL:     tx.URL,
		Engine:  engine,
		Verdict: verdict,
		Rule:    rule,
		Detail:  detail,
	})
}

func verdictRank(v string) int {
	switch v {
	case "block", "confirm":
		return 4
	case "predict":
		return 3
	case "defer", "diff":
		return 2
	case "match":
		return 1
	default:
		return 0
	}
}

// End 结算一次请求：计算单引擎/多引擎、补漏和引擎对计数。
func (tx *Tx) End() {
	if tx == nil || len(tx.engines) == 0 {
		return
	}
	l := tx.l
	l.mu.Lock()
	defer l.mu.Unlock()

	l.c.signals += uint64(len(tx.signals))
	for _, s := range tx.signals {
		l.addRecentLocked(s)
	}

	urlBlocked := false
	for engine, verdict := range tx.engines {
		if engine == EngineURL && verdict == "block" {
			urlBlocked = true
			break
		}
	}
	for engine, verdict := range tx.engines {
		switch engine {
		case EngineURL:
			if verdict == "block" {
				l.c.ruleBlocks++
			} else if verdict == "allow" {
				l.c.urlPass++
			}
		case EngineDFI:
			if verdict == "block" {
				l.c.dfiBlocks++
				if !urlBlocked {
					l.c.dfiFill++
				}
			}
		case EngineHLS:
			switch verdict {
			case "confirm":
				l.c.hlsConfirms++
			case "predict":
				l.c.hlsPredicts++
				if strings.Contains(tx.details[engine], "live") {
					l.c.hlsDeferred++
				}
			case "defer":
				l.c.hlsDeferred++
			}
		case EngineSemantic:
			if verdict == "confirm" || verdict == "block" {
				l.c.semanticDrops++
			}
		case EngineYARA:
			switch verdict {
			case "confirm":
				l.c.yaraHits++
				if tx.details[engine] == "block" {
					l.c.yaraBlocks++
				}
			case "defer":
				l.c.yaraDefers++
			}
		}
	}

	if n := len(tx.engines); n >= 2 {
		l.c.multiEngine++
		l.c.sameReqPairs += uint64(n * (n - 1) / 2)
	} else if n == 1 {
		l.c.singleEngine++
	}
	l.observeHostLocked(tx.Host, tx.engines, time.Now())
}

// NoteDNS 由 DNS 前置阻断调用。DNS 发生在 HTTP 之前，无法进同一次 Tx，
// 因此按 host 做时间窗关联；后续 URL/DFI 命中会自动计入 dns+url / dns+dfi。
func (l *Ledger) NoteDNS(host, rule string) {
	if l == nil || !l.enabled || host == "" {
		return
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	s := Signal{Time: time.Now().Format("15:04:05"), Host: host, Engine: EngineDNS, Verdict: "block", Rule: rule}
	l.mu.Lock()
	l.c.signals++
	l.c.dnsBlocks++
	l.addRecentLocked(s)
	l.observeHostLocked(host, map[string]string{EngineDNS: "block"}, time.Now())
	l.mu.Unlock()
}

// NoteExternal 由页面端/离线模型异步上报，不属于某一次 HTTP Tx。
// fill 表示 URL 引擎已放行而该引擎补出了信号。
//
// 补漏规则：页面端 anti/behavior 或 latent diff 只要在同 host 上出现，
// 就主动写入 DFI focus 队列；latent 与页面信号交叉时额外记一次
// latent_cross，供 UI 判断“网络层没发现，但页面层和特征层同时异常”。
func (l *Ledger) NoteExternal(engine, host, verdict, rule, detail string, fill bool) {
	if l == nil || !l.enabled || host == "" {
		return
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	s := Signal{Time: time.Now().Format("15:04:05"), Host: host, Engine: engine, Verdict: verdict, Rule: rule, Detail: detail}
	l.mu.Lock()
	h := l.hosts[host]
	hadAnti := hasEngine(h, EngineAnti)
	hadBehavior := hasEngine(h, EngineBehavior)
	hadLatent := hasEngine(h, EngineLatent)

	l.c.signals++
	switch engine {
	case EngineAnti:
		l.c.antiHits++
		if fill {
			l.c.antiFill++
		}
		if hadLatent {
			l.c.latentCross++
		}
	case EngineBehavior:
		l.c.behaviorHits++
		if verdict == "defer" {
			l.c.behaviorDefer++
		}
		if hadLatent {
			l.c.latentCross++
		}
	case EngineLatent:
		if verdict == "diff" {
			l.c.latentDiffs++
			if hadAnti || hadBehavior {
				l.c.latentCross++
			}
		}
	case EngineMedia:
		l.c.mediaHits++
		if verdict == "block" {
			l.c.mediaBlocks++
		}
	}
	if verdict == "break" {
		l.c.pageBreaks++
	}
	l.addRecentLocked(s)
	l.observeHostLocked(host, map[string]string{engine: verdict}, time.Now())
	l.mu.Unlock()

	// Focus 自己维护去重和文件锁，必须放在 l.mu 之外，避免和 Stats 形成锁序。
	// 只有真正写入 focus 记录时才累计 toDFI，避免 UI 把节流丢弃的请求算成补漏。
	focused := false
	switch engine {
	case EngineAnti:
		focused = l.Focus(host, "", "page-anti-"+rule, "")
	case EngineBehavior:
		focused = l.Focus(host, "", "page-behavior-"+rule, "")
	case EngineLatent:
		if verdict == "diff" {
			focused = l.Focus(host, "", "latent-diff", "")
		}
	}
	if focused {
		l.mu.Lock()
		switch engine {
		case EngineAnti:
			l.c.antiToDFI++
		case EngineBehavior:
			l.c.behaviorToDFI++
		case EngineLatent:
			l.c.latentToDFI++
		}
		l.mu.Unlock()
	}
}

func hasEngine(h *hostState, engine string) bool {
	if h == nil {
		return false
	}
	_, ok := h.engines[engine]
	return ok
}

// hostVerdictConflict 只看明确的拦截/放行结论：block/confirm 对 allow/match。
// predict/defer/diff 是过程信号，不参与冲突判断，避免把 HLS 预判和语义
// 延迟确认误报成“引擎互相矛盾”。
func hostVerdictConflict(verdicts map[string]string) bool {
	block, allow := false, false
	for _, verdict := range verdicts {
		switch verdict {
		case "block", "confirm":
			block = true
		case "allow", "match":
			allow = true
		}
	}
	return block && allow
}

// observeHostLocked 维护 host -> engines。新引擎首次出现时，
// 与已有引擎逐个生成一对计数；同一对只记一次，避免请求量刷高一致率。
func (l *Ledger) observeHostLocked(host string, engines map[string]string, now time.Time) {
	if host == "" {
		return
	}
	h, ok := l.hosts[host]
	if !ok {
		if len(l.hosts) >= hostMax {
			l.pruneHostsLocked(now)
		}
		h = &hostState{
			engines:  map[string]time.Time{},
			verdicts: map[string]string{},
			first:    now,
		}
		l.hosts[host] = h
	}
	for engine, verdict := range engines {
		h.verdicts[engine] = verdict
		if _, seen := h.engines[engine]; seen {
			h.last = now
			continue
		}
		for old := range h.engines {
			l.c.pairs[pairKey(old, engine)]++
		}
		h.engines[engine] = now
		h.last = now
	}
}

func pairKey(a, b string) string {
	if a > b {
		a, b = b, a
	}
	return a + "+" + b
}

func (l *Ledger) addRecentLocked(s Signal) {
	l.recent = append(l.recent, s)
	if len(l.recent) > recentMax {
		l.recent = l.recent[len(l.recent)-recentMax:]
	}
}

func (l *Ledger) pruneHostsLocked(now time.Time) {
	for host, h := range l.hosts {
		if now.Sub(h.last) > l.window {
			delete(l.hosts, host)
		}
	}
}

// Focus 把“URL 规则放行但疑似媒体”的 host 写进 DFI 关注队列。
// 同一 host 30 秒内只写一次；队列超过 4MB 时滚动，避免写满 /tmp。
func (l *Ledger) Focus(host, url, reason, client string) bool {
	if l == nil || !l.enabled || l.focusPath == "" || host == "" {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	now := time.Now()
	// anti / behavior / latent 是不同证据类型；只按 host 去重会让后两类
	// 在同一 30s 窗口内被静默丢弃。按证据类型分别去重，同类仍保持节流。
	kind := "other"
	switch {
	case strings.HasPrefix(reason, "page-anti-"):
		kind = "anti"
	case strings.HasPrefix(reason, "page-behavior-"):
		kind = "behavior"
	case strings.HasPrefix(reason, "latent-"):
		kind = "latent"
	}
	focusKey := host + "|" + kind
	l.focusMu.Lock()
	if last, ok := l.focusAt[focusKey]; ok && now.Sub(last) < 30*time.Second {
		l.focusMu.Unlock()
		return false
	}
	if len(l.focusAt) > 2048 {
		for h, t := range l.focusAt {
			if now.Sub(t) > 10*time.Minute {
				delete(l.focusAt, h)
			}
		}
	}
	l.focusAt[focusKey] = now
	l.focusMu.Unlock()

	rec := struct {
		Time   string `json:"time"`
		Host   string `json:"host"`
		URL    string `json:"url,omitempty"`
		Reason string `json:"reason"`
		Client string `json:"client,omitempty"`
	}{Time: now.Format(time.RFC3339), Host: host, URL: url, Reason: reason, Client: client}
	b, err := json.Marshal(rec)
	if err != nil {
		return false
	}
	l.focusMu.Lock()
	defer l.focusMu.Unlock()
	if fi, err := os.Stat(l.focusPath); err == nil && fi.Size() > 4*1024*1024 {
		_ = os.Rename(l.focusPath, l.focusPath+".1")
	}
	f, err := os.OpenFile(l.focusPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return false
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()
	l.focusN++
	switch {
	case strings.HasPrefix(reason, "page-anti-"):
		l.focusAnti++
	case strings.HasPrefix(reason, "page-behavior-"):
		l.focusBeh++
	case strings.HasPrefix(reason, "latent-"):
		l.focusLat++
	}
	return true
}

// SetIPS 接收 IPS 状态快照。IPS 是独立 Rust 进程，无法在 HTTP Tx 内 Note；
// 这里只同步计数，不伪造跨引擎信号，避免把“IPS 封禁”误算成 URL/DFI 同请求证据。
func (l *Ledger) SetIPS(bans, hits, triggers uint64) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.c.ipsBans = bans
	l.c.ipsHits = hits
	l.c.ipsTriggers = triggers
	l.mu.Unlock()
}

// Stats 返回快照；host 一致/单引擎数量在快照时按时间窗统计。
func (l *Ledger) Stats() Stats {
	if l == nil {
		return Stats{Enabled: false}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.focusMu.Lock()
	focusN := l.focusN
	l.focusMu.Unlock()
	now := time.Now()
	agree, conflict, multi, single := 0, 0, 0, 0
	for _, h := range l.hosts {
		if now.Sub(h.last) > l.window {
			continue
		}
		switch len(h.engines) {
		case 0:
		case 1:
			single++
		default:
			multi++
			if hostVerdictConflict(h.verdicts) {
				conflict++
			} else {
				agree++
			}
		}
	}
	pairs := make(map[string]uint64, len(l.c.pairs))
	for k, v := range l.c.pairs {
		pairs[k] = v
	}
	recent := make([]Signal, len(l.recent))
	copy(recent, l.recent)
	for i, j := 0, len(recent)-1; i < j; i, j = i+1, j-1 {
		recent[i], recent[j] = recent[j], recent[i]
	}
	if len(recent) > 12 {
		recent = recent[:12]
	}
	return Stats{
		Enabled:       l.enabled,
		Requests:      l.c.requests,
		Signals:       l.c.signals,
		URLPass:       l.c.urlPass,
		RuleBlocks:    l.c.ruleBlocks,
		SameReqPairs:  l.c.sameReqPairs,
		DNSBlocks:     l.c.dnsBlocks,
		DFIBlocks:     l.c.dfiBlocks,
		DFIFill:       l.c.dfiFill,
		HLSConfirms:   l.c.hlsConfirms,
		HLSPredicts:   l.c.hlsPredicts,
		HLSDeferred:   l.c.hlsDeferred,
		SemanticDrops: l.c.semanticDrops,
		YARAHits:      l.c.yaraHits,
		YARABlocks:    l.c.yaraBlocks,
		YARADefers:    l.c.yaraDefers,
		MediaHits:     l.c.mediaHits,
		MediaBlocks:   l.c.mediaBlocks,
		IPSBans:       l.c.ipsBans,
		IPSHits:       l.c.ipsHits,
		IPSTriggers:   l.c.ipsTriggers,
		AntiHits:      l.c.antiHits,
		AntiFill:      l.c.antiFill,
		AntiToDFI:     l.c.antiToDFI,
		BehaviorHits:  l.c.behaviorHits,
		BehaviorDefer: l.c.behaviorDefer,
		BehaviorToDFI: l.c.behaviorToDFI,
		LatentDiffs:   l.c.latentDiffs,
		LatentCross:   l.c.latentCross,
		LatentToDFI:   l.c.latentToDFI,
		PageBreaks:    l.c.pageBreaks,
		MultiEngine:   l.c.multiEngine,
		SingleEngine:  l.c.singleEngine,
		FocusEvents:   focusN,
		FocusHosts:    len(l.focusAt),
		AgreeHosts:    agree,
		ConflictHosts: conflict,
		MultiHosts:    multi,
		SingleHosts:   single,
		Pairs:         pairs,
		Recent:        recent,
	}
}
