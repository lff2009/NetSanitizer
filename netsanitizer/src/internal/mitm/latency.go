package mitm

import (
	"fmt"
	"math/bits"
	"sync"
	"sync/atomic"
	"time"

	crosspkg "github.com/netsanitizer/netsanitizer/internal/cross"
)

// stageHist 是分阶段延迟的 O(1) 直方图：按微秒做 2 的幂分桶。
// 它只记录计数与分桶，不保存每次请求，避免高频请求下锁竞争和内存增长。
type stageHist struct {
	buckets [64]atomic.Uint64
	count   atomic.Uint64
	sumUS   atomic.Uint64
	maxUS   atomic.Uint64
}

func (h *stageHist) observe(d time.Duration) {
	if d < 0 {
		d = 0
	}
	us := uint64(d.Microseconds())
	idx := bits.Len64(us)
	if idx > 63 {
		idx = 63
	}
	h.buckets[idx].Add(1)
	h.count.Add(1)
	h.sumUS.Add(us)
	for {
		old := h.maxUS.Load()
		if us <= old || h.maxUS.CompareAndSwap(old, us) {
			break
		}
	}
}

// StageStats 是给 LuCI 的稳定 JSON 形状；百分位是分桶上界，略偏保守。
type StageStats struct {
	Count uint64  `json:"count"`
	AvgMS float64 `json:"avg_ms"`
	P50MS float64 `json:"p50_ms"`
	P95MS float64 `json:"p95_ms"`
	P99MS float64 `json:"p99_ms"`
	MaxMS float64 `json:"max_ms"`
}

func (h *stageHist) snapshot() StageStats {
	n := h.count.Load()
	out := StageStats{Count: n}
	if n == 0 {
		return out
	}
	out.AvgMS = float64(h.sumUS.Load()) / float64(n) / 1000
	out.MaxMS = float64(h.maxUS.Load()) / 1000
	out.P50MS = h.percentile(0.50, n)
	out.P95MS = h.percentile(0.95, n)
	out.P99MS = h.percentile(0.99, n)
	return out
}

func (h *stageHist) percentile(p float64, total uint64) float64 {
	if total == 0 {
		return 0
	}
	want := uint64(float64(total) * p)
	if want < 1 {
		want = 1
	}
	var seen uint64
	for i := 0; i < len(h.buckets); i++ {
		seen += h.buckets[i].Load()
		if seen >= want {
			if i == 0 {
				return 0
			}
			// bucket i 覆盖 (2^(i-1), 2^i] 微秒，用上界换算成毫秒；
			// 分桶上界可能大于真实最大值，封顶到 max，避免出现 p95 > max。
			est := float64(uint64(1)<<uint(i)) / 1000
			if m := outMax(h); est > m {
				return m
			}
			return est
		}
	}
	return outMax(h)
}

func outMax(h *stageHist) float64 {
	return float64(h.maxUS.Load()) / 1000
}

// LatencyStatus 汇总一次请求链路的主要阶段。
type LatencyStatus struct {
	TLS      StageStats `json:"tls"`
	TLSWait  StageStats `json:"tls_wait"`
	Upstream StageStats `json:"upstream"`
	Match    StageStats `json:"match"`
	Body     StageStats `json:"body"`
	Rewrite  StageStats `json:"rewrite"`
	Total    StageStats `json:"total"`
}

type latencyStats struct {
	tls      stageHist
	tlsWait  stageHist
	upstream stageHist
	match    stageHist
	body     stageHist
	rewrite  stageHist
	total    stageHist
}

func (l *latencyStats) snapshot() LatencyStatus {
	return LatencyStatus{
		TLS:      l.tls.snapshot(),
		TLSWait:  l.tlsWait.snapshot(),
		Upstream: l.upstream.snapshot(),
		Match:    l.match.snapshot(),
		Body:     l.body.snapshot(),
		Rewrite:  l.rewrite.snapshot(),
		Total:    l.total.snapshot(),
	}
}

// Merge 合并多实例的分阶段统计。百分位按请求数加权平均，最大值取最大。
func (s *StageStats) Merge(o StageStats) {
	if o.Count == 0 {
		return
	}
	if s.Count == 0 {
		*s = o
		return
	}
	total := s.Count + o.Count
	w := float64(s.Count) / float64(total)
	w2 := float64(o.Count) / float64(total)
	s.AvgMS = s.AvgMS*w + o.AvgMS*w2
	s.P50MS = s.P50MS*w + o.P50MS*w2
	s.P95MS = s.P95MS*w + o.P95MS*w2
	s.P99MS = s.P99MS*w + o.P99MS*w2
	if o.MaxMS > s.MaxMS {
		s.MaxMS = o.MaxMS
	}
	s.Count = total
}

// MergeLatency 把多个实例的 LatencyStatus 合并成一份。
func MergeLatency(dst, src *LatencyStatus) {
	dst.TLS.Merge(src.TLS)
	dst.TLSWait.Merge(src.TLSWait)
	dst.Upstream.Merge(src.Upstream)
	dst.Match.Merge(src.Match)
	dst.Body.Merge(src.Body)
	dst.Rewrite.Merge(src.Rewrite)
	dst.Total.Merge(src.Total)
}

// Trace 是最近一次请求的可读诊断记录；只保留少量样本，不写盘。
type Trace struct {
	Time       string            `json:"time"`
	FlowID     string            `json:"flow_id"`
	Proto      string            `json:"proto"`
	Client     string            `json:"client"`
	Host       string            `json:"host"`
	URL        string            `json:"url"`
	Action     string            `json:"action"`
	Rule       string            `json:"rule"`
	Engine     string            `json:"engine,omitempty"`
	Ruleset    string            `json:"ruleset,omitempty"`
	Build      string            `json:"build,omitempty"`
	Model      string            `json:"model,omitempty"`
	CacheHit   bool              `json:"cache_hit"`
	MatchMS    float64           `json:"match_ms"`
	UpstreamMS float64           `json:"upstream_ms"`
	BodyMS     float64           `json:"body_ms"`
	RewriteMS  float64           `json:"rewrite_ms"`
	TotalMS    float64           `json:"total_ms"`
	Evidence   []crosspkg.Signal `json:"evidence,omitempty"`
}

type traceBox struct {
	mu    sync.Mutex
	items []Trace
	max   int
}

func (b *traceBox) add(t Trace) {
	b.mu.Lock()
	b.items = append(b.items, t)
	if len(b.items) > b.max {
		b.items = b.items[len(b.items)-b.max:]
	}
	b.mu.Unlock()
}

func (b *traceBox) snapshot() []Trace {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Trace, len(b.items))
	copy(out, b.items)
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func (s *Server) recordTrace(t Trace) {
	if s.traceCh == nil {
		return
	}
	if len(t.URL) > 200 {
		t.URL = t.URL[:200] + "…"
	}
	select {
	case s.traceCh <- t:
	default:
		// 诊断采样不阻塞请求；队列满时丢弃最旧的未处理样本。
	}
}

func (s *Server) traceLoop() {
	for t := range s.traceCh {
		s.traceBox.add(t)
	}
}

func ms(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000
}

func formatMS(v float64) string {
	return fmt.Sprintf("%.1fms", v)
}
