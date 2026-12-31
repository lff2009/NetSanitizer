package dfi

import (
	"sort"
	"strings"
	"time"
)

// HoldoutSample 是一条不参与在线训练、只用于评估的弱标签样本。
// Features 保存的是当次 model features，评估时用当前模型重新算概率，
// 避免把模型训练过程中不断变化的输出当成固定预测。
type HoldoutSample struct {
	Host      string
	Source    string
	GroupKey  string
	Label     int
	Features  map[string]float64
	FirstSeen time.Time
}

// MissedSample 是 holdout 中被漏掉的正例，仅保留解释召回缺口所需的最小字段。
type MissedSample struct {
	Host        string  `json:"host"`
	Source      string  `json:"source,omitempty"`
	Probability float64 `json:"probability"`
}

// MissedBand 是漏检正例的概率分布桶。
type MissedBand struct {
	Label string `json:"label"`
	Count uint64 `json:"count"`
}

// Metrics 是 holdout 上的二分类指标。Threshold 是模型概率阈值，
// 不是启发式 score；PR-AUC 使用 average precision 近似。
type Metrics struct {
	Samples         uint64  `json:"samples"`
	Positives       uint64  `json:"positives"`
	Negatives       uint64  `json:"negatives"`
	EvaluationReady bool    `json:"evaluation_ready"`
	TP              uint64  `json:"tp"`
	FP              uint64  `json:"fp"`
	TN              uint64  `json:"tn"`
	FN              uint64  `json:"fn"`
	Threshold       float64 `json:"threshold"`
	Precision       float64 `json:"precision"`
	Recall          float64 `json:"recall"`
	F1              float64 `json:"f1"`
	Accuracy        float64 `json:"accuracy"`
	PRAUC           float64 `json:"pr_auc"`
	// MaxPositiveProb / BestF1Threshold / BestF1 是排序能力诊断：
	// 如果最大正例概率都接近 0，说明不是阈值问题，而是模型在 holdout 上
	// 没有区分度，继续降阈值只会放大误封。
	MaxPositiveProb float64 `json:"max_positive_prob"`
	BestF1Threshold float64 `json:"best_f1_threshold"`
	BestF1          float64 `json:"best_f1"`
	// BestF1Precision/BestF1Recall 是 best-F1 切点处的精度和召回。阈值校准
	// 只有在这个切点上精度达标才允许移动阈值，避免“降阈值换召回”变成放大误封。
	BestF1Precision float64 `json:"best_f1_precision"`
	BestF1Recall    float64 `json:"best_f1_recall"`
	// Brier/ECE 衡量概率本身是否校准：阈值 0.85 只有在概率尺度校准后
	// 才代表“85% 把握”，否则只能当作排序分数用。
	Brier float64 `json:"brier"`
	ECE   float64 `json:"ece"`
	// GateThreshold/GatePrecision/GateRecall 是“满足精度门禁的最大召回切点”。
	// 阈值校准优先用它，而不是 best-F1 切点：best-F1 允许用精度换召回，
	// 而生产门禁要求的是“精度不低于 X”的前提下尽量多拦。
	GateThreshold       float64 `json:"gate_threshold"`
	GatePrecision       float64 `json:"gate_precision"`
	GateRecall          float64 `json:"gate_recall"`
	RecallAtPrecision95 float64 `json:"recall_at_precision_95"`
	// StrongPositives/StrongPrecision/StrongRecall 只在“非 engine-block”的
	// 正例上评估：engine-block 是已知规则已覆盖的流量，用它衡量 DFI 对
	// 未知流的识别能力会系统性低估精度。该口径只做诊断，不替代门禁。
	StrongPositives uint64  `json:"strong_positives"`
	StrongTP        uint64  `json:"strong_tp"`
	StrongPrecision float64 `json:"strong_precision"`
	StrongRecall    float64 `json:"strong_recall"`
	// 召回诊断：FN 落在哪些概率区间、离阈值多近、具体 host 是什么。
	// 只用于诊断和人工复核，不改变拦截决策。
	NearMiss uint64         `json:"near_miss"`
	FNBands  []MissedBand   `json:"fn_bands,omitempty"`
	Missed   []MissedSample `json:"missed,omitempty"`
	// PositiveFloorActive 表示 holdout 正样本仍在冷启动保底抽样阶段。
	// 此阶段正例被全量收进 holdout，precision 会被抬高，不能作为放行依据。
	PositiveFloorActive bool      `json:"positive_floor_active"`
	UpdatedAt           time.Time `json:"updated_at,omitempty"`
}

// Holdout 按 host（无 host 时按流 ID）做确定性切分，约每 100 条留出 ratio 条。
// 同一 host 的所有流进入同一侧，避免同域名同时出现在训练和评估里。
type Holdout struct {
	ratio       int
	max         int
	maxPerGroup int
	floor       int
	byID        map[string]*HoldoutSample
	groupCounts map[string]int
	order       []string
	posOrder    []string
	negOrder    []string
	lastTrim    time.Time
}

func NewHoldout(percent, max int) *Holdout {
	if percent <= 0 {
		percent = 20
	}
	if percent > 50 {
		percent = 50
	}
	if max <= 0 {
		max = 4096
	}
	cap := max / 8
	if cap < 64 {
		cap = 64
	}
	if cap > 256 {
		cap = 256
	}
	return &Holdout{
		ratio:       percent,
		max:         max,
		maxPerGroup: cap,
		byID:        make(map[string]*HoldoutSample),
		groupCounts: make(map[string]int),
	}
}

// SetPositiveFloor 调整冷启动正样本保底。正例太少时 holdout 指标没有统计
// 意义，生产 runner 会把它提高到 300；离线训练仍可用默认值。
func (h *Holdout) SetPositiveFloor(n int) {
	if h == nil {
		return
	}
	if n < 8 {
		n = 8
	}
	if n > h.max/2 {
		n = h.max / 2
	}
	h.floor = n
}

func holdoutHash(key string) uint64 {
	h := uint64(1469598103934665603)
	for i := 0; i < len(key); i++ {
		h ^= uint64(key[i])
		h *= 1099511628211
	}
	return h
}

func (h *Holdout) isHoldout(key string) bool {
	if h == nil || key == "" || h.ratio <= 0 {
		return false
	}
	return int(holdoutHash(key)%100) < h.ratio
}

// positiveCount 是 holdout 当前正样本数。正样本来自被阻断域名的流，
// 数量远少于负样本，需要单独统计与保护。
func (h *Holdout) positiveCount() int {
	n := 0
	for _, s := range h.byID {
		if s.Label > 0 {
			n++
		}
	}
	return n
}

// positiveFloor 是冷启动正样本保底阈值：默认 max/64，范围 [8,64]；
// 生产可通过 SetPositiveFloor 提高到 300，保证 holdout 指标有统计意义。
func (h *Holdout) positiveFloor() int {
	if h.floor > 0 {
		return h.floor
	}
	f := h.max / 64
	if f < 8 {
		f = 8
	}
	if f > 64 {
		f = 64
	}
	return f
}

func (h *Holdout) PositiveFloor() int { return h.positiveFloor() }

func (h *Holdout) PositiveFloorActive() bool { return h.positiveCount() < h.positiveFloor() }

// evictOne 在 holdout 满时淘汰一条样本。先淘汰最老负样本，
// 正样本稀少，不能被 4k 负样本按 FIFO 挤掉；只有没有负样本时才淘汰正样本。
func (h *Holdout) evictOne() {
	for len(h.negOrder) > 0 {
		k := h.negOrder[0]
		h.negOrder = h.negOrder[1:]
		if s := h.byID[k]; s != nil && s.Label <= 0 {
			h.drop(k, s)
			return
		}
	}
	for len(h.posOrder) > 0 {
		k := h.posOrder[0]
		h.posOrder = h.posOrder[1:]
		if s := h.byID[k]; s != nil {
			h.drop(k, s)
			return
		}
	}
	if len(h.order) > 0 {
		k := h.order[0]
		h.order = h.order[1:]
		if s := h.byID[k]; s != nil {
			h.drop(k, s)
		}
	}
}

func (h *Holdout) drop(key string, s *HoldoutSample) {
	delete(h.byID, key)
	if s.GroupKey != "" {
		if h.groupCounts[s.GroupKey] > 0 {
			h.groupCounts[s.GroupKey]--
		}
		if h.groupCounts[s.GroupKey] == 0 {
			delete(h.groupCounts, s.GroupKey)
		}
	}
}

// Observe 返回该样本是否被留出。splitKey 用于确定性分组，sampleKey 用于去重；
// 有 host 时 splitKey 应传 host，让同域名的流进入同一侧。
func (h *Holdout) Observe(splitKey, sampleKey, host string, x map[string]float64, label int, source string, now time.Time) bool {
	if h == nil {
		return false
	}
	if sampleKey == "" {
		sampleKey = splitKey
	}
	selected := h.isHoldout(splitKey)
	if !selected && label > 0 && h.positiveCount() < h.positiveFloor() {
		// 冷启动阶段正样本太稀疏，按 sampleKey 20% 抽样也要几十分钟才攒够；
		// 这里先全量收正样本，攒到 floor 后恢复 host 分组切分。
		selected = true
	}
	if !selected {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	if old := h.byID[sampleKey]; old != nil {
		old.Host = host
		old.Source = source
		old.Label = label
		old.Features = cloneFeatures(x)
		return true
	}
	group := host
	if group == "" {
		group = splitKey
	}
	if group == "" {
		group = sampleKey
	}
	if h.maxPerGroup > 0 && h.groupCounts[group] >= h.maxPerGroup {
		// 单一高频域名不能占满 holdout；否则 ad host 可以刷出上千条正例，
		// precision 和 PR-AUC 会退化成只有正例的假指标。
		return false
	}
	for len(h.byID) >= h.max {
		h.evictOne()
	}
	h.byID[sampleKey] = &HoldoutSample{
		Host:      host,
		Source:    source,
		GroupKey:  group,
		Label:     label,
		Features:  cloneFeatures(x),
		FirstSeen: now,
	}
	h.groupCounts[group]++
	if label > 0 {
		h.posOrder = append(h.posOrder, sampleKey)
	} else {
		h.negOrder = append(h.negOrder, sampleKey)
	}
	h.order = append(h.order, sampleKey)
	return true
}

// gateMinTP 是精度门禁切点要求的最小正例命中数。
const gateMinTP = 3

func cloneFeatures(x map[string]float64) map[string]float64 {
	out := make(map[string]float64, len(x))
	for k, v := range x {
		out[k] = v
	}
	return out
}

// Evaluate 用当前模型在 holdout 上重算概率，输出阈值相关指标和 average precision。
func (h *Holdout) Evaluate(m *LinearModel, threshold float64) Metrics {
	return h.evaluate(m, threshold, false, 0)
}

// EvaluateGate 在 Evaluate 的基础上额外算“精度 ≥ minPrecision 的最大召回切点”，
// 用于阈值校准：只有这样的切点才能既提召回又不突破精度门禁。
func (h *Holdout) EvaluateGate(m *LinearModel, threshold, minPrecision float64) Metrics {
	return h.evaluate(m, threshold, false, minPrecision)
}

// EvaluateFlow 用 flow-only 模型评估同一 holdout：去掉所有 h:* 特征，
// 只保留流形状和请求上下文。它衡量未知 host 的泛化能力，是生产门禁口径。
func (h *Holdout) EvaluateFlow(m *LinearModel, threshold float64) Metrics {
	return h.evaluate(m, threshold, true, 0)
}

func (h *Holdout) evaluate(m *LinearModel, threshold float64, flowOnly bool, minPrecision float64) Metrics {
	out := Metrics{Threshold: threshold, UpdatedAt: time.Now(), PositiveFloorActive: h.PositiveFloorActive()}
	if h == nil || m == nil || len(h.byID) == 0 {
		return out
	}
	type row struct {
		prob   float64
		label  int
		strong bool
	}
	rows := make([]row, 0, len(h.byID))
	var brierSum float64
	var binN, binP, binY [10]float64
	for _, s := range h.byID {
		feats := s.Features
		if flowOnly {
			feats = WithoutHostFeatures(feats)
		}
		p, _ := m.Probability(feats)
		strong := StrongPositiveSource(s.Source)
		rows = append(rows, row{prob: p, label: s.Label, strong: strong})
		var y float64
		if s.Label > 0 {
			y = 1
		}
		brierSum += (p - y) * (p - y)
		bi := int(p * 10)
		if bi < 0 {
			bi = 0
		}
		if bi > 9 {
			bi = 9
		}
		binN[bi]++
		binP[bi] += p
		binY[bi] += y
		out.Samples++
		if s.Label > 0 {
			out.Positives++
			if strong {
				out.StrongPositives++
			}
			if p > out.MaxPositiveProb {
				out.MaxPositiveProb = p
			}
		} else {
			out.Negatives++
		}
		if p >= threshold {
			if s.Label > 0 {
				out.TP++
				if strong {
					out.StrongTP++
				}
			} else {
				out.FP++
			}
		} else if s.Label > 0 {
			out.FN++
			out.Missed = append(out.Missed, MissedSample{Host: s.Host, Source: s.Source, Probability: p})
			if p >= threshold-0.10 {
				out.NearMiss++
			}
		} else {
			out.TN++
		}
	}
	if out.Positives > 0 {
		out.Recall = float64(out.TP) / float64(out.Positives)
	}
	if out.TP+out.FP > 0 {
		out.Precision = float64(out.TP) / float64(out.TP+out.FP)
	}
	if out.StrongTP+out.FP > 0 {
		out.StrongPrecision = float64(out.StrongTP) / float64(out.StrongTP+out.FP)
	}
	if out.StrongPositives > 0 {
		out.StrongRecall = float64(out.StrongTP) / float64(out.StrongPositives)
	}
	if out.Precision+out.Recall > 0 {
		out.F1 = 2 * out.Precision * out.Recall / (out.Precision + out.Recall)
	}
	if out.Samples > 0 {
		out.Accuracy = float64(out.TP+out.TN) / float64(out.Samples)
		out.Brier = brierSum / float64(out.Samples)
		var ece float64
		for i := 0; i < 10; i++ {
			if binN[i] == 0 {
				continue
			}
			avgP := binP[i] / binN[i]
			avgY := binY[i] / binN[i]
			d := avgP - avgY
			if d < 0 {
				d = -d
			}
			ece += d * binN[i] / float64(out.Samples)
		}
		out.ECE = ece
	}
	if out.Positives > 0 {
		sort.Slice(rows, func(i, j int) bool { return rows[i].prob > rows[j].prob })
		var tp, fp uint64
		var sum float64
		for _, r := range rows {
			if r.label > 0 {
				tp++
				sum += float64(tp) / float64(tp+fp)
			} else {
				fp++
			}
		}
		out.PRAUC = sum / float64(out.Positives)

		// 在同一个排序序列上扫 best-F1 和 precision>=0.95 的 recall。
		// 这是“模型本身能做到什么”的诊断值，不直接替代生产阈值。
		tp, fp = 0, 0
		for _, r := range rows {
			if r.label > 0 {
				tp++
			} else {
				fp++
			}
			if tp+fp == 0 {
				continue
			}
			precision := float64(tp) / float64(tp+fp)
			recall := float64(tp) / float64(out.Positives)
			if precision+recall > 0 {
				f1 := 2 * precision * recall / (precision + recall)
				if f1 > out.BestF1 {
					out.BestF1 = f1
					out.BestF1Threshold = r.prob
					out.BestF1Precision = precision
					out.BestF1Recall = recall
				}
			}
			if precision >= 0.95 && recall > out.RecallAtPrecision95 {
				out.RecallAtPrecision95 = recall
			}
		}

		// 精度门禁切点：按概率从高到低推进，记录“精度 ≥ minPrecision”
		// 时能达到的最大召回。精度随推进单调下降，所以一旦跌破门禁即可收尾。
		if minPrecision > 0 && out.Positives > 0 {
			tp, fp = 0, 0
			for _, r := range rows {
				if r.label > 0 {
					tp++
				} else {
					fp++
				}
				// 支撑样本太少时“精度 100%”只是偶然：至少 3 个正例命中
				// 才认为这个切点是从数据里读出来的，而不是单点噪声。
				if tp < gateMinTP {
					continue
				}
				precision := float64(tp) / float64(tp+fp)
				if precision < minPrecision {
					continue
				}
				out.GateThreshold = r.prob
				out.GatePrecision = precision
				out.GateRecall = float64(tp) / float64(out.Positives)
			}
		}
	}
	if out.FN > 0 {
		bands := make([]MissedBand, 5)
		for i := range bands {
			bands[i].Label = []string{"0-20%", "20-40%", "40-60%", "60-80%", "80-100%"}[i]
		}
		for _, s := range out.Missed {
			idx := int(s.Probability * 5)
			if idx < 0 {
				idx = 0
			}
			if idx > 4 {
				idx = 4
			}
			bands[idx].Count++
		}
		out.FNBands = bands
		sort.Slice(out.Missed, func(i, j int) bool { return out.Missed[i].Probability > out.Missed[j].Probability })
		if len(out.Missed) > 20 {
			out.Missed = out.Missed[:20]
		}
	}
	need := h.positiveFloor()
	if need < 30 {
		need = 30
	}
	out.EvaluationReady = out.Positives >= uint64(need)
	return out
}

// StrongPositiveSource 判断 holdout 正例是否来自“独立证据”而不是其它引擎
// 已经覆盖的已知广告。engine-block/heuristic-* 是弱标签：训练时保留形状信息，
// 但评估“DFI 对未知流的识别能力”时必须单独看强标签子集，否则已知规则覆盖的
// 长尾流量会拉低 precision，掩盖真正需要优化的未知流误报。
func StrongPositiveSource(source string) bool {
	s := strings.ToLower(strings.TrimSpace(source))
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "manual:") || s == "manual" {
		return true
	}
	if strings.HasPrefix(s, "media") { // media-tap:ad / media-arb:ad / media-meta:*
		return true
	}
	switch s {
	case "page", "page-guard", "behavior", "cross", "latent", "semantic", "dfi", "assistant":
		return true
	}
	return false
}
