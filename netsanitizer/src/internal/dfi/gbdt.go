package dfi

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
)

// GBDTModel 是离线训练、纯 Go 推理的梯度提升树模型。
//
// 生产上不引入 LightGBM/XGBoost/ONNX 运行时：树结构直接导出成 JSON，
// 路由器只做数组遍历，单条流通常几十微秒。模型文件保持小体积，
// 便于随 netsanitizer-dfi 一起备份、灰度和回滚。
type GBDTModel struct {
	Kind         string     `json:"kind"`
	Version      int        `json:"version"`
	Features     []string   `json:"features"`
	BaseScore    float64    `json:"base_score"`
	LearningRate float64    `json:"learning_rate"`
	Trees        []GBDTTree `json:"trees"`
	Meta         GBDTMeta   `json:"meta,omitempty"`
}

type GBDTMeta struct {
	TrainedAt        string  `json:"trained_at,omitempty"`
	Samples          int     `json:"samples,omitempty"`
	Positives        int     `json:"positives,omitempty"`
	FeatureCount     int     `json:"feature_count,omitempty"`
	TreeCount        int     `json:"tree_count,omitempty"`
	HoldoutPrecision float64 `json:"holdout_precision,omitempty"`
	HoldoutRecall    float64 `json:"holdout_recall,omitempty"`
	HoldoutF1        float64 `json:"holdout_f1,omitempty"`
	HoldoutPRAUC     float64 `json:"holdout_pr_auc,omitempty"`
	Threshold        float64 `json:"threshold,omitempty"`
	LabelPolicy      string  `json:"label_policy,omitempty"`
}

type GBDTTree struct {
	Nodes []GBDTNode `json:"nodes"`
}

type GBDTNode struct {
	// F 为特征下标；叶子节点 F=-1，V 为叶子值。
	F int     `json:"f"`
	T float64 `json:"t,omitempty"`
	L int     `json:"l,omitempty"`
	R int     `json:"r,omitempty"`
	V float64 `json:"v,omitempty"`
}

// LoadGBDT 读取离线导出的树模型。文件不存在时返回错误，由调用方决定
// 是否继续使用线性模型，而不是让 DFI 启动失败。
func LoadGBDT(path string) (*GBDTModel, error) {
	if path == "" {
		return nil, fmt.Errorf("empty gbdt model path")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m GBDTModel
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if m.Kind != "" && m.Kind != "gbdt" {
		return nil, fmt.Errorf("%s: unsupported model kind %q", path, m.Kind)
	}
	if len(m.Features) == 0 || len(m.Trees) == 0 {
		return nil, fmt.Errorf("%s: empty gbdt model", path)
	}
	if m.LearningRate <= 0 {
		m.LearningRate = 1
	}
	return &m, nil
}

// AttachGBDT 把树模型挂到在线线性模型上。线性模型继续在线学习，
// 树模型只提供稳定的离线先验；两者在 logit 空间按权重融合。
func (m *LinearModel) AttachGBDT(g *GBDTModel, weight float64) {
	if m == nil {
		return
	}
	if weight <= 0 || weight > 1 {
		weight = 0.7
	}
	m.GBDT = g
	m.GBDTWeight = weight
	if g != nil && g.Meta.FeatureCount == 0 {
		g.Meta.FeatureCount = len(g.Features)
	}
	if g != nil && g.Meta.TreeCount == 0 {
		g.Meta.TreeCount = len(g.Trees)
	}
}

// GBDTReady 表示树模型已经挂载并通过基本结构校验。
func (m *LinearModel) GBDTReady() bool {
	return m != nil && m.GBDT != nil && len(m.GBDT.Trees) > 0
}

// Probability 返回融合后的概率。没有树模型时行为与旧版完全一致；
// 有树模型时在 logit 空间做加权平均，避免直接把两个校准不同的概率相加。
func (m *LinearModel) Probability(x map[string]float64) (float64, []string) {
	p, reasons := m.linearProbability(x)
	if m == nil || m.GBDT == nil || m.GBDTWeight <= 0 {
		return p, reasons
	}
	gp, gr := m.GBDT.Probability(x)
	w := m.GBDTWeight
	if w <= 0 || w > 1 {
		w = 0.7
	}
	p = sigmoid((1-w)*logit(p) + w*logit(gp))
	reasons = append(gr, reasons...)
	if len(reasons) > 6 {
		reasons = reasons[:6]
	}
	return p, reasons
}

// linearProbability 保留旧线性模型的解释路径。在线训练只更新这一部分，
// 避免树模型的固定先验反过来污染增量权重。
func (m *LinearModel) linearProbability(x map[string]float64) (float64, []string) {
	if m == nil {
		return 0, nil
	}
	z := m.Bias
	type term struct {
		name string
		w    float64
	}
	var used []term
	for name, w := range m.Weights {
		v := x[name]
		if v == 0 || w == 0 {
			continue
		}
		z += w * v
		used = append(used, term{name, w * v})
	}
	sortTerms(used, func(t term) float64 { return math.Abs(t.w) })
	reasons := make([]string, 0, 5)
	for i, t := range used {
		if i >= 5 {
			break
		}
		reasons = append(reasons, fmt.Sprintf("%s%+.2f", t.name, t.w))
	}
	return sigmoid(z), reasons
}

// Probability 计算树集成概率。BaseScore 是训练集的先验 logit，
// LearningRate 与 sklearn/LightGBM 导出的收缩系数一致。
func (g *GBDTModel) Probability(x map[string]float64) (float64, []string) {
	if g == nil || len(g.Trees) == 0 {
		return 0, nil
	}
	values := make([]float64, len(g.Features))
	for i, name := range g.Features {
		values[i] = x[name]
	}
	z := g.BaseScore
	used := make(map[string]int, 8)
	for _, tree := range g.Trees {
		leaf, splits := tree.eval(values, g.Features)
		z += g.LearningRate * leaf
		for _, f := range splits {
			if f >= 0 && f < len(g.Features) {
				used[g.Features[f]]++
			}
		}
	}
	type reason struct {
		name string
		n    int
	}
	var rs []reason
	for name, n := range used {
		rs = append(rs, reason{name, n})
	}
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].n != rs[j].n {
			return rs[i].n > rs[j].n
		}
		return rs[i].name < rs[j].name
	})
	reasons := make([]string, 0, 3)
	for i, r := range rs {
		if i >= 3 {
			break
		}
		reasons = append(reasons, fmt.Sprintf("gbdt:%s", r.name))
	}
	return sigmoid(z), reasons
}

func (t GBDTTree) eval(values []float64, features []string) (float64, []int) {
	if len(t.Nodes) == 0 {
		return 0, nil
	}
	splits := make([]int, 0, 4)
	idx := 0
	for i := 0; i < 64; i++ {
		if idx < 0 || idx >= len(t.Nodes) {
			return 0, splits
		}
		n := t.Nodes[idx]
		if n.F < 0 {
			return n.V, splits
		}
		splits = append(splits, n.F)
		v := 0.0
		if n.F < len(values) {
			v = values[n.F]
		}
		if v <= n.T {
			idx = n.L
		} else {
			idx = n.R
		}
	}
	return 0, splits
}

func logit(p float64) float64 {
	if p <= 1e-9 {
		return -18
	}
	if p >= 1-1e-9 {
		return 18
	}
	return math.Log(p / (1 - p))
}
