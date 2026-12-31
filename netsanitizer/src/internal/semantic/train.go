package semantic

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"os"
	"sort"
	"strings"
	"time"
)

// TrainOptions 控制离线逻辑回归训练。
type TrainOptions struct {
	Epochs          int
	LearningRate    float64
	L2              float64
	Threshold       float64
	Holdout         float64
	Balance         bool
	MinFeatureCount int
	Base            *LinearModel
	// 门控：留出集指标低于阈值时拒绝产出新模型，避免把训练坏掉的模型直接上线。
	MinPrecision float64
	MinRecall    float64
}

// TrainMetrics 是训练后在留出集上的验收指标。
type TrainMetrics struct {
	Samples   int     `json:"samples"`
	Train     int     `json:"train"`
	Holdout   int     `json:"holdout"`
	Positives int     `json:"positives"`
	Negatives int     `json:"negatives"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
	Accuracy  float64 `json:"accuracy"`
	Threshold float64 `json:"threshold"`
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	TN        int     `json:"tn"`
	FN        int     `json:"fn"`
}

// TrainFile 读取 JSONL 样本，训练线性模型并返回验收指标。
// label=1 作为广告正样本，label=0 作为正常负样本；label=-1 是未确认候选，跳过。
func TrainFile(path string, opt TrainOptions) (*LinearModel, TrainMetrics, error) {
	var metrics TrainMetrics
	f, err := os.Open(path)
	if err != nil {
		return nil, metrics, err
	}
	defer f.Close()

	var samples []Sample
	sc := bufio.NewScanner(f)
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, 2*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var s Sample
		if err := json.Unmarshal([]byte(line), &s); err != nil {
			continue
		}
		if s.Label != 0 && s.Label != 1 {
			continue
		}
		if len(s.Features) == 0 {
			continue
		}
		samples = append(samples, s)
	}
	if err := sc.Err(); err != nil {
		return nil, metrics, err
	}
	if len(samples) < 20 {
		return nil, metrics, fmt.Errorf("样本不足：有效样本 %d，至少需要 20 条", len(samples))
	}

	if opt.Epochs <= 0 {
		opt.Epochs = 30
	}
	if opt.Epochs > 200 {
		opt.Epochs = 200
	}
	if opt.LearningRate <= 0 || opt.LearningRate > 1 {
		opt.LearningRate = 0.05
	}
	if opt.L2 <= 0 {
		opt.L2 = 1e-4
	}
	if opt.Threshold <= 0 || opt.Threshold > 0.99 {
		opt.Threshold = 0.85
	}
	if opt.Holdout <= 0 || opt.Holdout >= 0.5 {
		opt.Holdout = 0.2
	}
	if opt.MinFeatureCount <= 0 {
		opt.MinFeatureCount = 3
	}

	// 时间切分优先：同一时间段的样本（尤其同一次响应拆出的正负样本）不跨训练/留出集，
	// 否则 holdout 指标会虚高。TS 全为 0 的旧样本退化为随机切分。
	hasTS := false
	for _, s := range samples {
		if s.TS > 0 {
			hasTS = true
			break
		}
	}
	if hasTS {
		sort.SliceStable(samples, func(i, j int) bool { return samples[i].TS < samples[j].TS })
	} else {
		rand.Shuffle(len(samples), func(i, j int) { samples[i], samples[j] = samples[j], samples[i] })
	}
	holdoutN := int(float64(len(samples)) * opt.Holdout)
	if holdoutN < 1 {
		holdoutN = 1
	}
	if holdoutN > len(samples)-19 {
		holdoutN = len(samples) - 19
	}
	trainSamples := samples[:len(samples)-holdoutN]
	holdoutSamples := samples[len(samples)-holdoutN:]

	base := opt.Base
	if base == nil {
		base = DefaultModel()
	}
	model := &LinearModel{Bias: base.Bias, Weights: map[string]float64{}}
	for k, v := range base.Weights {
		model.Weights[k] = v
	}

	pos, neg := 0, 0
	for _, s := range trainSamples {
		if s.Label == 1 {
			pos++
		} else {
			neg++
		}
	}
	if pos == 0 || neg == 0 {
		return nil, metrics, fmt.Errorf("训练集必须同时包含正负样本：pos=%d neg=%d", pos, neg)
	}

	// 低频特征不进入新权重：随机内容 ID、一次性字段名会在样本里出现一次，
	// 直接训练会把它们记成广告特征。默认模型已有的特征始终保留。
	counts := map[string]int{}
	for _, s := range trainSamples {
		for _, f := range s.Features {
			counts[f]++
		}
	}
	allowed := map[string]bool{}
	for f, n := range counts {
		if _, known := base.Weights[f]; known || n >= opt.MinFeatureCount {
			allowed[f] = true
		}
	}

	posWeight := 1.0
	if opt.Balance {
		posWeight = float64(neg) / float64(pos)
		if posWeight > 10 {
			posWeight = 10
		}
		if posWeight < 1 {
			posWeight = 1
		}
	}

	rng := rand.New(rand.NewSource(42))
	for epoch := 0; epoch < opt.Epochs; epoch++ {
		rng.Shuffle(len(trainSamples), func(i, j int) { trainSamples[i], trainSamples[j] = trainSamples[j], trainSamples[i] })
		for _, s := range trainSamples {
			x := model.Bias
			for _, f := range s.Features {
				x += model.Weights[f]
			}
			p := sigmoid(x)
			grad := p - float64(s.Label)
			if s.Label == 1 {
				grad *= posWeight
			}
			model.Bias -= opt.LearningRate * grad
			for _, f := range s.Features {
				if !allowed[f] {
					continue
				}
				w := model.Weights[f]
				w -= opt.LearningRate * (grad + opt.L2*w)
				model.Weights[f] = w
			}
		}
	}

	metrics = evaluate(model, holdoutSamples, opt.Threshold)
	metrics.Samples = len(samples)
	metrics.Train = len(trainSamples)
	metrics.Holdout = len(holdoutSamples)
	metrics.Positives = pos
	metrics.Negatives = neg
	metrics.Threshold = opt.Threshold

	// 训练门控：留出集必须同时含正负样本，且 precision/recall 达标，
	// 否则拒绝写模型。生产脚本看到非零退出码就不替换旧模型。
	holdPos, holdNeg := 0, 0
	for _, s := range holdoutSamples {
		if s.Label == 1 {
			holdPos++
		} else {
			holdNeg++
		}
	}
	if holdPos == 0 || holdNeg == 0 {
		return nil, metrics, fmt.Errorf("holdout 缺少正或负样本：pos=%d neg=%d", holdPos, holdNeg)
	}
	minP, minR := opt.MinPrecision, opt.MinRecall
	if minP <= 0 {
		minP = 0.85
	}
	if minR <= 0 {
		minR = 0.50
	}
	if metrics.Precision < minP || metrics.Recall < minR {
		return nil, metrics, fmt.Errorf("门控未通过：precision=%.3f (需 %.2f) recall=%.3f (需 %.2f)",
			metrics.Precision, minP, metrics.Recall, minR)
	}

	// 新学出的极小权重不写入文件，避免模型膨胀；原有默认权重全部保留。
	out := &LinearModel{Bias: model.Bias, Weights: map[string]float64{}}
	for k, v := range base.Weights {
		out.Weights[k] = v
	}
	for k, v := range model.Weights {
		if _, known := base.Weights[k]; known || (allowed[k] && math.Abs(v) >= 0.01) {
			out.Weights[k] = v
		}
	}
	out.Meta = map[string]interface{}{
		"samples":    metrics.Samples,
		"train":      metrics.Train,
		"holdout":    metrics.Holdout,
		"positives":  metrics.Positives,
		"negatives":  metrics.Negatives,
		"precision":  metrics.Precision,
		"recall":     metrics.Recall,
		"f1":         metrics.F1,
		"threshold":  metrics.Threshold,
		"trained_at": time.Now().UTC().Format(time.RFC3339),
		"split":      "time",
	}
	return out, metrics, nil
}

func evaluate(model *LinearModel, samples []Sample, threshold float64) TrainMetrics {
	var m TrainMetrics
	for _, s := range samples {
		x := model.Bias
		for _, f := range s.Features {
			x += model.Weights[f]
		}
		pred := 0
		if sigmoid(x) >= threshold {
			pred = 1
		}
		if s.Label == 1 && pred == 1 {
			m.TP++
		} else if s.Label == 1 && pred == 0 {
			m.FN++
		} else if s.Label == 0 && pred == 1 {
			m.FP++
		} else {
			m.TN++
		}
	}
	if m.TP+m.FP > 0 {
		m.Precision = float64(m.TP) / float64(m.TP+m.FP)
	}
	if m.TP+m.FN > 0 {
		m.Recall = float64(m.TP) / float64(m.TP+m.FN)
	}
	if m.Precision+m.Recall > 0 {
		m.F1 = 2 * m.Precision * m.Recall / (m.Precision + m.Recall)
	}
	if m.TP+m.TN+m.FP+m.FN > 0 {
		m.Accuracy = float64(m.TP+m.TN) / float64(m.TP+m.TN+m.FP+m.FN)
	}
	return m
}

// SaveModel 原子写入模型 JSON（临时文件 + rename）。
func SaveModel(path string, model *LinearModel) error {
	if model == nil {
		return fmt.Errorf("nil model")
	}
	b, err := json.MarshalIndent(model, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// SortWeights 返回按绝对值从大到小排序的权重名，供训练输出摘要。
func SortWeights(weights map[string]float64) []string {
	names := make([]string, 0, len(weights))
	for k := range weights {
		names = append(names, k)
	}
	sort.Slice(names, func(i, j int) bool {
		return math.Abs(weights[names[i]]) > math.Abs(weights[names[j]])
	})
	return names
}
