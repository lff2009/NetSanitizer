package semantic

import (
	"bufio"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"os"
	"strings"
)

// HoldoutReport 是在“未参与训练”的样本上评估当前模型的验收结果。
// 与 DFI 的 holdout 指标对齐：影子里攒的样本能不能真的支撑阈值决策，
// 就靠这一份数据说话，而不是看训练集准确率。
type HoldoutReport struct {
	Ready     bool    `json:"ready"`
	Reason    string  `json:"reason,omitempty"`
	Samples   int     `json:"samples"`   // 参与评估的留出样本数
	Positives int     `json:"positives"` // 留出集正样本数
	Negatives int     `json:"negatives"`
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	TN        int     `json:"tn"`
	FN        int     `json:"fn"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
	Accuracy  float64 `json:"accuracy"`
	Threshold float64 `json:"threshold"`
	Updated   int64   `json:"updated"`
	Error     string  `json:"error,omitempty"`
}

const (
	// holdoutMin：留出集少于这个条数，P/R 没有统计意义，不上报数值。
	holdoutMin = 20
	// holdoutMinPos：正样本太少时 recall 会随机跳变，宁可显示“样本不足”。
	holdoutMinPos = 5
)

// HoldoutMetrics 读取样本文件，按稳定哈希切出留出集，用当前模型评估。
// 切分与时间/顺序无关：同一条样本永远落在同一侧，多次评估结果可比。
func (e *Engine) HoldoutMetrics(path string, holdout float64) (HoldoutReport, error) {
	var rep HoldoutReport
	if e == nil || e.scorer == nil {
		return rep, fmt.Errorf("semantic scorer 未启用")
	}
	if holdout <= 0 || holdout >= 0.5 {
		holdout = 0.2
	}
	samples, err := readLabeledSamples(path)
	if err != nil {
		return rep, err
	}
	rep.Samples = len(samples)
	if len(samples) < holdoutMin {
		rep.Reason = fmt.Sprintf("标注样本 %d 条，至少需要 %d 条", len(samples), holdoutMin)
		return rep, nil
	}

	// 1/10000 粒度与 holdout 比较，保证同一样本每次切分结果一致。
	crit := int(holdout * 10000)
	for _, s := range samples {
		if int(hashSample(s)%10000) >= crit {
			continue
		}
		if s.Label == 1 {
			rep.Positives++
		} else {
			rep.Negatives++
		}
	}
	rep.Threshold = e.scorer.Threshold()
	if rep.Positives == 0 || rep.Negatives == 0 {
		rep.Reason = fmt.Sprintf("留出集正负样本不足：pos=%d neg=%d", rep.Positives, rep.Negatives)
		return rep, nil
	}
	if rep.Positives < holdoutMinPos {
		rep.Reason = fmt.Sprintf("留出集正样本 %d 条，至少需要 %d 条", rep.Positives, holdoutMinPos)
		return rep, nil
	}

	for _, s := range samples {
		if int(hashSample(s)%10000) >= crit {
			continue
		}
		thr := e.scorer.ThresholdFor(s.Host)
		pred := 0
		if e.scorer.ScoreFeatures(s.Features) >= thr {
			pred = 1
		}
		switch {
		case s.Label == 1 && pred == 1:
			rep.TP++
		case s.Label == 1 && pred == 0:
			rep.FN++
		case s.Label == 0 && pred == 1:
			rep.FP++
		default:
			rep.TN++
		}
	}
	if rep.TP+rep.FP > 0 {
		rep.Precision = float64(rep.TP) / float64(rep.TP+rep.FP)
	}
	if rep.TP+rep.FN > 0 {
		rep.Recall = float64(rep.TP) / float64(rep.TP+rep.FN)
	}
	if rep.Precision+rep.Recall > 0 {
		rep.F1 = 2 * rep.Precision * rep.Recall / (rep.Precision + rep.Recall)
	}
	if total := rep.TP + rep.TN + rep.FP + rep.FN; total > 0 {
		rep.Accuracy = float64(rep.TP+rep.TN) / float64(total)
	}
	rep.Ready = true
	return rep, nil
}

// readLabeledSamples 只读 label 0/1 且有特征的样本；-1 是未确认候选，不参与评估。
// 与训练保持一致：同一份文件，同样的过滤规则。
func readLabeledSamples(path string) ([]Sample, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Sample
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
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
		out = append(out, s)
	}
	return out, sc.Err()
}

// hashSample 用 host + path + ts 做稳定哈希：不依赖行号，
// 追加新样本不会把老样本从留出集挪进/挪出，指标才可比。
func hashSample(s Sample) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s.Host))
	_, _ = h.Write([]byte{'|'})
	_, _ = h.Write([]byte(s.Path))
	_, _ = h.Write([]byte{'|'})
	var b [8]byte
	v := uint64(s.TS)
	for i := 0; i < 8; i++ {
		b[i] = byte(v >> (8 * uint(i)))
	}
	_, _ = h.Write(b[:])
	return h.Sum32()
}

// ScoreFeatures 用模型权重给一组特征名打分（不重复做特征抽取）。
func (s *Scorer) ScoreFeatures(features []string) float64 {
	if s == nil || s.model == nil {
		return 0
	}
	x := s.model.Bias
	for _, f := range features {
		x += s.model.Weights[f]
	}
	return sigmoid(x)
}
