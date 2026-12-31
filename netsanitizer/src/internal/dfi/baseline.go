package dfi

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// Baseline 是一次“确认可用”的 holdout 指标快照。它只做评估基线：
// 用来判断在线模型是否相对既往表现退化（drift），不参与拦截决策。
type Baseline struct {
	UpdatedAt time.Time `json:"updated_at"`
	Threshold float64   `json:"threshold"`
	Samples   uint64    `json:"samples"`
	Positives uint64    `json:"positives"`
	Precision float64   `json:"precision"`
	Recall    float64   `json:"recall"`
	F1        float64   `json:"f1"`
	Accuracy  float64   `json:"accuracy"`
	Mode      string    `json:"mode,omitempty"`
}

// BaselineFromMetrics 用当前指标生成基线快照。
func BaselineFromMetrics(m Metrics, mode string) Baseline {
	return Baseline{
		UpdatedAt: m.UpdatedAt,
		Threshold: m.Threshold,
		Samples:   m.Samples,
		Positives: m.Positives,
		Precision: m.Precision,
		Recall:    m.Recall,
		F1:        m.F1,
		Accuracy:  m.Accuracy,
		Mode:      mode,
	}
}

// LoadBaseline 读取基线快照；文件缺失/损坏返回零值与错误，调用方应按“没有基线”处理。
func LoadBaseline(path string) (Baseline, error) {
	var b Baseline
	if path == "" {
		return b, os.ErrNotExist
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return b, err
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return Baseline{}, err
	}
	return b, nil
}

// SaveBaseline 原子写入基线快照（tmp + rename），避免断电留下半截文件。
func SaveBaseline(path string, b Baseline) error {
	if path == "" {
		return os.ErrInvalid
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Drift 描述当前指标相对基线的变化。
type Drift struct {
	AccuracyDelta  float64 `json:"accuracy_delta"`
	F1Delta        float64 `json:"f1_delta"`
	PrecisionDelta float64 `json:"precision_delta"`
	Degraded       bool    `json:"degraded"`
}

// CompareBaseline 判断是否相对基线退化：准确率掉 3 个百分点以上，
// 或 F1 掉 0.05 以上，视为退化。样本不足（<100）时不做判断，避免冷启动误报。
func CompareBaseline(b Baseline, m Metrics) Drift {
	d := Drift{
		AccuracyDelta:  m.Accuracy - b.Accuracy,
		F1Delta:        m.F1 - b.F1,
		PrecisionDelta: m.Precision - b.Precision,
	}
	if b.Samples < 100 || m.Samples < 100 || b.Samples == 0 {
		return d
	}
	if d.AccuracyDelta < -0.03 || d.F1Delta < -0.05 {
		d.Degraded = true
	}
	return d
}
