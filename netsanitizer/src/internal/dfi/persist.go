package dfi

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// SnapshotSample 是 holdout 的落盘形态：比运行时结构多一个主键 ID，
// 其余字段与 HoldoutSample 一致。重启后按同一主键恢复，评估口径不变。
type SnapshotSample struct {
	ID        string             `json:"id"`
	Host      string             `json:"host,omitempty"`
	Source    string             `json:"source,omitempty"`
	GroupKey  string             `json:"group,omitempty"`
	Label     int                `json:"label"`
	Features  map[string]float64 `json:"features,omitempty"`
	FirstSeen time.Time          `json:"first_seen,omitempty"`
}

// Snapshot 按写入顺序导出当前 holdout 样本。调用方负责按需节流落盘。
func (h *Holdout) Snapshot() []SnapshotSample {
	if h == nil || len(h.byID) == 0 {
		return nil
	}
	out := make([]SnapshotSample, 0, len(h.byID))
	for _, id := range h.order {
		s := h.byID[id]
		if s == nil {
			continue
		}
		out = append(out, SnapshotSample{
			ID:        id,
			Host:      s.Host,
			Source:    s.Source,
			GroupKey:  s.GroupKey,
			Label:     s.Label,
			Features:  cloneFeatures(s.Features),
			FirstSeen: s.FirstSeen,
		})
	}
	return out
}

// Restore 用落盘快照重建 holdout。超过 max 的旧样本按顺序丢弃，
// 单组上限沿用构造时的 maxPerGroup，避免恢复后破坏分组约束。
func (h *Holdout) Restore(snaps []SnapshotSample) int {
	if h == nil || len(snaps) == 0 {
		return 0
	}
	h.byID = make(map[string]*HoldoutSample, len(snaps))
	h.groupCounts = make(map[string]int)
	h.order = nil
	h.posOrder = nil
	h.negOrder = nil
	for _, s := range snaps {
		if s.ID == "" {
			continue
		}
		if h.max > 0 && len(h.byID) >= h.max {
			break
		}
		group := s.GroupKey
		if group == "" {
			group = s.Host
		}
		if group == "" {
			group = s.ID
		}
		if h.maxPerGroup > 0 && h.groupCounts[group] >= h.maxPerGroup {
			continue
		}
		h.byID[s.ID] = &HoldoutSample{
			Host:      s.Host,
			Source:    s.Source,
			GroupKey:  group,
			Label:     s.Label,
			Features:  cloneFeatures(s.Features),
			FirstSeen: s.FirstSeen,
		}
		h.groupCounts[group]++
		if s.Label > 0 {
			h.posOrder = append(h.posOrder, s.ID)
		} else {
			h.negOrder = append(h.negOrder, s.ID)
		}
		h.order = append(h.order, s.ID)
	}
	return len(h.byID)
}

// HoldoutFile 是 holdout.json 的外层结构，带版本号便于以后改格式。
type HoldoutFile struct {
	Version int              `json:"version"`
	SavedAt time.Time        `json:"saved_at,omitempty"`
	Samples []SnapshotSample `json:"samples"`
}

// ThresholdState 是阈值校准结果的落盘形态。重启后如果还沿用命令行默认值，
// 已校准的切点会丢失，模型门控又会回到“永远过不了线”的状态。
type ThresholdState struct {
	Threshold      float64   `json:"threshold"`
	ModelThreshold float64   `json:"model_threshold"`
	Tuned          uint64    `json:"tuned"`
	TunedAt        time.Time `json:"tuned_at,omitempty"`
}

// Validate 只接受落在合法区间的状态，避免坏文件把生产阈值带偏。
func (s ThresholdState) Validate() error {
	if s.Threshold < 0.01 || s.Threshold > 0.95 {
		return fmt.Errorf("threshold %.3f out of range", s.Threshold)
	}
	if s.ModelThreshold < 0.01 || s.ModelThreshold > 0.95 {
		s.ModelThreshold = s.Threshold
	}
	return nil
}

// SaveSnapshot 原子写 JSON 快照（tmp + rename），进程崩溃不会留下半截文件。
func SaveSnapshot(path string, v any) error {
	if path == "" {
		return fmt.Errorf("empty snapshot path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadSnapshot 读取 JSON 快照；文件不存在时返回 os.ErrNotExist 由调用方决定。
func LoadSnapshot(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
