package policyai

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// StoredResult 是候选本地模型结果的轻量持久化形式。
// 不保存完整 features/contributions，避免候选存储随点击膨胀；
// 需要完整解释时仍用 judge 实时计算。
type StoredResult struct {
	Key         string  `json:"key"`
	Host        string  `json:"host"`
	Path        string  `json:"path"`
	Verdict     string  `json:"verdict"`
	Action      string  `json:"action"`
	Label       string  `json:"label"`
	Confidence  float64 `json:"confidence"`
	Probability float64 `json:"probability"`
	Score       int     `json:"score"`
	Model       string  `json:"model"`
	JudgedAt    string  `json:"judged_at"`
}

// ResultStore 是 /etc/netsanitizer/policy-ai-results.json 的结构。
type ResultStore struct {
	Schema    string                  `json:"schema"`
	Model     string                  `json:"model"`
	UpdatedAt string                  `json:"updated_at"`
	Results   map[string]StoredResult `json:"results"`
}

const ResultSchema = "netsanitizer-policy-ai-v1"

func LoadResultStore(path string) (*ResultStore, error) {
	rs := &ResultStore{
		Schema:  ResultSchema,
		Results: map[string]StoredResult{},
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return rs, nil
		}
		return rs, err
	}
	if len(b) == 0 {
		return rs, nil
	}
	if err := json.Unmarshal(b, rs); err != nil {
		return rs, err
	}
	if rs.Results == nil {
		rs.Results = map[string]StoredResult{}
	}
	rs.Schema = ResultSchema
	return rs, nil
}

func (s *ResultStore) Put(r Result) {
	if s.Results == nil {
		s.Results = map[string]StoredResult{}
	}
	s.Results[r.Key] = StoredResult{
		Key:         r.Key,
		Host:        r.Host,
		Path:        r.Path,
		Verdict:     r.Verdict,
		Action:      r.Action,
		Label:       r.Label,
		Confidence:  r.Confidence,
		Probability: r.Probability,
		Score:       r.Score,
		Model:       r.Model,
		JudgedAt:    time.Now().Format(time.RFC3339),
	}
	s.Model = r.Model
	s.UpdatedAt = time.Now().Format(time.RFC3339)
}

func (s *ResultStore) Save(path string) error {
	if s.Schema == "" {
		s.Schema = ResultSchema
	}
	if s.Results == nil {
		s.Results = map[string]StoredResult{}
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, time.Now().UnixNano())
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
