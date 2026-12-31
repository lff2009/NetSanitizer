// latent sample collection 只在显式开启 latent_learn 时工作。它把页面
// 文本写入临时 JSONL，供 latent-train 离线训练；默认关闭，不参与线上决策。
package mitm

import (
	"encoding/json"
	"os"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/latent"
)

type latentSample struct {
	Time   string  `json:"time"`
	Host   string  `json:"host"`
	URL    string  `json:"url"`
	Label  int     `json:"label"`
	Score  float64 `json:"score"`
	Model  string  `json:"model"`
	Body   string  `json:"body"`
	Source string  `json:"source,omitempty"`
}

func (s *Server) appendLatentSample(host, rawURL string, body []byte, res latent.Result) {
	if s == nil || !s.cfg.LatentLearn || s.cfg.LatentSamples == "" || len(body) == 0 {
		return
	}
	max := s.cfg.LatentSampleMaxKB
	if max <= 0 {
		max = 256
	}
	if len(body) > max*1024 {
		body = body[:max*1024]
	}
	rec := latentSample{
		Time:  time.Now().Format(time.RFC3339),
		Host:  host,
		URL:   rawURL,
		Label: -1,
		Score: res.Score,
		Model: res.Model,
		Body:  string(body),
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	s.latentSampleMu.Lock()
	defer s.latentSampleMu.Unlock()
	path := s.cfg.LatentSamples
	if fi, err := os.Stat(path); err == nil && fi.Size() > 32*1024*1024 {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}
