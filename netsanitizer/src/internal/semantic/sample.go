package semantic

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"time"
)

const maxSampleBytes = 64 << 20

var errSamplesFull = errors.New("semantic samples reached 64MB limit")

// Sample 是一条离线训练样本。只记录特征名，不记录字段值或响应正文。
type Sample struct {
	TS       int64    `json:"ts"`
	Host     string   `json:"host"`
	Path     string   `json:"path"`
	Label    int      `json:"label"` // 1=强规则广告，0=抽样正常对象，-1=评分候选（待确认）
	Score    float64  `json:"score"`
	Source   string   `json:"src"` // strong / candidate / negative
	Features []string `json:"features,omitempty"`
}

// SampleLogger 把样本追加到共享 JSONL。多实例使用 O_APPEND，每行一次写入。
// 每次写入都重新打开文件，部署/清理后不会继续写已删除的 inode。
type SampleLogger struct {
	path     string
	max      int
	maxBytes int64
	writes   int
	mu       sync.Mutex
	lastErr  error
}

// NewSampleLogger 创建采样器；路径为空或 max<=0 时关闭采样。
func NewSampleLogger(path string, maxPerResponse int) (*SampleLogger, error) {
	path = strings.TrimSpace(path)
	if path == "" || maxPerResponse <= 0 {
		return nil, nil
	}
	if err := os.MkdirAll(dirOf(path), 0755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, err
	}
	st, _ := f.Stat()
	_ = f.Close()
	l := &SampleLogger{path: path, max: maxPerResponse, maxBytes: maxSampleBytes}
	if st != nil && st.Size() >= maxSampleBytes {
		l.lastErr = errSamplesFull
	}
	return l, nil
}

func dirOf(path string) string {
	if i := strings.LastIndexAny(path, `/\`); i > 0 {
		return path[:i]
	}
	return "."
}

// MaxPerResponse 返回单个响应最多记录多少条样本，避免一个接口刷爆日志。
func (l *SampleLogger) MaxPerResponse() int {
	if l == nil {
		return 0
	}
	return l.max
}

// Log 追加一条样本。失败时只保留最后一次错误，不打断请求处理。
func (l *SampleLogger) Log(s Sample) {
	if l == nil {
		return
	}
	if s.TS == 0 {
		s.TS = time.Now().Unix()
	}
	b, err := json.Marshal(s)
	if err != nil {
		l.setErr(err)
		return
	}
	b = append(b, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	l.writes++
	if l.maxBytes > 0 && l.writes%64 == 1 {
		if st, err := os.Stat(l.path); err == nil && st.Size() >= l.maxBytes {
			l.lastErr = errSamplesFull
			return
		}
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		l.lastErr = err
		return
	}
	defer f.Close()
	if _, err := f.Write(b); err != nil {
		l.lastErr = err
		return
	}
	l.lastErr = nil
}

func (l *SampleLogger) setErr(err error) {
	l.mu.Lock()
	l.lastErr = err
	l.mu.Unlock()
}

// Err 返回最近一次写入错误，供设置页或日志查看。
func (l *SampleLogger) Err() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lastErr
}
