package flow

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/quicsni"
)

type Status struct {
	StartedAt    time.Time       `json:"started_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
	Iface        string          `json:"iface"`
	UptimeSec    int64           `json:"uptime_sec"`
	Packets      uint64          `json:"packets"`
	Bytes        uint64          `json:"bytes"`
	ParseErrors  uint64          `json:"parse_errors"`
	ActiveFlows  int             `json:"active_flows"`
	ClosedFlows  uint64          `json:"closed_flows"`
	Snapshots    uint64          `json:"snapshots"`
	LastSnapshot time.Time       `json:"last_snapshot"`
	QUICSNI      *quicsni.Status `json:"quic_sni,omitempty"`
}

type Snapshot struct {
	GeneratedAt time.Time `json:"generated_at"`
	TotalFlows  int       `json:"total_flows"`
	Shown       int       `json:"shown"`
	Flows       []Record  `json:"flows"`
}

type Writer struct {
	dir string
}

func NewWriter(dir string) (*Writer, error) {
	if dir == "" {
		dir = "/tmp/netsanitizer-flow"
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	return &Writer{dir: dir}, nil
}

func writeJSONAtomic(path string, v any) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	enc := json.NewEncoder(tmp)
	// latest.json/status.json 只给 DFI 和诊断读，不需要缩进；紧凑格式能少一半
	// 写入量和 DFI 的解析开销。
	if err := enc.Encode(v); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (w *Writer) WriteSnapshot(s Snapshot, st Status) error {
	if err := writeJSONAtomic(filepath.Join(w.dir, "latest.json"), s); err != nil {
		return err
	}
	return writeJSONAtomic(filepath.Join(w.dir, "status.json"), st)
}

func (w *Writer) AppendClosed(recs []Record) error {
	if len(recs) == 0 {
		return nil
	}
	path := filepath.Join(w.dir, "closed.jsonl")
	if info, err := os.Stat(path); err == nil && info.Size() > 32<<20 {
		// DFI 只读当前 closed.jsonl，旧 .1 既不会再被消费，也没必要长期占 tmpfs；
		// 先删旧 .1 再 rename，把峰值从 128MB 压到 64MB 左右。
		_ = os.Remove(path + ".1")
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for i := range recs {
		if err := enc.Encode(recs[i]); err != nil {
			return fmt.Errorf("append closed: %w", err)
		}
	}
	return nil
}
