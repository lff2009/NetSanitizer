// Package ruleset 为 rules.d 生成一份可审计的版本清单。
//
// Go 的 gob 快照和 Rust 的 FST 索引格式不同，无法共享二进制；两边共享的是
// 同一份不可变规则版本：规则文件指纹、ruleset_id 和按语义分类的计数。
// 运行中的 Go/Rust 状态都带同一个 ruleset_id，门禁据此判断是否同一版本。
package ruleset

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const Schema = 1

// Counts 是按语义分类的规则数量，不把“域名去重数”和“网络规则数”混在一个字段里。
type Counts struct {
	Domain  int `json:"domain_rules"`
	Network int `json:"network_rules"`
	CSS     int `json:"css_rules"`
	Total   int `json:"total_rules"`
}

// Manifest 是规则版本的唯一标识。
type Manifest struct {
	Schema      int      `json:"schema"`
	RulesetID   string   `json:"ruleset_id"`
	Fingerprint string   `json:"fingerprint"`
	GeneratedAt string   `json:"generated_at"`
	Files       int      `json:"files"`
	Bytes       int64    `json:"bytes"`
	Counts      Counts   `json:"counts"`
	FileNames   []string `json:"files_list,omitempty"`
}

// Build 对 rules.d 中实际会被加载的 .txt/.list 文件做稳定排序和哈希。
// 文件名和长度一起进入哈希，避免“内容拼接”造成的边界歧义。
func Build(dir string) (Manifest, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return Manifest{}, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		// 自动派生的 host 通配正则不是源规则，不参与指纹；否则会自激重建。
		if e.Name() == HostWildAutogenFile {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".txt" && ext != ".list" {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	h := sha256.New()
	var total int64
	for _, name := range names {
		p := filepath.Join(dir, name)
		f, err := os.Open(p)
		if err != nil {
			return Manifest{}, err
		}
		fi, err := f.Stat()
		if err != nil {
			f.Close()
			return Manifest{}, err
		}
		var hdr [8]byte
		binary.BigEndian.PutUint64(hdr[:], uint64(fi.Size()))
		_, _ = io.WriteString(h, name)
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(hdr[:])
		n, err := io.Copy(h, f)
		f.Close()
		if err != nil {
			return Manifest{}, err
		}
		total += n
	}
	sum := h.Sum(nil)
	full := hex.EncodeToString(sum)
	return Manifest{
		Schema:      Schema,
		RulesetID:   full[:16],
		Fingerprint: full,
		GeneratedAt: time.Now().Format(time.RFC3339),
		Files:       len(names),
		Bytes:       total,
		FileNames:   names,
	}, nil
}

// Write 原子写入清单，避免热更新时读到半个 JSON。
func Write(path string, m Manifest) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".rules-meta-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0644); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// Load 读取清单；不存在或格式不对时返回零值，让调用方回退到从 rules.d 重建。
func Load(path string) Manifest {
	var m Manifest
	b, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}
	}
	if json.Unmarshal(b, &m) != nil || m.Schema != Schema || m.RulesetID == "" {
		return Manifest{}
	}
	return m
}

func (m Manifest) String() string {
	return fmt.Sprintf("%s files=%d bytes=%d domain=%d net=%d css=%d", m.RulesetID, m.Files, m.Bytes, m.Counts.Domain, m.Counts.Network, m.Counts.CSS)
}
