package mitm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/decode"
)

// jsonProbeMatch 判断 host 是否命中探针白名单。条目按逗号/空格/分号分隔，
// 支持 "fqnovel.com" 这种后缀匹配，也支持 "*" 全放。
func jsonProbeMatch(list, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || host[0] == '[' || strings.Contains(host, ":") {
		return false
	}
	for _, raw := range strings.FieldsFunc(list, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';' || r == '\n'
	}) {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		if p == "*" {
			return true
		}
		p = strings.TrimPrefix(p, "*.")
		if host == p || strings.HasSuffix(host, "."+p) {
			return true
		}
	}
	return false
}

// captureJSONProbe 读取一份 JSON 响应并落盘，返回解码后的完整 body。
// 调用方需要用它替换 resp.Body，并清掉 Content-Encoding 头。
func (s *Server) captureJSONProbe(resp *http.Response, rawURL, host, ctype string, saveFile bool) ([]byte, bool) {
	limit := int64(s.cfg.JSONProbeKB) * 1024
	if limit <= 0 {
		limit = 512 * 1024
	}
	known := resp.ContentLength >= 0
	if known && resp.ContentLength > limit {
		return nil, false
	}
	raw, err := readAllLimitHint(resp.Body, limit+1, resp.ContentLength)
	// 探针只是旁观者，任何失败都要把已经读走的字节原样挂回 resp.Body，
	// 否则客户端会收到被截断的响应。chunked 情况无法确认是否读全，
	// 用 MultiReader 把剩余流接在后面，保证行为与没开探针一致。
	restore := func() {
		if known {
			resp.Body = io.NopCloser(bytes.NewReader(raw))
			return
		}
		resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(raw), resp.Body))
	}
	if err != nil || len(raw) == 0 || (!known && int64(len(raw)) > limit) {
		restore()
		return nil, false
	}
	plain, enc, derr := decode.Decode(resp.Header.Get("Content-Encoding"), raw, s.cfg.DecodeBr, s.cfg.DecodeZstd)
	// 解压失败、不是 JSON（压缩炸弹、二进制误判）都退回原始 bytes 继续转发。
	if derr != nil || len(plain) == 0 || !json.Valid(plain) {
		restore()
		return nil, false
	}
	s.dumpJSONProbe(host, rawURL, enc, plain, saveFile)
	return plain, true
}

// dumpJSONProbe 把响应体写到独立目录，并在主日志里留一行摘要（含顶层键名），
// 便于不看文件也能知道这份 JSON 里有没有广告字段。
func (s *Server) dumpJSONProbe(host, rawURL, enc string, body []byte, saveFile bool) {
	if !saveFile {
		// 蒸馏模式：不落盘，只把「哪个域名返回了 JSON、顶层键有哪些」写进日志，
		// 用来在打开全量探测时快速圈出广告配置所在的主机。
		s.log.Printf("JSON-PROBE-LOG host=%s enc=%s bytes=%d keys=%s url=%s",
			host, enc, len(body), probeTopKeys(body, 18), probeTrunc(rawURL, 150))
		return
	}
	dir := s.cfg.JSONProbeDir
	if dir == "" {
		dir = "/tmp/netsanitizer-json"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		if s.cfg.Verbose {
			s.log.Printf("JSON-PROBE mkdir failed: %v", err)
		}
		return
	}
	name := fmt.Sprintf("%s_%s.json", time.Now().Format("20060102-150405.000"), probeSafeName(host))
	if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
		if s.cfg.Verbose {
			s.log.Printf("JSON-PROBE write failed: %v", err)
		}
		return
	}
	s.log.Printf("JSON-PROBE host=%s enc=%s bytes=%d keys=%s file=%s url=%s",
		host, enc, len(body), probeTopKeys(body, 14), name, probeTrunc(rawURL, 150))
	s.pruneJSONProbe(dir, s.cfg.JSONProbeMax)
}

// pruneJSONProbe 只保留最近 max 份样本，避免 tmpfs 被写满。
func (s *Server) pruneJSONProbe(dir string, max int) {
	if max <= 0 {
		max = 300
	}
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) <= max {
		return
	}
	type item struct {
		name string
		mod  time.Time
	}
	list := make([]item, 0, len(ents))
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if info, err := e.Info(); err == nil {
			list = append(list, item{e.Name(), info.ModTime()})
		}
	}
	if len(list) <= max {
		return
	}
	sort.Slice(list, func(i, j int) bool { return list[i].mod.Before(list[j].mod) })
	for i := 0; i < len(list)-max; i++ {
		_ = os.Remove(filepath.Join(dir, list[i].name))
	}
}

func probeTopKeys(body []byte, max int) string {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		return "-"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > max {
		keys = keys[:max]
	}
	return strings.Join(keys, "|")
}

func probeSafeName(host string) string {
	var b strings.Builder
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	if len(out) > 60 {
		out = out[:60]
	}
	if out == "" {
		out = "unknown"
	}
	return out
}

func probeTrunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
