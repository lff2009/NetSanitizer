package semantic

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// LabelSamples 把匹配 host（+可选 path 前缀）的样本重新标注，用于“误杀/漏杀”回流。
//
// 只在样本文件上改 label，不重算特征：候选样本在打分时已经把特征记下来了，
// 人工只需要给出对错，训练侧就能直接用。
// 采样文件是 JSONL、按行追加，这里整文件重写（临时文件 + rename），
// 不会出现半行损坏；返回被改写的行数。
func LabelSamples(path, host, pathPrefix string, label int, limit int) (int, error) {
	if label != 0 && label != 1 {
		return 0, fmt.Errorf("label 只能是 0 或 1")
	}
	if limit <= 0 {
		limit = 50
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return 0, fmt.Errorf("host 不能为空")
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	f.Close()
	if err := sc.Err(); err != nil {
		return 0, err
	}

	changed := 0
	// 从后往前改：新样本优先命中，避免反复标注把历史样本一起翻掉。
	for i := len(lines) - 1; i >= 0 && changed < limit; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var s Sample
		if err := json.Unmarshal([]byte(line), &s); err != nil {
			continue
		}
		if !strings.EqualFold(s.Host, host) {
			continue
		}
		if pathPrefix != "" && !strings.HasPrefix(s.Path, pathPrefix) {
			continue
		}
		if s.Label == label {
			continue
		}
		s.Label = label
		s.Source = "manual"
		b, err := json.Marshal(s)
		if err != nil {
			continue
		}
		lines[i] = string(b)
		changed++
	}
	if changed == 0 {
		return 0, nil
	}
	tmp := path + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return 0, err
	}
	w := bufio.NewWriter(out)
	for _, l := range lines {
		if _, err := w.WriteString(l + "\n"); err != nil {
			out.Close()
			return 0, err
		}
	}
	if err := w.Flush(); err != nil {
		out.Close()
		return 0, err
	}
	if err := out.Close(); err != nil {
		return 0, err
	}
	return changed, os.Rename(tmp, path)
}
