// Package rulefile 负责“只改自己那一行”的规则文件编辑。
//
// 页面助手保存的规则要写进用户在 LuCI「自定义规则」页手工维护的那份文件
// （/etc/netsanitizer/rules.d/99-custom.txt）。这类文件里有用户自己的注释、
// 空行、分组顺序和别的规则，因此不能用“读出来过滤一遍再整份重写”的做法——
// 那样会抹掉注释、打乱分组。这里的最小动作是：命中就删，没命中就追加到最后一行之后，
// 其余行按原样、原顺序保留。
package rulefile

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// NormalizePath 归一化规则落盘路径：空值或仍是旧版独立文件时，指向自定义规则文件。
// Go 与 Rust 两侧必须同口径，否则双引擎会各写各的文件。
//
// 这里统一用 POSIX 语义的 path.Clean（这些路径只存在于设备上），
// 不能用 filepath.Clean——它在 Windows 上会把 /etc/... 归一成 \etc\...，比较就永不相等。
func NormalizePath(raw, legacy, custom string) string {
	p := strings.TrimSpace(raw)
	if p == "" || path.Clean(p) == legacy {
		return custom
	}
	return p
}

// IsRuleLine 判断一行是否会被规则加载器当成规则（注释与空行不算）。
func IsRuleLine(line string) bool {
	t := strings.TrimSpace(line)
	return t != "" && !strings.HasPrefix(t, "!") && !strings.HasPrefix(t, "#")
}

// CountRules 数“有效规则行”，供接口返回条数。
func CountRules(lines []string) int {
	n := 0
	for _, ln := range lines {
		if IsRuleLine(ln) {
			n++
		}
	}
	return n
}

// UpsertLines 增删一行规则，返回处理后的行与“是否命中了已有同名规则”。
func UpsertLines(lines []string, action, rule string) ([]string, bool) {
	add := action != "delete"
	out := make([]string, 0, len(lines)+1)
	hit := false
	for _, ln := range lines {
		if IsRuleLine(ln) && strings.TrimSpace(ln) == rule {
			hit = true
			if !add {
				continue
			}
		}
		out = append(out, ln)
	}
	if add && !hit {
		out = append(out, rule)
	}
	return out, hit
}

// ReadLines 读文件并切成行，保留原始行内容（CRLF 统一成 LF，末尾空行去掉）。
func ReadLines(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	return lines
}

// WriteRule 原子地增删一条规则并返回有效规则条数。
// 临时文件名带 PID：页面助手保存与 LuCI 页面保存可能几乎同时发生，固定名会互相覆盖。
func WriteRule(path, action, rule string) (int, error) {
	out, _ := UpsertLines(ReadLines(path), action, rule)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, err
	}
	var b strings.Builder
	for _, ln := range out {
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	if err := os.WriteFile(tmp, []byte(b.String()), 0o644); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	return CountRules(out), nil
}
