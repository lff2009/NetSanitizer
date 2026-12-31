package ruleset

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// HostWildAutogenFile 是给 Rust 引擎看的自动派生正则文件。
// Rust 规则引擎当前只认精确 host 和 `/regex/`，不认 `||v*-foo.com/path/`；
// Go 侧已经能按 label glob 匹配，所以这里把通配 host 规则转成等价正则，
// 让两个引擎看到同一语义。文件本身不参与 ruleset 指纹，避免生成文件导致
// “规则变化 -> 重建 -> 再生 -> 再重建”的循环。
const HostWildAutogenFile = "99-hostwild-regex.txt"

// GenerateHostWildRegex 从 rules.d 提取 `||host*.../path...` 形式的阻断规则，
// 生成 Rust 可执行的正则文件。只处理无 $ 修饰符、非例外、无查询串的简单规则，
// 复杂规则仍由 Go 侧的原生语义处理，避免自动转换误伤。
func GenerateHostWildRegex(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") || e.Name() == HostWildAutogenFile {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext == ".txt" || ext == ".list" {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	seen := map[string]bool{}
	var out []string
	for _, name := range names {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		for _, raw := range strings.Split(string(b), "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "@@") ||
				!strings.HasPrefix(line, "||") || strings.Contains(line, "$") {
				continue
			}
			host, path := splitHostPath(line[2:])
			if !strings.Contains(host, "*") || host == "" || strings.Contains(path, "?") {
				continue
			}
			re := hostWildRegex(host, path)
			if re != "" && !seen[re] {
				seen[re] = true
				out = append(out, "/"+re+"/")
			}
		}
	}

	p := filepath.Join(dir, HostWildAutogenFile)
	if len(out) == 0 {
		_ = os.Remove(p)
		return nil
	}
	sort.Strings(out)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(out, "\n")+"\n"), 0644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func splitHostPath(rule string) (host, path string) {
	// ||host^ / ||host/path；`^` 只作为 host 结束锚点。
	if i := strings.IndexByte(rule, '^'); i >= 0 {
		rule = rule[:i]
	}
	if i := strings.IndexAny(rule, "/"); i >= 0 {
		return rule[:i], rule[i:]
	}
	return rule, ""
}

func hostWildRegex(host, path string) string {
	var b strings.Builder
	b.WriteString("^https?://")
	b.WriteString(globPart(host, "[a-z0-9_-]*"))
	// host 结束边界必须显式收口，否则 [^?#]* 会把 google.com.evil.com
	// 这类“前缀像目标域名”的第三方站点也吃进来，造成误拦。
	b.WriteString("(?::[0-9]+)?")
	if path == "" {
		b.WriteString("(?:[/?#]|$)")
	} else {
		b.WriteString(pathRegex(path))
	}
	// 规则文件用 /.../ 包裹，正则内部的 / 必须转义，否则会被当成结束符。
	return strings.ReplaceAll(b.String(), "/", `\/`)
}

func pathRegex(path string) string {
	var b strings.Builder
	for _, r := range path {
		switch r {
		case '*':
			b.WriteString("[^/?#]*")
		case '.', '+', '(', ')', '[', ']', '{', '}', '^', '$', '|', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func globPart(s, star string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '*':
			b.WriteString(star)
		case '.', '+', '(', ')', '[', ']', '{', '}', '^', '$', '|', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
