package rules

// 轻量 JSONPath 删除器，覆盖 AdGuard $jsonprune 常用的：
//   $.a.b         删除指定路径
//   $..key        递归删除所有同名 key
//   $..[one, "two three"]  递归删除多个 key
//   $.arr[?(has key)]      删除数组中带指定 key 的元素
//   $.arr[?(key-eq key value)] / [?(key-substr key value)]
// 不支持脚本表达式、正则和复杂切片；遇到无法解析的表达式直接跳过。

import (
	"bytes"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
)

type pruneStep struct {
	kind string // key / deepkey / keys / filter / wild / index
	keys []string
	// filter
	fkind string
	fkey  string
	fval  string
	idx   int
}

type pruneExpr struct {
	steps []pruneStep
}

func parsePruneExpr(expr string) (*pruneExpr, bool) {
	expr = strings.TrimSpace(expr)
	expr = strings.ReplaceAll(expr, `\$`, "$")
	expr = strings.ReplaceAll(expr, `\,`, ",")
	expr = strings.ReplaceAll(expr, `\"`, `"`)
	if !strings.HasPrefix(expr, "$") {
		return nil, false
	}
	i := 1
	var steps []pruneStep
	for i < len(expr) {
		switch {
		case strings.HasPrefix(expr[i:], ".."):
			i += 2
			if i < len(expr) && expr[i] == '[' {
				end := matchBracket(expr, i)
				if end < 0 {
					return nil, false
				}
				keys, ok := parseKeyList(strings.TrimSpace(expr[i+1 : end]))
				if !ok || len(keys) == 0 {
					return nil, false
				}
				steps = append(steps, pruneStep{kind: "deepkey", keys: keys})
				i = end + 1
				continue
			}
			start := i
			for i < len(expr) && expr[i] != '.' && expr[i] != '[' {
				i++
			}
			if start < i {
				steps = append(steps, pruneStep{kind: "deepkey", keys: []string{unquoteNode(expr[start:i])}})
			}
		case expr[i] == '.':
			i++
			if i < len(expr) && expr[i] == '*' {
				steps = append(steps, pruneStep{kind: "wild"})
				i++
				continue
			}
			start := i
			for i < len(expr) && expr[i] != '.' && expr[i] != '[' {
				i++
			}
			if start == i {
				return nil, false
			}
			steps = append(steps, pruneStep{kind: "key", keys: []string{unquoteNode(expr[start:i])}})
		case expr[i] == '[':
			end := matchBracket(expr, i)
			if end < 0 {
				return nil, false
			}
			body := strings.TrimSpace(expr[i+1 : end])
			i = end + 1
			switch {
			case body == "*":
				steps = append(steps, pruneStep{kind: "wild"})
			case strings.HasPrefix(body, "?(") && strings.HasSuffix(body, ")"):
				f := strings.TrimSpace(body[2 : len(body)-1])
				st, ok := parsePruneFilter(f)
				if !ok {
					return nil, false
				}
				steps = append(steps, st)
			case isInt(body):
				n, _ := strconv.Atoi(body)
				steps = append(steps, pruneStep{kind: "index", idx: n})
			default:
				keys, ok := parseKeyList(body)
				if !ok || len(keys) == 0 {
					return nil, false
				}
				steps = append(steps, pruneStep{kind: "keys", keys: keys})
			}
		default:
			return nil, false
		}
	}
	if len(steps) == 0 {
		return nil, false
	}
	return &pruneExpr{steps: steps}, true
}

func matchBracket(s string, start int) int {
	depth := 0
	quote := byte(0)
	for i := start; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func parseKeyList(body string) ([]string, bool) {
	var out []string
	var b strings.Builder
	quote := byte(0)
	for i := 0; i < len(body); i++ {
		c := body[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(body) {
				b.WriteByte(c)
				i++
				b.WriteByte(body[i])
				continue
			}
			if c == quote {
				quote = 0
			}
			b.WriteByte(c)
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			b.WriteByte(c)
		case ',':
			if v := strings.TrimSpace(b.String()); v != "" {
				out = append(out, unquoteNode(v))
			}
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	if v := strings.TrimSpace(b.String()); v != "" {
		out = append(out, unquoteNode(v))
	}
	return out, len(out) > 0
}

func parsePruneFilter(f string) (pruneStep, bool) {
	fields := splitFilterFields(f)
	if len(fields) < 2 {
		return pruneStep{}, false
	}
	switch fields[0] {
	case "has":
		return pruneStep{kind: "filter", fkind: "has", fkey: unquoteNode(fields[1])}, true
	case "key-eq", "key-substr":
		if len(fields) < 3 {
			return pruneStep{}, false
		}
		return pruneStep{kind: "filter", fkind: fields[0], fkey: unquoteNode(fields[1]), fval: unquoteNode(fields[2])}, true
	}
	return pruneStep{}, false
}

func splitFilterFields(s string) []string {
	var out []string
	var b strings.Builder
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(s) {
				b.WriteByte(c)
				i++
				b.WriteByte(s[i])
				continue
			}
			if c == quote {
				quote = 0
			}
			b.WriteByte(c)
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			b.WriteByte(c)
		case ' ', '\t':
			if v := strings.TrimSpace(b.String()); v != "" {
				out = append(out, v)
			}
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	if v := strings.TrimSpace(b.String()); v != "" {
		out = append(out, v)
	}
	return out
}

func unquoteNode(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
		return s[1 : len(s)-1]
	}
	return s
}

func isInt(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func (e *pruneExpr) apply(root any) (any, int) {
	return pruneWalk(root, e.steps)
}

func pruneWalk(node any, steps []pruneStep) (any, int) {
	if len(steps) == 0 {
		return node, 1
	}
	st := steps[0]
	last := len(steps) == 1
	switch st.kind {
	case "key":
		m, ok := node.(map[string]any)
		if !ok {
			return node, 0
		}
		key := st.keys[0]
		v, ok := m[key]
		if !ok {
			return node, 0
		}
		if last {
			delete(m, key)
			return m, 1
		}
		nv, n := pruneWalk(v, steps[1:])
		if n > 0 {
			m[key] = nv
		}
		return m, n
	case "keys":
		m, ok := node.(map[string]any)
		if !ok {
			return node, 0
		}
		n := 0
		for _, k := range st.keys {
			if _, ok := m[k]; ok {
				delete(m, k)
				n++
			}
		}
		return m, n
	case "deepkey":
		n := 0
		switch x := node.(type) {
		case map[string]any:
			for _, k := range st.keys {
				if _, ok := x[k]; ok {
					delete(x, k)
					n++
				}
			}
			for k, v := range x {
				nv, c := pruneWalk(v, steps)
				if c > 0 {
					x[k] = nv
					n += c
				}
			}
		case []any:
			for i, v := range x {
				nv, c := pruneWalk(v, steps)
				if c > 0 {
					x[i] = nv
					n += c
				}
			}
		}
		return node, n
	case "wild":
		n := 0
		switch x := node.(type) {
		case map[string]any:
			for k, v := range x {
				if last {
					delete(x, k)
					n++
					continue
				}
				nv, c := pruneWalk(v, steps[1:])
				if c > 0 {
					x[k] = nv
					n += c
				}
			}
		case []any:
			if last {
				return []any{}, len(x)
			}
			for i, v := range x {
				nv, c := pruneWalk(v, steps[1:])
				if c > 0 {
					x[i] = nv
					n += c
				}
			}
		}
		return node, n
	case "filter":
		arr, ok := node.([]any)
		if !ok {
			return node, 0
		}
		keep := arr[:0]
		n := 0
		for _, v := range arr {
			m, ok := v.(map[string]any)
			match := false
			if ok {
				switch st.fkind {
				case "has":
					_, match = m[st.fkey]
				case "key-eq":
					match = valueString(m[st.fkey]) == st.fval
				case "key-substr":
					match = strings.Contains(valueString(m[st.fkey]), st.fval)
				}
			}
			if match {
				n++
				continue
			}
			keep = append(keep, v)
		}
		return keep, n
	case "index":
		arr, ok := node.([]any)
		if !ok || st.idx < 0 || st.idx >= len(arr) {
			return node, 0
		}
		if last {
			return append(arr[:st.idx], arr[st.idx+1:]...), 1
		}
		nv, n := pruneWalk(arr[st.idx], steps[1:])
		if n > 0 {
			arr[st.idx] = nv
		}
		return arr, n
	}
	return node, 0
}

func valueString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	}
	return ""
}

// PruneJSON 按表达式列表依次删除 JSON 项，返回改写后的字节与删除计数。
func PruneJSON(body []byte, exprs []string) ([]byte, int, bool) {
	if len(body) == 0 || len(exprs) == 0 {
		return body, 0, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return body, 0, false
	}
	// 保留末尾空白之外的原始格式没有意义；紧凑输出可减少响应体积。
	sort.Strings(exprs)
	total := 0
	for _, raw := range exprs {
		e, ok := parsePruneExpr(raw)
		if !ok {
			continue
		}
		var n int
		root, n = e.apply(root)
		total += n
	}
	if total == 0 {
		return body, 0, false
	}
	out, err := json.Marshal(root)
	if err != nil {
		return body, 0, false
	}
	return out, total, true
}

// unescapeJSONPath 还原规则文本里为避免修饰符分隔而写的 \$ 和 \,。
func unescapeJSONPath(v string) string {
	v = strings.ReplaceAll(v, `\$`, "$")
	v = strings.ReplaceAll(v, `\,`, ",")
	v = strings.ReplaceAll(v, `\"`, `"`)
	return strings.TrimSpace(v)
}
