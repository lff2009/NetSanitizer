package rules

import "strings"

// regexPrefixSet 是 fallback 正则的「字面前缀集合」匹配器：
// 先用 Aho-Corasick 一次扫描找出所有可能命中的规则，再交给原 regexp 做精确匹配。
// 前缀必须来自正则开头且必然出现，所以不会改变原语法/语义，只是减少候选。
type regexPrefixSet struct {
	root *regexPrefixNode
}

type regexPrefixNode struct {
	next map[byte]*regexPrefixNode
	fail *regexPrefixNode
	out  []*NetRule
}

type regexPrefixBuilder struct {
	root *regexPrefixNode
}

func newRegexPrefixBuilder() *regexPrefixBuilder {
	return &regexPrefixBuilder{root: &regexPrefixNode{next: map[byte]*regexPrefixNode{}}}
}

func (b *regexPrefixBuilder) add(prefix string, r *NetRule) {
	n := b.root
	for i := 0; i < len(prefix); i++ {
		c := prefix[i]
		next := n.next[c]
		if next == nil {
			next = &regexPrefixNode{next: map[byte]*regexPrefixNode{}}
			n.next[c] = next
		}
		n = next
	}
	n.out = append(n.out, r)
}

func (b *regexPrefixBuilder) build() *regexPrefixSet {
	root := b.root
	queue := make([]*regexPrefixNode, 0, 64)
	for _, child := range root.next {
		child.fail = root
		queue = append(queue, child)
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		// 合并 fail 链的输出，扫描时不用再沿 fail 回溯。
		if n.fail != root && len(n.fail.out) > 0 {
			n.out = append(n.out, n.fail.out...)
		}
		for c, child := range n.next {
			f := n.fail
			for f != nil && f.next[c] == nil {
				f = f.fail
			}
			if f == nil {
				child.fail = root
			} else if f.next[c] != nil && f.next[c] != child {
				child.fail = f.next[c]
			} else {
				child.fail = root
			}
			queue = append(queue, child)
		}
	}
	return &regexPrefixSet{root: root}
}

func (s *regexPrefixSet) match(low string) []*NetRule {
	if s == nil || s.root == nil || len(s.root.next) == 0 {
		return nil
	}
	n := s.root
	var out []*NetRule
	for i := 0; i < len(low); i++ {
		c := low[i]
		for n != s.root && n.next[c] == nil {
			n = n.fail
		}
		if next := n.next[c]; next != nil {
			n = next
		} else {
			n = s.root
		}
		if len(n.out) > 0 {
			out = append(out, n.out...)
		}
	}
	return out
}

// regexLiteralPrefix 从正则开头提取一个必然出现的字面前缀。
// 任何可能让前缀不成立的写法（顶层 |、可选量词、未知转义）都直接放弃，交回 fallback。
func regexLiteralPrefix(src string) (string, bool) {
	body := strings.TrimPrefix(src, "@@")
	if !strings.HasPrefix(body, "/") {
		return "", false
	}
	closeSlash := strings.LastIndex(body, "/")
	if closeSlash <= 0 {
		return "", false
	}
	pat := body[1:closeSlash]
	for {
		switch {
		case strings.HasPrefix(pat, "(?i)"):
			pat = pat[4:]
			continue
		case strings.HasPrefix(pat, "(?-i)"):
			pat = pat[5:]
			continue
		case strings.HasPrefix(pat, "^"):
			pat = pat[1:]
			continue
		}
		break
	}

	var b strings.Builder
	depth := 0
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		if c == '\\' {
			if i+1 >= len(pat) || !regexLiteralEscape(pat[i+1]) {
				break
			}
			b.WriteByte(pat[i+1])
			i++
			continue
		}
		if c == '(' || c == '[' {
			depth++
			break
		}
		if c == ')' {
			break
		}
		if c == '|' {
			if depth == 0 {
				return "", false
			}
			break
		}
		if c == '?' || c == '*' || c == '{' {
			// 前一个字面原子可能可选，必须回退一位。
			s := b.String()
			if len(s) > 0 {
				b.Reset()
				b.WriteString(s[:len(s)-1])
			}
			break
		}
		if c == '+' {
			break
		}
		if regexLiteralByte(c) {
			b.WriteByte(c)
			continue
		}
		break
	}
	prefix := strings.ToLower(b.String())
	if len(prefix) < 4 || commonURLTokens[prefix] {
		return "", false
	}
	return prefix, true
}

func regexLiteralEscape(c byte) bool {
	switch c {
	case '.', '/', '-', '_', ':', ' ', '?', '=', '&', '%':
		return true
	default:
		return false
	}
}

func regexLiteralByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '/' || c == '-' || c == '_' ||
		c == ':' || c == '=' || c == '&' || c == '%'
}
