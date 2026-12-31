package rules

import (
	"sort"
	"strings"
	"sync"
)

// 参考 adblock-rust 的 token 反向索引：通用规则按「URL 必须包含的一个字面 token」入桶，
// 匹配时只扫描 URL 里实际出现的 token，而不是把 9000 多条通用规则全跑一遍。
// 没有稳定 token 的规则（正则、纯短串）留在 fallback，保证不改变原有语义。
var commonURLTokens = map[string]bool{
	"http": true, "https": true, "www": true, "com": true, "html": true,
	"index": true, "static": true, "assets": true, "script": true, "image": true,
}

func (s *Set) ensureNetIndex() {
	if s.netIndexReady {
		return
	}
	s.indexMu.Lock()
	if !s.netIndexReady {
		s.buildNetIndex()
	}
	s.indexMu.Unlock()
}

func (s *Set) buildNetIndex() {
	s.netGenIndex = make(map[string][]*NetRule, len(s.netGen))
	s.netGenFallback = s.netGenFallback[:0]
	s.regexAlways = s.regexAlways[:0]
	builder := newRegexPrefixBuilder()
	for i, r := range s.netGen {
		r.Index = i
		tok, ok := ruleToken(r)
		if ok {
			s.netGenIndex[tok] = append(s.netGenIndex[tok], r)
			continue
		}
		s.netGenFallback = append(s.netGenFallback, r)
		if !r.MatchCase {
			if prefix, ok := regexLiteralPrefix(r.Src); ok {
				builder.add(prefix, r)
				continue
			}
		}
		s.regexAlways = append(s.regexAlways, r)
	}
	s.regexPrefix = builder.build()
	s.netIndexReady = true
}

func ruleToken(r *NetRule) (string, bool) {
	if r == nil {
		return "", false
	}
	if r.Wild != nil {
		return wildcardToken(r.Src)
	}
	sub := r.SubLow
	if sub == "" {
		sub = strings.ToLower(r.Sub)
	}
	tok := longestToken(sub)
	if len(tok) < 4 || commonURLTokens[tok] {
		return "", false
	}
	return tok, true
}

// wildcardToken 从 `||host*path^` 这类通配规则里取一个必然出现的字面 token。
// 只处理带 * 的主机/路径通配；`/regex/` 可能含可选组，留在 fallback。
func wildcardToken(src string) (string, bool) {
	body := strings.TrimPrefix(src, "@@")
	if i := strings.Index(body, "$"); i >= 0 {
		body = body[:i]
	}
	if strings.HasPrefix(body, "/") || strings.ContainsAny(body, `\([{`) {
		return "", false
	}
	body = strings.Trim(body, "|^")
	best := ""
	for _, part := range strings.Split(body, "*") {
		if tok := longestToken(part); len(tok) > len(best) {
			best = tok
		}
	}
	if len(best) < 4 || commonURLTokens[best] {
		return "", false
	}
	return best, true
}

func longestToken(s string) string {
	best := ""
	start := -1
	for i := 0; i <= len(s); i++ {
		alnum := false
		if i < len(s) {
			c := s[i]
			alnum = c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		}
		if alnum {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			if i-start > len(best) {
				best = s[start:i]
			}
			start = -1
		}
	}
	return strings.ToLower(best)
}

// eachURLToken 遍历小写 URL 里的 ASCII 字母数字 token；长度 4 以下不参与索引。
func eachURLToken(s string, fn func(string)) {
	start := -1
	for i := 0; i <= len(s); i++ {
		alnum := false
		if i < len(s) {
			c := s[i]
			alnum = c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		}
		if alnum {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			if i-start >= 4 {
				fn(s[start:i])
			}
			start = -1
		}
	}
}

// candidateBatch 复用候选去重 map 和切片。候选只在 matchCore 的一次调用内
// 使用，结束后立即归还；高并发下每个 goroutine 仍持有独立 scratch。
type candidateBatch struct {
	seen  map[int]struct{}
	regex []*NetRule
	index []*NetRule
}

var candidateBatchPool sync.Pool

func getCandidateBatch() *candidateBatch {
	if v := candidateBatchPool.Get(); v != nil {
		b := v.(*candidateBatch)
		clear(b.seen)
		b.regex = b.regex[:0]
		b.index = b.index[:0]
		return b
	}
	return &candidateBatch{seen: make(map[int]struct{}, 48)}
}

func (b *candidateBatch) release() {
	if b != nil {
		candidateBatchPool.Put(b)
	}
}

func (b *candidateBatch) add(dst *[]*NetRule, r *NetRule) {
	if r == nil {
		return
	}
	if _, ok := b.seen[r.Index]; ok {
		return
	}
	b.seen[r.Index] = struct{}{}
	*dst = append(*dst, r)
}

// ruleCandidates 一次完成正则前缀与通用 token 的候选收集，避免两份临时 map。
// 两类候选仍分别按原规则序号排序，保持既有优先级语义。
func (s *Set) ruleCandidates(u *urlInfo) *candidateBatch {
	b := getCandidateBatch()
	if s.regexPrefix != nil && u != nil {
		for _, r := range s.regexPrefix.match(u.low) {
			b.add(&b.regex, r)
		}
		sort.Slice(b.regex, func(i, j int) bool { return b.regex[i].Index < b.regex[j].Index })
	}
	clear(b.seen)
	if len(s.netGenIndex) > 0 && u != nil {
		eachURLToken(u.low, func(tok string) {
			for _, r := range s.netGenIndex[tok] {
				b.add(&b.index, r)
			}
		})
		sort.Slice(b.index, func(i, j int) bool { return b.index[i].Index < b.index[j].Index })
	}
	return b
}
