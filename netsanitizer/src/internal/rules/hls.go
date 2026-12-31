package rules

import (
	"bytes"
	"regexp"
	"strings"
)

// HLSRule 是 $hls 的一条清单改写规则。Spec 保留原始模式，首次使用时编译。
type HLSRule struct {
	Spec string
	Tags bool
	re   *regexp.Regexp
	once bool
}

// ParseHLSSpec 解析 $hls 的值：/regexp/options 或 URL 通配模式。
func ParseHLSSpec(v string) (HLSRule, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return HLSRule{}, false
	}
	if strings.HasPrefix(v, "/") {
		// 从末尾找未转义的 /，后面是 i/t 选项。
		end := -1
		for i := len(v) - 1; i > 0; i-- {
			if v[i] == '/' && (i == 0 || v[i-1] != '\\') {
				end = i
				break
			}
		}
		if end <= 0 {
			return HLSRule{}, false
		}
		expr := v[1:end]
		flags := ""
		for _, c := range strings.ToLower(v[end+1:]) {
			if c == 'i' {
				flags = "(?i)"
			} else if c == 't' {
				// tags 选项在 Fill 时保存
			}
		}
		re, err := regexp.Compile(flags + expr)
		if err != nil {
			return HLSRule{}, false
		}
		return HLSRule{Spec: v, re: re, once: true, Tags: strings.Contains(strings.ToLower(v[end+1:]), "t")}, true
	}
	// URL 模式：还原转义，转成大小写不敏感的 glob。
	spec := strings.ReplaceAll(v, `\/`, "/")
	spec = strings.ReplaceAll(spec, `\$`, "$")
	spec = strings.ReplaceAll(spec, `\,`, ",")
	var b strings.Builder
	b.WriteString("(?i)")
	for i := 0; i < len(spec); i++ {
		switch spec[i] {
		case '*':
			b.WriteString(".*")
		case '^':
			b.WriteString(`(?:[^\w]|$)`)
		case '\\':
			if i+1 < len(spec) {
				i++
				b.WriteString(regexp.QuoteMeta(string(spec[i])))
			}
		default:
			b.WriteString(regexp.QuoteMeta(string(spec[i])))
		}
	}
	re, err := regexp.Compile(b.String())
	if err != nil {
		return HLSRule{}, false
	}
	return HLSRule{Spec: v, re: re, once: true}, true
}

func (h *HLSRule) matchURL(s string) bool {
	if h == nil || h.re == nil || h.Tags {
		return false
	}
	return h.re.MatchString(s)
}

func (h *HLSRule) matchTag(s string) bool {
	return h != nil && h.Tags && h.re != nil && h.re.MatchString(s)
}

// IsLiveHLS 判断清单是否为直播流。
// 规则：出现 #EXT-X-ENDLIST 或 #EXT-X-PLAYLIST-TYPE:VOD 即视为 VOD；
// 其余以 #EXTM3U 开头的清单按直播处理，宁可少删广告也不破坏直播。
func IsLiveHLS(body []byte) bool {
	text := strings.TrimSpace(string(body))
	text = strings.TrimPrefix(text, "\ufeff")
	if !strings.HasPrefix(text, "#EXTM3U") {
		return false
	}
	for _, line := range strings.Split(text, "\n") {
		t := strings.ToUpper(strings.TrimSpace(line))
		if strings.HasPrefix(t, "#EXT-X-ENDLIST") {
			return false
		}
		if strings.HasPrefix(t, "#EXT-X-PLAYLIST-TYPE:") &&
			strings.TrimSpace(strings.TrimPrefix(t, "#EXT-X-PLAYLIST-TYPE:")) == "VOD" {
			return false
		}
	}
	return true
}

// HLSReport 是一次清单过滤的明细。Removed 只保留被删的 URI 行，
// 供上层把“绝对地址广告分片”的 host 回灌给 DFI 弱标签。
type HLSReport struct {
	Count   int
	Removed []string
	Changed bool
}

// FilterHLSVOD 是直播安全的过滤入口：Live 清单原样返回，VOD 才删除广告分片。
func FilterHLSVOD(body []byte, rs []HLSRule) ([]byte, int, bool) {
	if IsLiveHLS(body) {
		return body, 0, false
	}
	return FilterHLS(body, rs)
}

// FilterHLS 删除命中规则的 HLS 分片，并连带删除该分片的 #EXTINF。
// 只处理以 #EXTM3U 开头的 UTF-8 文本；其它响应原样返回。
func FilterHLS(body []byte, rs []HLSRule) ([]byte, int, bool) {
	out, rep := FilterHLSReport(body, rs)
	return out, rep.Count, rep.Changed
}

// FilterHLSReport 与 FilterHLS 相同，但额外返回被删分片的 URI 明细。
func FilterHLSReport(body []byte, rs []HLSRule) ([]byte, HLSReport) {
	if len(body) == 0 || len(rs) == 0 || !bytes.HasPrefix(bytes.TrimSpace(body), []byte("#EXTM3U")) {
		return body, HLSReport{}
	}
	lines := strings.Split(string(body), "\n")
	out := make([]string, 0, len(lines))
	removed := 0
	var removedURLs []string
	skipNext := false
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" {
			out = append(out, ln)
			continue
		}
		if strings.HasPrefix(t, "#") {
			matched := false
			for i := range rs {
				if rs[i].matchTag(t) {
					matched = true
					break
				}
			}
			if matched {
				skipNext = true
				continue
			}
			out = append(out, ln)
			continue
		}
		urlHit := skipNext
		skipNext = false
		for i := range rs {
			if rs[i].matchURL(t) {
				urlHit = true
				break
			}
		}
		if urlHit {
			removed++
			removedURLs = append(removedURLs, t)
			// 分片前的 #EXTINF 只描述这一个分片，必须一起删。
			if n := len(out); n > 0 && strings.HasPrefix(strings.TrimSpace(out[n-1]), "#EXTINF") {
				out = out[:n-1]
			}
			continue
		}
		out = append(out, ln)
	}
	if removed == 0 {
		return body, HLSReport{}
	}
	return []byte(strings.Join(out, "\n")), HLSReport{Count: removed, Removed: removedURLs, Changed: true}
}
