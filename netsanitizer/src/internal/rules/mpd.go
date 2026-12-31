package rules

import (
	"bytes"
	"regexp"
	"sort"
)

// MPDReport 是 DASH 清单的过滤结果。
type MPDReport struct {
	Removed int
	Changed bool
}

var (
	reMPDPeriod = regexp.MustCompile(`(?s)<Period\b[^>]*>.*?</Period>`)
	reMPDAdapt  = regexp.MustCompile(`(?s)<AdaptationSet\b[^>]*>.*?</AdaptationSet>`)
)

// FilterMPDReport 是 Rust filter_mpd 的 Go 兜底实现：Rust 边缘不可用时，
// 仍能按 $hls/mpd 规则删掉广告 Period / AdaptationSet，而不是整段跳过。
// 只在规则命中块上做正则匹配，不解析 XML，保持低依赖与低开销。
func FilterMPDReport(body []byte, rs []HLSRule) ([]byte, MPDReport) {
	if len(body) == 0 || len(rs) == 0 {
		return body, MPDReport{}
	}
	if !bytes.Contains(body, []byte("<MPD")) {
		return body, MPDReport{}
	}
	type span struct{ s, e int }
	var spans []span
	collect := func(re *regexp.Regexp) {
		for _, m := range re.FindAllIndex(body, -1) {
			if m[0] >= m[1] {
				continue
			}
			txt := string(body[m[0]:m[1]])
			for i := range rs {
				if rs[i].matchURL(txt) {
					spans = append(spans, span{m[0], m[1]})
					break
				}
			}
		}
	}
	collect(reMPDPeriod)
	collect(reMPDAdapt)
	if len(spans) == 0 {
		return body, MPDReport{}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].s < spans[j].s })
	merged := make([]span, 0, len(spans))
	for _, sp := range spans {
		if n := len(merged); n > 0 && sp.s < merged[n-1].e {
			if sp.e > merged[n-1].e {
				merged[n-1].e = sp.e
			}
			continue
		}
		merged = append(merged, sp)
	}
	out := make([]byte, 0, len(body))
	pos := 0
	removed := 0
	for _, sp := range merged {
		if sp.s < pos || sp.e > len(body) {
			continue
		}
		out = append(out, body[pos:sp.s]...)
		pos = sp.e
		removed++
	}
	out = append(out, body[pos:]...)
	if removed == 0 || bytes.Equal(out, body) {
		return body, MPDReport{}
	}
	return out, MPDReport{Removed: removed, Changed: true}
}
