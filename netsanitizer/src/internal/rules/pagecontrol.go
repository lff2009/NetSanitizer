package rules

import (
	"strings"
)

// 页面级开关：这些修饰符只影响“页面”的后续行为，不参与 URL 阻断。
// 位图按 host 后缀保存，查询时从最具体的域名向上匹配。
const (
	PageNetworkOff uint8 = 1 << iota
	PageContentOff
	PageGenericBlockOff
	PageJSInjectOff
	PageStealthOff
	PageStealth3P
	PageHLSOff
)

// pageWords 只匹配完整修饰符，避免把域名或值里的 content/network 误判。
var pageWords = map[string]uint8{
	"network":      PageNetworkOff,
	"content":      PageContentOff,
	"genericblock": PageGenericBlockOff,
	"jsinject":     PageJSInjectOff,
	"stealth":      PageStealthOff,
	"hls":          PageHLSOff,
}

// pageControl 解析 @@||host^$content,jsinject 这类页面级例外。
// 只接受域名锚定规则；带 domain= 的规则仍按 host 生效，避免误伤整站。
func pageControl(line string) (string, uint8, bool) {
	if !strings.HasPrefix(line, "@@") {
		return "", 0, false
	}
	i := strings.Index(line, "$")
	if i <= 0 {
		return "", 0, false
	}
	body := strings.TrimPrefix(line[:i], "@@")
	if !strings.HasPrefix(body, "||") {
		return "", 0, false
	}
	body = strings.TrimPrefix(body, "||")
	if j := strings.IndexAny(body, "^/"); j >= 0 {
		body = body[:j]
	}
	host := strings.ToLower(strings.Trim(body, ".*"))
	if !isDomain(host) {
		return "", 0, false
	}
	var mask uint8
	for _, raw := range splitOpts(line[i+1:]) {
		raw = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "~"))
		if raw == "" {
			continue
		}
		key, val := raw, ""
		if j := strings.Index(raw, "="); j >= 0 {
			key, val = raw[:j], raw[j+1:]
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if bit, ok := pageWords[key]; ok {
			mask |= bit
			if key == "stealth" {
				// $stealth=3p-cookie 只关闭第三方 Cookie 拦截，不影响其它页面开关。
				for _, o := range strings.Split(strings.ToLower(val), "|") {
					if strings.TrimSpace(o) == "3p-cookie" {
						mask |= PageStealth3P
					}
				}
			}
		}
	}
	if mask == 0 {
		return "", 0, false
	}
	return host, mask, true
}

func (s *Set) addPageControl(line string) bool {
	host, mask, ok := pageControl(line)
	if !ok {
		return false
	}
	s.pageOff[host] |= mask
	return true
}

// PageFlags 返回页面 host 继承到的页面级开关。父域规则自动作用于子域。
func (s *Set) PageFlags(host string) uint8 {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || len(s.pageOff) == 0 {
		return 0
	}
	var mask uint8
	labels := strings.Split(host, ".")
	for i := 0; i < len(labels); i++ {
		if v, ok := s.pageOff[strings.Join(labels[i:], ".")]; ok {
			mask |= v
		}
	}
	return mask
}
