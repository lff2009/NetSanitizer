package semantic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// CustomRule 是用户在 /etc/netsanitizer/semantic.rules.json 里维护的第二引擎规则。
//
// 规则对「匹配站点」的 JSON 对象生效：
//   - match 里的字段全部相等（支持 a.b 路径、/正则/、"*" 表示非空）；
//   - drop=true 时，对象作为数组元素会被整条删除；
//   - remove 里的字段会从命中的对象中删除；
//   - set 把命中对象上已存在的字段改成指定值（布尔/数字/字符串），
//     用于「开关型」广告位：例如红果的 disable_insert_ad=false 改成 true，
//     App 自己就不再排广告，不下载素材、也不会黑屏。
type CustomRule struct {
	Site   string                 `json:"site"`
	Match  map[string]interface{} `json:"match"`
	Drop   bool                   `json:"drop"`
	Remove []string               `json:"remove"`
	Set    map[string]interface{} `json:"set"`
}

type customCond struct {
	path string
	vals []interface{}
	re   *regexp.Regexp
	any  bool
}

type compiledRule struct {
	site   string
	conds  []customCond
	drop   bool
	remove []string
	set    map[string]interface{}
}

// ParseRules 解析并校验自定义规则；任何格式错误都返回具体字段名。
func ParseRules(data []byte) ([]CustomRule, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var rules []CustomRule
	if err := dec.Decode(&rules); err != nil {
		return nil, fmt.Errorf("JSON 格式错误: %w", err)
	}
	for i := range rules {
		r := &rules[i]
		r.Site = strings.ToLower(strings.Trim(strings.TrimSpace(r.Site), "."))
		r.Site = strings.TrimPrefix(r.Site, "*.")
		if r.Site == "" {
			r.Site = "*"
		}
		if !r.Drop && len(r.Remove) == 0 && len(r.Set) == 0 {
			return nil, fmt.Errorf("第 %d 条规则没有动作：drop / remove / set 至少填一个", i+1)
		}
		for _, k := range r.Remove {
			if strings.TrimSpace(k) == "" {
				return nil, fmt.Errorf("第 %d 条规则 remove 里有空字段", i+1)
			}
		}
		for k := range r.Set {
			if strings.TrimSpace(k) == "" {
				return nil, fmt.Errorf("第 %d 条规则 set 里有空字段", i+1)
			}
		}
	}
	return rules, nil
}

func compileRules(rules []CustomRule) ([]compiledRule, error) {
	out := make([]compiledRule, 0, len(rules))
	for i, r := range rules {
		cr := compiledRule{site: r.Site, drop: r.Drop, remove: r.Remove, set: r.Set}
		for path, v := range r.Match {
			path = strings.TrimSpace(path)
			if path == "" {
				return nil, fmt.Errorf("第 %d 条规则 match 里有空字段名", i+1)
			}
			c := customCond{path: path}
			switch t := v.(type) {
			case string:
				if len(t) >= 2 && strings.HasPrefix(t, "/") && strings.HasSuffix(t, "/") {
					re, err := regexp.Compile("(?i)" + t[1:len(t)-1])
					if err != nil {
						return nil, fmt.Errorf("第 %d 条规则 %s 的正则无效: %v", i+1, path, err)
					}
					c.re = re
				} else if t == "*" {
					c.any = true
				} else {
					c.vals = []interface{}{t}
				}
			case []interface{}:
				c.vals = t
			default:
				c.vals = []interface{}{t}
			}
			cr.conds = append(cr.conds, c)
		}
		out = append(out, cr)
	}
	return out, nil
}

func (e *Engine) loadCustom(rules []compiledRule) {
	e.custom = rules
	e.customBySite = map[string][]compiledRule{}
	e.customMarkers = nil
	e.customAlways = false
	for _, r := range rules {
		fields := make([]string, 0, len(r.conds)+len(r.set))
		for _, c := range r.conds {
			fields = append(fields, strings.SplitN(c.path, ".", 2)[0])
		}
		// 没有 match 的纯 set 规则：用被改字段名当预筛标记，避免退化成
		// customAlways（那样每个响应体都要解析一次 JSON）。
		if len(r.conds) == 0 {
			for k := range r.set {
				fields = append(fields, strings.SplitN(k, ".", 2)[0])
			}
			if len(fields) == 0 {
				e.customAlways = true
			}
		}
		for _, field := range fields {
			marker := []byte(`"` + field + `"`)
			dup := false
			for _, m := range e.customMarkers {
				if bytes.Equal(m, marker) {
					dup = true
					break
				}
			}
			if !dup {
				e.customMarkers = append(e.customMarkers, marker)
			}
		}
		if r.site == "*" {
			e.customAll = append(e.customAll, r)
			continue
		}
		e.customBySite[r.site] = append(e.customBySite[r.site], r)
	}
}

func (e *Engine) customEnabled(host string) bool {
	if len(e.customAll) > 0 {
		return true
	}
	for _, suf := range hostSuffixes(host) {
		if len(e.customBySite[suf]) > 0 {
			return true
		}
	}
	return false
}

func (e *Engine) mayContainCustom(body []byte) bool {
	if e.customAlways {
		return true
	}
	for _, m := range e.customMarkers {
		if bytes.Contains(body, m) {
			return true
		}
	}
	return false
}

// customRules 在每个响应入口只展开一次全局与站点规则，保持原有覆盖顺序。
func (e *Engine) customRules(host string) []compiledRule {
	n := len(e.customAll)
	suffixes := hostSuffixes(host)
	for _, suf := range suffixes {
		n += len(e.customBySite[suf])
	}
	if n == 0 {
		return nil
	}
	rules := make([]compiledRule, 0, n)
	rules = append(rules, e.customAll...)
	for _, suf := range suffixes {
		rules = append(rules, e.customBySite[suf]...)
	}
	return rules
}

func (e *Engine) customActionsRules(rules []compiledRule, m map[string]interface{}) (bool, []string, map[string]interface{}) {
	var drop bool
	var remove []string
	var set map[string]interface{}
	for _, r := range rules {
		ok := true
		for _, c := range r.conds {
			v, found := fieldValue(m, c.path)
			if !found || !condOK(v, c) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if r.drop {
			drop = true
		}
		remove = append(remove, r.remove...)
		if len(r.set) > 0 {
			if set == nil {
				set = make(map[string]interface{}, len(r.set))
			}
			for k, v := range r.set {
				set[k] = v
			}
		}
	}
	return drop, remove, set
}

func fieldValue(m map[string]interface{}, path string) (interface{}, bool) {
	var cur interface{} = m
	for _, part := range strings.Split(path, ".") {
		switch t := cur.(type) {
		case map[string]interface{}:
			v, ok := t[part]
			if !ok {
				return nil, false
			}
			cur = v
		case []interface{}:
			idx, err := strconv.Atoi(part)
			if err != nil || idx < 0 || idx >= len(t) {
				return nil, false
			}
			cur = t[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

func condOK(v interface{}, c customCond) bool {
	if c.re != nil {
		s, ok := v.(string)
		return ok && c.re.MatchString(s)
	}
	if c.any {
		return nonEmpty(v)
	}
	for _, want := range c.vals {
		if valueEqual(v, want) {
			return true
		}
	}
	return false
}

func valueEqual(v, want interface{}) bool {
	switch w := want.(type) {
	case bool:
		return truthy(v) == w
	case json.Number:
		got, ok := toFloat(v)
		if !ok {
			return false
		}
		wf, err := w.Float64()
		return err == nil && got == wf
	case string:
		lower := strings.ToLower(strings.TrimSpace(w))
		if lower == "true" || lower == "false" {
			return truthy(v) == (lower == "true")
		}
		return strings.EqualFold(scalarString(v), w)
	default:
		return scalarString(v) == scalarString(want)
	}
}

func scalarString(v interface{}) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case bool:
		return strconv.FormatBool(t)
	}
	return fmt.Sprint(v)
}

func toFloat(v interface{}) (float64, bool) {
	switch t := v.(type) {
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	case float64:
		return t, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		return f, err == nil
	}
	return 0, false
}

func hostSuffixes(host string) []string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	labels := strings.Split(host, ".")
	out := make([]string, 0, len(labels))
	for i := range labels {
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}
