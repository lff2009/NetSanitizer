package semantic

import (
	"bytes"
	"encoding/json"
)

// HasSets 判断该 host 是否配置了 set 动作。调用方可以先用它做零成本跳过，
// 避免对每个 JSON 响应都走一次完整解析。
func (e *Engine) HasSets(host string) bool {
	for _, r := range e.customAll {
		if len(r.set) > 0 {
			return true
		}
	}
	for _, suf := range hostSuffixes(host) {
		for _, r := range e.customBySite[suf] {
			if len(r.set) > 0 {
				return true
			}
		}
	}
	return false
}

// ApplySets 对响应体执行「开关改写」：把命中规则对象上已存在的字段改成指定值。
//
// 与 prune 的区别是它不删除任何东西，因此：
//   - 不依赖是谁做的剪枝（Rust 主引擎或 Go 兜底都能叠加）；
//   - 改写后服务端契约仍然完整，客户端不会因为缺字段而报错或黑屏。
//
// 返回新字节、实际改写的字段数和是否发生变化。字段本来就等于目标值时
// 不计数、也不改写，避免把「已经是 true」的响应重新序列化一遍。
func (e *Engine) ApplySets(host string, body []byte) ([]byte, int, bool) {
	if len(body) == 0 || len(body) > e.MaxBodyBytes() || !e.HasSets(host) {
		return body, 0, false
	}
	if !e.mayContainCustom(body) {
		return body, 0, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc interface{}
	if err := dec.Decode(&doc); err != nil {
		return body, 0, false
	}
	n := e.applySetsRules(e.customRules(host), doc, "$")
	if n == 0 {
		return body, 0, false
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return body, 0, false
	}
	return out, n, true
}

// applySets 递归遍历，对每个命中的对象套用 set 字段。path 只用于排障日志。
func (e *Engine) applySetsRules(rules []compiledRule, v interface{}, path string) int {
	switch t := v.(type) {
	case map[string]interface{}:
		n := 0
		if _, _, set := e.customActionsRules(rules, t); len(set) > 0 {
			for k, want := range set {
				cur, ok := t[k]
				if !ok {
					// 只改已有字段：不往无关对象里注入新键，避免改变服务端契约。
					continue
				}
				if valueEqual(cur, want) {
					continue
				}
				t[k] = want
				n++
			}
		}
		for k, val := range t {
			n += e.applySetsRules(rules, val, path+"."+k)
		}
		return n
	case []interface{}:
		n := 0
		for i, item := range t {
			n += e.applySetsRules(rules, item, path+"["+itoa(i)+"]")
		}
		return n
	}
	return 0
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	p := len(buf)
	for i > 0 {
		p--
		buf[p] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[p:])
}
