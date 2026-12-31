package rules

import (
	"strconv"
	"strings"
)

// ScriptletJS 生成该站点需要执行的 scriptlet 运行时脚本；没有规则时返回空串。
// 只实现常用且可安全内联执行的子集：set-constant / abort-on-property-read /
// abort-on-property-write / no-setTimeout-if / no-setInterval-if / prevent-fetch。
func (s *Set) ScriptletJS(host string, max int) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	var list []scriptletRule
	list = append(list, s.scriptGen...)
	neg := map[string]bool{}
	for _, r := range s.scriptExcGen {
		neg[r.Raw] = true
	}
	for _, suf := range hostSuffixes(host) {
		list = append(list, s.scriptHost[suf]...)
		for _, r := range s.scriptNegHost[suf] {
			neg[r.Raw] = true
		}
		for _, r := range s.scriptExcHost[suf] {
			neg[r.Raw] = true
		}
	}
	if len(list) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("(function(){try{\n")
	n := 0
	for _, r := range list {
		if n >= max {
			break
		}
		if neg[r.Raw] {
			continue
		}
		if scriptletUnsafe(host, r.Raw) {
			continue
		}
		js, ok := scriptletBody(r.Raw)
		if !ok {
			continue
		}
		b.WriteString("try{")
		b.WriteString(js)
		b.WriteString("}catch(e){}\n")
		n++
	}
	b.WriteString("}catch(e){}})();")
	if n == 0 {
		return ""
	}
	return b.String()
}

// scriptletUnsafe 过滤会破坏站点核心功能的 scriptlet。
// AdGuard Spyware 列表里的 bilibili.com##+js(set-constant, __MIRROR_REPORT__, {})
// 会把 B站播放器依赖的上报对象整体替换成空对象，播放器初始化时
// 拿不到 player 实例（控制台报 this.player.on is not a function），
// 表现为只有声音、没有画面。这里对 B站保留该对象，仅跳过这条注入。
func scriptletUnsafe(host, raw string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h != "bilibili.com" && !strings.HasSuffix(h, ".bilibili.com") {
		return false
	}
	args := splitArgs(raw)
	if len(args) < 2 {
		return false
	}
	name := strings.ToLower(strings.TrimSpace(args[0]))
	name = strings.TrimSuffix(name, ".js")
	if name != "set-constant" && name != "setconstant" {
		return false
	}
	path := strings.TrimSpace(args[1])
	return path == "__MIRROR_REPORT__" || strings.HasPrefix(path, "__MIRROR_REPORT__.")
}

func splitArgs(raw string) []string {
	var out []string
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '\\' && i+1 < len(raw) && raw[i+1] == ',' {
			b.WriteByte(',')
			i++
			continue
		}
		if c == ',' {
			out = append(out, strings.TrimSpace(b.String()))
			b.Reset()
			continue
		}
		b.WriteByte(c)
	}
	out = append(out, strings.TrimSpace(b.String()))
	return out
}

func jsValue(v string) string {
	switch strings.ToLower(v) {
	case "true":
		return "true"
	case "false":
		return "false"
	case "null":
		return "null"
	case "undefined":
		return "undefined"
	case "noopfunc", "noop":
		return "function(){}"
	case "nooppromiseresolve":
		return "function(){return Promise.resolve()}"
	case "emptyarr", "[]":
		return "[]"
	case "emptyobj", "{}":
		return "{}"
	case "emptydataurl":
		return strconv.Quote("data:,")
	}
	if len(v) >= 2 && (v[0] == '\'' || v[0] == '"') {
		return strconv.Quote(strings.Trim(v, `'"`))
	}
	if _, err := strconv.ParseFloat(v, 64); err == nil {
		return v
	}
	return strconv.Quote(v)
}

func jsPath(expr string) (string, string) {
	expr = strings.TrimSpace(expr)
	var parts []string
	for _, p := range strings.Split(expr, ".") {
		p = strings.TrimSpace(p)
		if p == "" || strings.ContainsAny(p, "\"'\\;") {
			return "window", ""
		}
		parts = append(parts, strconv.Quote(p))
	}
	if len(parts) == 0 {
		return "window", ""
	}
	last := parts[len(parts)-1]
	pre := "window"
	if len(parts) > 1 {
		pre = "window[" + strings.Join(parts[:len(parts)-1], "][") + "]"
	}
	return pre, last
}

func scriptletBody(raw string) (string, bool) {
	args := splitArgs(raw)
	if len(args) == 0 {
		return "", false
	}
	name := strings.ToLower(strings.TrimSpace(args[0]))
	name = strings.TrimSuffix(name, ".js")
	switch name {
	case "set-constant", "setconstant":
		if len(args) < 3 {
			return "", false
		}
		obj, key := jsPath(args[1])
		if key == "" {
			return "", false
		}
		return "(function(){var o=" + obj + ",k=" + key + ",v=" + jsValue(args[2]) +
			";try{Object.defineProperty(o,k,{configurable:true,get:function(){return v},set:function(nv){try{Object.defineProperty(o,k,{value:nv,writable:true,configurable:true})}catch(e){}}})}catch(e){try{o[k]=v}catch(e2){}}})();", true
	case "abort-on-property-read", "aopr", "abort-on-property-read.js":
		if len(args) < 2 {
			return "", false
		}
		obj, key := jsPath(args[1])
		if key == "" {
			return "", false
		}
		return "(function(){var o=" + obj + ",k=" + key +
			";try{Object.defineProperty(o,k,{configurable:false,get:function(){throw new ReferenceError('netsanitizer')},set:function(){}})}catch(e){}})();", true
	case "abort-on-property-write", "aopw":
		if len(args) < 2 {
			return "", false
		}
		obj, key := jsPath(args[1])
		if key == "" {
			return "", false
		}
		return "(function(){var o=" + obj + ",k=" + key +
			";try{Object.defineProperty(o,k,{configurable:false,get:function(){return undefined},set:function(){throw new ReferenceError('netsanitizer')}})}catch(e){}})();", true
	case "no-settimeout-if", "nosettimeout", "no-setTimeout-if.js":
		if len(args) < 2 {
			return "", false
		}
		pat := strconv.Quote(args[1])
		return "(function(){var n=window.setTimeout;window.setTimeout=function(f,d){try{var s=(typeof f==='function')?f.toString():String(f);if(s.indexOf(" + pat + ")>=0){return 0}}catch(e){}return n.apply(window,arguments)}})();", true
	case "no-setinterval-if", "nosetinterval":
		if len(args) < 2 {
			return "", false
		}
		pat := strconv.Quote(args[1])
		return "(function(){var n=window.setInterval;window.setInterval=function(f,d){try{var s=(typeof f==='function')?f.toString():String(f);if(s.indexOf(" + pat + ")>=0){return 0}}catch(e){}return n.apply(window,arguments)}})();", true
	case "prevent-fetch", "no-fetch-if":
		if len(args) < 2 || args[1] == "" {
			return "", false
		}
		var pat = args[1]
		return "(function(){var f=window.fetch;if(!f)return;window.fetch=function(u){try{var s=String((u&&u.url)||u);if(s.indexOf(" + strconv.Quote(pat) + ")>=0){return Promise.reject(new TypeError('netsanitizer'))}}catch(e){}return f.apply(window,arguments)}})();", true
	}
	return scriptletExtra(name, args)
}
