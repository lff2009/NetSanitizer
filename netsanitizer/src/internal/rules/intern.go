package rules

// internStrings 压缩快照解码后的字符串重复。
//
// gob 解码不会复用相同字符串：256k 条规则里反复出现的域名、后缀、路径前缀
// 每个都会单独分配一份。实测一套快照加载后常驻从 356MB 涨到 580MB，
// 4 实例热重载时峰值会顶到 4GB 内存上限。这里在加载完成后做一次池化，
// 把重复字符串指向同一份，随后由调用方 GC 回收多余副本。
func internStrings(s *Set) {
	pool := make(map[string]string, 1<<19)
	in := func(p *string) {
		v := *p
		if v == "" {
			return
		}
		if keep, ok := pool[v]; ok {
			*p = keep
			return
		}
		pool[v] = v
	}
	ins := func(list []string) {
		for i := range list {
			in(&list[i])
		}
	}
	internNet := func(r *NetRule) {
		in(&r.Src)
		in(&r.Host)
		in(&r.PathSub)
		in(&r.Sub)
		in(&r.SubLow)
		in(&r.Redirect)
		in(&r.CSP)
		in(&r.Permissions)
		ins(r.Methods)
		ins(r.MethodsNeg)
		ins(r.DomainsPos)
		ins(r.DomainsNeg)
		ins(r.RemoveParams)
		ins(r.RemoveCookies)
		ins(r.RemoveRespHdr)
		ins(r.ToPos)
		ins(r.ToNeg)
		ins(r.SetCookieNames)
		ins(r.DenyAllow)
		if r.Replace != nil {
			in(&r.Replace.Src)
			in(&r.Replace.Repl)
		}
		if r.URLTransform != nil {
			in(&r.URLTransform.Src)
			in(&r.URLTransform.Repl)
		}
	}
	for _, list := range s.netHost {
		for _, r := range list {
			internNet(r)
		}
	}
	for _, r := range s.netGen {
		internNet(r)
	}

	internCSS := func(list []cssRule) {
		for i := range list {
			in(&list[i].Sel)
			ins(list[i].Pos)
			ins(list[i].Neg)
		}
	}
	internCSS(s.cssGen)
	internCSS(s.cssExcGen)
	for _, list := range s.cssHost {
		internCSS(list)
	}
	for _, list := range s.cssExcHost {
		internCSS(list)
	}

	for i := range s.scriptGen {
		in(&s.scriptGen[i].Raw)
	}
	for _, list := range s.scriptHost {
		for i := range list {
			in(&list[i].Raw)
		}
	}
	ins(s.cssRawGen)
	ins(s.rawScriptGen)
	for _, list := range s.cssRawHost {
		ins(list)
	}
	for _, list := range s.rawScriptHost {
		ins(list)
	}
}
