// Package semantic 是 NetSanitizer 的第二个过滤引擎：内容层（响应体）语义过滤。
//
// 与第一个引擎（internal/rules 的 URL 规则 + 元素隐藏）互补：
//   - 规则引擎只能拦截「请求」，或给页面注入 CSS；
//   - 内容引擎读响应体，把接口里内嵌的广告对象从 JSON 里摘掉。
//
// 这类广告（B 站推荐流、信息流原生广告）在页面上没有独立 URL，
// CSS 隐藏只会留下空白占位，必须在数据层删除才能既不显示、也不占位。
package semantic

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"sync/atomic"
)

// Engine 持有站点白名单、内置判定规则与用户自定义规则。
type Engine struct {
	sites    map[string]bool
	all      bool // 白名单里写了 "*"，对所有主机生效
	excludes map[string]bool
	maxBody  int

	custom        []compiledRule
	customBySite  map[string][]compiledRule
	customAll     []compiledRule // site="*" 的规则
	customMarkers [][]byte
	customAlways  bool // 存在无 match 的规则，无法用字段预筛

	scorer  *Scorer
	sampler *SampleLogger

	// action 决定数组里命中广告的元素怎么处理：
	//   remove      —— 直接删除（默认，页面最干净）
	//   placeholder —— 换成空对象占位，保住列表长度，避免服务端按 index 渲染错位
	// collapse 控制“被剪空的广告容器”是否整块回收。
	action   string
	collapse bool
}

// negSampleEvery：不含广告的数组里按 1/N 抽样一条正常对象作为负样本。
// 留出集 P/R 需要真实的负样本，否则只有正样本，precision 无法计算。
const negSampleEvery = 16

var negSampleCounter atomic.Uint64

// 剪枝动作。
const (
	ActionRemove      = "remove"
	ActionPlaceholder = "placeholder"
)

// New 创建内容引擎，hosts 是允许做响应体过滤的域名后缀（如 bilibili.com）。
func New(hosts []string) *Engine {
	e := &Engine{
		sites:        map[string]bool{},
		excludes:     map[string]bool{},
		maxBody:      512 * 1024,
		customBySite: map[string][]compiledRule{},
		action:       ActionRemove,
		collapse:     true,
	}
	for _, h := range hosts {
		h = normalizeHost(h)
		if h == "" {
			continue
		}
		if h == "*" {
			e.all = true
			continue
		}
		e.sites[h] = true
	}
	return e
}

// SetExcludes 设置不参与内容层处理的域名后缀；即使白名单是 "*" 也优先排除。
func (e *Engine) SetExcludes(hosts []string) {
	if e == nil {
		return
	}
	e.excludes = map[string]bool{}
	for _, h := range hosts {
		h = normalizeHost(h)
		if h != "" {
			e.excludes[h] = true
		}
	}
}

// SetMaxBodyBytes 设置单个响应体处理上限；<=0 时恢复 512KB。
func (e *Engine) SetMaxBodyBytes(n int) {
	if e == nil {
		return
	}
	if n <= 0 {
		n = 512 * 1024
	}
	e.maxBody = n
}

// MaxBodyBytes 返回当前响应体上限。
func (e *Engine) MaxBodyBytes() int {
	if e == nil || e.maxBody <= 0 {
		return 512 * 1024
	}
	return e.maxBody
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimPrefix(h, "*.")
	h = strings.Trim(h, ".")
	return h
}

func excludedHost(excludes map[string]bool, host string) bool {
	if len(excludes) == 0 {
		return false
	}
	host = normalizeHost(host)
	for _, suf := range hostSuffixes(host) {
		if excludes[suf] {
			return true
		}
	}
	return false
}

// NewConfigured 创建带评分层的第二引擎。
// mode=shadow 只记录候选不改响应；mode=enforce 才会按阈值删除。
func NewConfigured(hosts []string, mode string, threshold float64, siteSpec, modelPath string, level ...string) (*Engine, error) {
	e := New(hosts)
	sc, err := NewScorer(mode, threshold, siteSpec, modelPath, level...)
	if err != nil {
		return nil, err
	}
	e.scorer = sc
	return e, nil
}

// SetScorer 供热加载时替换评分配置。
func (e *Engine) SetScorer(sc *Scorer) {
	if e != nil {
		e.scorer = sc
	}
}

// SetSiteModes 设置站点级 shadow/enforce 覆盖，格式 host=mode,host2=mode。
func (e *Engine) SetSiteModes(spec string) {
	if e != nil && e.scorer != nil {
		e.scorer.SetSiteModes(spec)
	}
}

// SetSampler 开启/关闭学习样本采集。采样器可为 nil。
func (e *Engine) SetSampler(s *SampleLogger) {
	if e != nil {
		e.sampler = s
	}
}

// ScoreMode 返回当前评分模式，供日志判断。
func (e *Engine) ScoreMode() string {
	if e == nil || e.scorer == nil {
		return ""
	}
	return e.scorer.Mode()
}

// ScoreLevel 返回当前启发过滤等级，供启动日志展示。
func (e *Engine) ScoreLevel() string {
	if e == nil || e.scorer == nil {
		return ""
	}
	return e.scorer.Level()
}

// ScoreThreshold 返回等级调整后的全局阈值。
func (e *Engine) ScoreThreshold() float64 {
	if e == nil || e.scorer == nil {
		return 0
	}
	return e.scorer.Threshold()
}

// SetPruneAction 设置数组命中元素的处理方式：remove / placeholder。
// 未知值按 remove 处理，保持旧行为。
func (e *Engine) SetPruneAction(a string) {
	if e == nil {
		return
	}
	switch strings.ToLower(strings.TrimSpace(a)) {
	case ActionPlaceholder:
		e.action = ActionPlaceholder
	default:
		e.action = ActionRemove
	}
}

// PruneAction 返回当前剪枝动作。
func (e *Engine) PruneAction() string {
	if e == nil || e.action == "" {
		return ActionRemove
	}
	return e.action
}

// SetCollapse 控制是否回收被剪空的广告容器。
func (e *Engine) SetCollapse(on bool) {
	if e != nil {
		e.collapse = on
	}
}

// Collapse 返回当前空容器回收开关。
func (e *Engine) Collapse() bool {
	if e == nil {
		return false
	}
	return e.collapse
}

// Stats 返回站点数、自定义规则数与是否全站生效，供概览页展示。
func (e *Engine) Stats() (sites int, custom int, all bool) {
	if e == nil {
		return 0, 0, false
	}
	return len(e.sites), len(e.custom), e.all
}

// Enabled 判断该主机是否启用内容过滤（按域名后缀匹配）。
func (e *Engine) Enabled(host string) bool {
	if e == nil {
		return false
	}
	if excludedHost(e.excludes, host) {
		return false
	}
	if e.all {
		return true
	}
	if len(e.sites) == 0 && len(e.custom) == 0 {
		return false
	}
	host = normalizeHost(host)
	for _, suf := range hostSuffixes(host) {
		if e.sites[suf] {
			return true
		}
	}
	return e.customEnabled(host)
}

// LoadCustom 载入用户规则；先完成编译校验，失败时保持原有规则不变。
func (e *Engine) LoadCustom(rules []CustomRule) error {
	if e == nil {
		return nil
	}
	cr, err := compileRules(rules)
	if err != nil {
		return err
	}
	e.custom = cr
	e.loadCustom(cr)
	return nil
}

// IsJSON 判断 content-type 是否值得解析。
func IsJSON(ctype string) bool {
	ctype = strings.ToLower(ctype)
	return strings.Contains(ctype, "application/json") ||
		strings.Contains(ctype, "text/json") ||
		strings.Contains(ctype, "+json")
}

// normalizeJSON 把常见的“伪 JSON”收敛成可解码的标准 JSON：
//   - UTF-8 BOM
//   - XSSI 前缀 )]}'
//   - JSONP 包装 callback({...});
//   - 末尾分号
//   - 非严格 JSON 里的 undefined / NaN（字符串内不动）
//
// 只在 content-type 已经确认是 JSON 时调用，避免把普通脚本当数据解析。
func normalizeJSON(body []byte) []byte {
	body = bytes.TrimPrefix(body, []byte{0xEF, 0xBB, 0xBF})
	body = bytes.TrimSpace(body)
	for _, p := range [][]byte{[]byte(")]}'"), []byte(")]}")} {
		if bytes.HasPrefix(body, p) {
			body = bytes.TrimSpace(body[len(p):])
			break
		}
	}
	// JSONP：callback({...}) / cb && cb({...})
	if len(body) > 0 && body[0] != '{' && body[0] != '[' {
		if i := bytes.IndexAny(body, "{["); i >= 0 {
			if end := scanJSONValue(body, i); end > i {
				body = body[i:end]
			}
		}
	}
	for len(body) > 0 && (body[len(body)-1] == ';' || isSpace(body[len(body)-1])) {
		body = body[:len(body)-1]
	}
	return sanitizeJSONLoose(body)
}

// sanitizeJSONLoose 把字符串外的 undefined / NaN 换成 null。
// 只做词边界判断，字符串与转义保持原样。
func sanitizeJSONLoose(b []byte) []byte {
	var out []byte
	inStr := false
	escaped := false
	for i := 0; i < len(b); {
		c := b[i]
		if inStr {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			i++
			continue
		}
		if c == '"' {
			inStr = true
			out = append(out, c)
			i++
			continue
		}
		if c == 'u' && bytes.HasPrefix(b[i:], []byte("undefined")) {
			out = append(out, "null"...)
			i += len("undefined")
			continue
		}
		if c == 'N' && bytes.HasPrefix(b[i:], []byte("NaN")) {
			out = append(out, "null"...)
			i += len("NaN")
			continue
		}
		out = append(out, c)
		i++
	}
	return out
}

// RewriteJSON 删除 JSON 里的原生广告对象，返回新字节与被删除的条目数。
// 兼容旧调用；需要影子日志时用 Rewrite。
func (e *Engine) RewriteJSON(host string, body []byte) ([]byte, int, bool) {
	r := e.Rewrite(host, body)
	return r.Body, r.Dropped, r.Changed
}

// Rewrite 是带评分的完整版本。影子模式下仍返回原响应，只把候选写进 Candidates。
func (e *Engine) Rewrite(host string, body []byte) Result {
	res := Result{Body: body, Engine: "go"}
	if e.scorer != nil {
		res.Threshold = e.scorer.ThresholdFor(host)
	}
	if !e.Enabled(host) || len(body) == 0 || len(body) > e.MaxBodyBytes() {
		switch {
		case !e.Enabled(host):
			res.Skip = "disabled"
		case len(body) == 0:
			res.Skip = "empty"
		default:
			res.Skip = "oversize"
		}
		return res
	}
	body = normalizeJSON(body)
	if len(body) == 0 {
		res.Skip = "empty"
		return res
	}
	// 大流量下 semantic_sites='*' 会碰到所有 JSON；先做一次廉价字节预筛，
	// 没有广告特征就直接跳过解码，避免无谓的解析/Marshal 开销。
	if !mayContainAd(body) && !e.mayContainCustom(body) {
		res.Skip = "prescreen"
		return res
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber() // 保留 id 等大整数的原始写法，避免变成科学计数字符串
	var doc interface{}
	if err := dec.Decode(&doc); err != nil {
		res.Skip = "decode"
		return res
	}

	budget := 0
	if e.sampler != nil {
		budget = e.sampler.MaxPerResponse()
	}
	scan := &scanStats{threshold: res.Threshold, rules: e.customRules(host)}
	if e.scorer != nil {
		scan.mode = e.scorer.ModeFor(host)
	}
	doc, count, cands := e.prune(doc, host, "$", &budget, scan)
	res.Candidates = cands
	res.Scanned = scan.objects
	res.MaxScore = scan.maxScore
	res.TopPath = scan.topPath
	res.TopReasons = scan.topReasons
	if count == 0 {
		return res
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return res
	}
	res.Body = out
	res.Dropped = count
	res.Changed = true
	return res
}

// scanStats 记录一次响应体的评分覆盖：扫描对象数、最高分和对应路径。
// 最高分即使没达到阈值也保留，用于解释“为什么 0 候选”。
type scanStats struct {
	objects    int
	maxScore   float64
	topPath    string
	topReasons []string
	threshold  float64
	mode       string
	rules      []compiledRule
}

// prune 递归清理；数组元素命中内置 / 自定义 / 评分特征时整条删除。
// 路径只用于日志，不参与匹配。budget 是整个响应共享的采样条数配额。
func (e *Engine) prune(v interface{}, host, path string, budget *int, scan *scanStats) (interface{}, int, []Candidate) {
	switch t := v.(type) {
	case map[string]interface{}:
		// 详情页/首屏常见 data.banner / result.promotion 这类“对象本身就是广告”
		// 的结构。数组分支有评分兜底，map 以前只能删字段，容易留下空壳。
		// 这里只在明确的广告容器路径上删除整块，并要求强信号。
		if e.collapse && path != "$" && mapAdSlotPath(path) && isStrongAdObject(t) {
			return nil, 1, nil
		}
		removed := 0
		var cands []Candidate
		for k, val := range t {
			if isAdKey(k) {
				delete(t, k)
				removed++
				continue
			}
			nv, n, c := e.prune(val, host, path+"."+k, budget, scan)
			removed += n
			cands = append(cands, c...)
			if nv == nil {
				delete(t, k)
				continue
			}
			t[k] = nv
		}
		_, customRemove, _ := e.customActionsRules(scan.rules, t)
		for _, k := range customRemove {
			if _, ok := t[k]; ok {
				delete(t, k)
				removed++
			}
		}
		// 剪空的广告容器整块回收：像 {"banner": {...}} 被删光后会留下
		// 空对象，前端常会渲染成一块空白，看起来就像“过滤坏了”。
		if e.collapse && removed > 0 {
			for k, val := range t {
				if softAdKey(k) && emptyContainer(val) {
					delete(t, k)
					removed++
				}
			}
		}
		return t, removed, cands

	case []interface{}:
		out := t[:0]
		removed := 0
		var cands []Candidate
		var negatives []negativeItem
		hasCandidate := false
		for i, item := range t {
			childPath := path + "[" + itoa(i) + "]"
			drop := false
			strong := false
			score := 0.0
			var reasons []string
			if m, ok := item.(map[string]interface{}); ok {
				customDrop, _, _ := e.customActionsRules(scan.rules, m)
				strong = customDrop || isAdItem(m)
				if strong {
					drop = true
				}
				if e.scorer != nil {
					score, reasons = e.scorer.ScoreObject(m, host, childPath)
					scan.objects++
					if score > scan.maxScore {
						scan.maxScore = score
						scan.topPath = childPath
						scan.topReasons = append([]string(nil), reasons...)
					}
					threshold := scan.threshold
					if score >= threshold {
						hasCandidate = true
						if scan.mode == ScoreEnforce {
							drop = true
							cands = append(cands, Candidate{
								Path: childPath, Score: score, Reasons: reasons, Action: "drop",
							})
						} else {
							cands = append(cands, Candidate{
								Path: childPath, Score: score, Reasons: reasons, Action: "shadow",
							})
						}
						if !strong {
							e.logSample(host, childPath, -1, score, "candidate", m, budget)
						}
					}
				}
				if strong {
					hasCandidate = true
					e.logSample(host, childPath, 1, score, "strong", m, budget)
				}
				if !drop && e.scorer != nil {
					negatives = append(negatives, negativeItem{m: m, path: childPath, score: score})
				}
			}
			if drop {
				removed++
				if e.PruneAction() == ActionPlaceholder {
					// 占位模式：留一个空对象占住原来的下标。
					// 空对象没有字段，前端渲染器通常直接跳过，不会画出空白卡片。
					out = append(out, map[string]interface{}{})
				}
				continue
			}
			nv, n, c := e.prune(item, host, childPath, budget, scan)
			if nv == nil {
				removed++
				continue
			}
			out = append(out, nv)
			removed += n
			cands = append(cands, c...)
		}
		// 同一数组里出现了广告候选时，抽一个分数最高的正常对象作为难负样本。
		// 正常数组不采样，避免把普通列表刷进学习日志。
		if !hasCandidate && e.scorer != nil && len(negatives) > 0 &&
			negSampleCounter.Add(1)%negSampleEvery == 0 {
			// 完全正常的数组也抽样：否则留出集只有正样本，算不出误杀率。
			best := negatives[0]
			for _, n := range negatives[1:] {
				if n.score > best.score {
					best = n
				}
			}
			e.logSample(host, best.path, 0, best.score, "negative", best.m, budget)
		}
		if hasCandidate && e.scorer != nil && len(negatives) > 0 {
			best := negatives[0]
			for _, n := range negatives[1:] {
				if n.score > best.score {
					best = n
				}
			}
			if best.score < scan.threshold {
				e.logSample(host, best.path, 0, best.score, "negative", best.m, budget)
			}
		}
		for i := len(out); i < len(t); i++ {
			t[i] = nil // 释放被删除对象，避免原数组尾部继续持有整棵子树。
		}
		return out, removed, cands

	default:
		return v, 0, nil
	}
}

type negativeItem struct {
	m     map[string]interface{}
	path  string
	score float64
}

func (e *Engine) logSample(host, path string, label int, score float64, source string, m map[string]interface{}, budget *int) {
	if e == nil || e.sampler == nil || budget == nil || *budget <= 0 || e.scorer == nil || m == nil {
		return
	}
	feats := e.scorer.FeatureNames(m, host, path)
	if len(feats) == 0 {
		return
	}
	e.sampler.Log(Sample{
		Host:     host,
		Path:     path,
		Label:    label,
		Score:    score,
		Source:   source,
		Features: feats,
	})
	*budget--
}

// adMarkers 是预筛用的强特征字节串；宁可多解析少量，也不能让广告特征被静默跳过。
var adMarkers = [][]byte{
	[]byte(`"is_ad"`), []byte(`"isAd"`), []byte(`"is_ad_loc"`),
	[]byte(`"ad_info"`), []byte(`"ad_callback"`), []byte(`"ad_extra"`),
	[]byte(`"ad_list"`), []byte(`"adList"`), []byte(`"ads":`), []byte(`"adPlacements"`),
	[]byte(`"playerAds"`), []byte(`"is_sponsored"`), []byte(`"isSponsored"`),
	[]byte(`"sponsored"`), []byte(`"is_promoted"`), []byte(`"ad_type"`), []byte(`"adType"`),
	[]byte(`"ad_slots"`), []byte(`"adSlot"`), []byte(`"commercial_info"`),
	[]byte(`"ad_id"`), []byte(`"creative_id"`), []byte(`"impression_id"`),
	[]byte(`"click_url"`), []byte(`"clickid"`), []byte(`"sponsor"`),
	// B 站首页/推荐流：card_type/card_goto 的 cm_*/ad_* 以及 cm_mark 非零
	// 都表示商业推广；普通视频卡是 small_cover_v2 / av，不会被这些前缀命中。
	[]byte(`"card_type":"cm`), []byte(`"card_type":"ad`),
	[]byte(`"cardType":"cm`), []byte(`"cardType":"ad`),
	[]byte(`"card_goto":"cm`), []byte(`"card_goto":"ad`),
	[]byte(`"cardGoto":"cm`), []byte(`"cardGoto":"ad`),
	[]byte(`"cm_mark":`), []byte(`"cmMark":`),
	// B 站部分商业推广不带 card_type/cm_mark，只在落地链接或
	// business_info 里留信号；预筛必须放行，否则解码前就被跳过。
	[]byte(`cm.bilibili.com`), []byte(`track_id=pbaes`), []byte(`"business_info":{`), []byte(`"business_info": {`),
	[]byte(`"contract_id"`), []byte(`creative_id=`),
	[]byte(`"track_id":"pbaes`), []byte(`"ad_tag_style"`), []byte(`"panel_type_text"`),
	[]byte(`"type":"ad"`), []byte(`"ad_banner"`),
	// 通用广告键（与 Rust `is_ad_key` / `may_contain_ad` 同一口径）：
	// 大量站点用 advert/advertisement/advertising/sponsor/nativeAds 命名，
	// 旧预筛不认这些字段，整包 JSON 在解码前就被判成"没有广告"。
	[]byte(`"advert"`), []byte(`"adverts"`), []byte(`"advertisement"`),
	[]byte(`"advertisements"`), []byte(`"advertising"`),
	[]byte(`"sponsors"`), []byte(`"sponsored_list"`), []byte(`"sponsoredList"`),
	[]byte(`"native_ads"`), []byte(`"nativeAds"`), []byte(`"adsList"`),
	[]byte(`"ad_source"`), []byte(`"adserver"`),
}

func mayContainAd(body []byte) bool {
	for _, m := range adMarkers {
		if bytes.Contains(body, m) {
			return true
		}
	}
	return false
}

func isAdKey(k string) bool {
	switch k {
	case "ad_info", "ad_callback", "ad_extra", "ad_list", "adList", "ads",
		"ad_slots", "ad_slot", "adPlacements", "playerAds", "sponsored_ads",
		"commercial_info",
		// 通用广告键：字段名本身就表明这是投放容器，直接整键删除。
		"advert", "adverts", "advertisement", "advertisements", "advertising",
		"sponsor", "sponsors", "sponsored_list", "sponsoredList",
		"native_ads", "nativeAds", "adsList":
		return true
	}
	if strings.HasPrefix(k, "ad_") && len(k) > 3 {
		return true
	}
	return false
}

func nonEmpty(v interface{}) bool {
	switch t := v.(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(t) != ""
	case bool:
		return t
	case float64:
		return t != 0
	case json.Number:
		return t.String() != "0" && t.String() != ""
	case map[string]interface{}:
		return len(t) > 0
	case []interface{}:
		return len(t) > 0
	}
	return true
}

// softAdKey 判断一个键名是否“广告味”：按 _ - . 与驼峰切词后看词元。
// 只用于回收已经被剪空的容器，不参与删除有内容的字段，误伤面很小。
func softAdKey(k string) bool {
	for _, tok := range keyTokens(k) {
		switch tok {
		case "ad", "ads", "adv", "advert", "adverts", "advertisement",
			"promo", "promotion", "promoted", "sponsor", "sponsored",
			"banner", "banners", "commercial", "adslot", "adx":
			return true
		}
	}
	return false
}

// emptyContainer 判断值是否是被剪空的对象/数组（nil 也算空）。
func emptyContainer(v interface{}) bool {
	switch t := v.(type) {
	case nil:
		return true
	case map[string]interface{}:
		return len(t) == 0
	case []interface{}:
		return len(t) == 0
	}
	return false
}

func mapAdSlotPath(path string) bool {
	last := path
	if i := strings.LastIndexAny(last, ".["); i >= 0 {
		last = last[i+1:]
	}
	last = strings.Trim(last, "[]0123456789")
	switch strings.ToLower(last) {
	case "data", "result", "results", "items", "list", "lists", "cards",
		"feed", "feeds", "recommend", "recommendation", "modules", "sections",
		"banners", "banner", "ads", "adverts", "promotions", "promotion",
		"floors", "tabs", "content":
		return true
	}
	return false
}

// isStrongAdObject 只认不会误伤正常业务对象的强广告信号。
// 单纯 ad_type 非空（很多播放器配置也有）不在这里算强信号。
func isStrongAdObject(m map[string]interface{}) bool {
	if g, ok := m["goto"].(string); ok {
		switch strings.ToLower(g) {
		case "ad", "cm", "ad_goods", "ads", "promotion", "promoted":
			return true
		}
	}
	for _, k := range []string{"card_type", "cardType", "card_goto", "cardGoto"} {
		if s, ok := m[k].(string); ok && isAdCardValue(s) {
			return true
		}
	}
	if cmMark(m["cm_mark"]) || cmMark(m["cmMark"]) {
		return true
	}
	if hasAdURLSignal(m) || businessInfoAd(m) || biliPromoSignals(m) {
		return true
	}
	for _, k := range []string{"is_ad", "isAd", "is_ad_loc", "is_sponsored",
		"isSponsored", "is_promoted", "isPromoted", "advertisement", "native_ad", "nativeAd"} {
		if v, ok := m[k]; ok && truthy(v) {
			return true
		}
	}
	for _, k := range []string{"ad_info", "ad_extra", "commercial_info"} {
		if v, ok := m[k]; ok && nonEmpty(v) {
			for _, idk := range []string{"ad_id", "adId", "creative_id", "creativeId", "cm_mark", "ad_url", "adUrl"} {
				if vv, ok := m[idk]; ok && nonEmpty(vv) {
					return true
				}
			}
			// ad_info 自身是带 id/type 的对象时也算强信号。
			if inner, ok := v.(map[string]interface{}); ok && len(inner) > 0 {
				return true
			}
		}
	}
	return false
}

// hasAdURLSignal 认落地链接里的广告追踪参数。B 站部分信息流广告
// 不带 card_type/cm_mark，只靠 cm.bilibili.com 或 track_id=pbaes 区分。
func hasAdURLSignal(m map[string]interface{}) bool {
	for _, k := range []string{
		"uri", "url", "link", "jump_url", "jumpUrl", "ad_url", "adUrl",
		"goto_url", "gotoUrl", "landing_url", "landingUrl",
	} {
		if s, ok := m[k].(string); ok && hasBiliAdURL(s) {
			return true
		}
	}
	return false
}

func hasBiliAdURL(s string) bool {
	low := strings.ToLower(s)
	for _, m := range []string{
		"cm.bilibili.com", "track_id=pbaes", "creative_id=", "cm_mark=",
		"doubleclick.net", "googlesyndication.com", "googleadservices.com",
	} {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

// businessInfoAd 识别 B 站商业推广的 business_info。股票卡也带
// business_info，但 is_stock=1，必须排除。
func businessInfoAd(m map[string]interface{}) bool {
	if truthy(m["is_stock"]) || truthy(m["isStock"]) {
		return false
	}
	v, ok := m["business_info"]
	if !ok || !nonEmpty(v) {
		return false
	}
	if inner, ok := v.(map[string]interface{}); ok && len(inner) > 0 {
		for _, k := range []string{"contract_id", "contractId", "res_id", "resId", "ad_id", "adId", "business_type", "businessType"} {
			if vv, ok := inner[k]; ok && nonEmpty(vv) {
				return true
			}
		}
	}
	return false
}

// biliPromoSignals 覆盖 B 站登录态信息流广告的字段组合：
// track_id=pbaes.*、ad_tag_style、feedback_panel.panel_type_text=广告，
// 以及 business_info.archive（推广稿件的视频信息挂在这里）。
func biliPromoSignals(m map[string]interface{}) bool {
	if s, ok := m["track_id"].(string); ok && strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), "pbaes") {
		return true
	}
	if v, ok := m["ad_tag_style"]; ok && nonEmpty(v) {
		return true
	}
	if fp, ok := m["feedback_panel"].(map[string]interface{}); ok {
		if s, ok := fp["panel_type_text"].(string); ok && strings.Contains(s, "广告") {
			return true
		}
	}
	if v, ok := m["business_info"].(map[string]interface{}); ok && len(v) > 0 {
		if _, ok := v["archive"]; ok {
			return true
		}
	}
	return false
}

func isAdItem(m map[string]interface{}) bool {
	// B 站首页顶部 banner_item 里的广告项是 {"type":"ad","ad_banner":{...}}，
	// 外层 banner 卡本身是正常内容，只能按元素级信号删除。
	if s, ok := m["type"].(string); ok && strings.EqualFold(strings.TrimSpace(s), "ad") {
		return true
	}
	if _, ok := m["ad_banner"]; ok {
		return true
	}
	if g, ok := m["goto"].(string); ok {
		g = strings.ToLower(g)
		switch g {
		case "ad", "cm", "ad_goods", "ads", "promotion", "promoted":
			return true
		}
	}
	// B 站首页推荐流的广告卡靠 card_type/card_goto 的 cm_*/ad_* 前缀
	// 或 cm_mark 非零标记；普通视频卡是 small_cover_v2 / av，不会被命中。
	for _, k := range []string{"card_type", "cardType", "card_goto", "cardGoto"} {
		if s, ok := m[k].(string); ok && isAdCardValue(s) {
			return true
		}
	}
	if cmMark(m["cm_mark"]) || cmMark(m["cmMark"]) {
		return true
	}
	if hasAdURLSignal(m) || businessInfoAd(m) || biliPromoSignals(m) {
		return true
	}
	for _, k := range []string{"is_ad", "isAd", "is_ad_loc", "is_sponsored", "isSponsored",
		"sponsored", "is_promoted", "isPromoted", "ad", "isAdvert", "is_advert", "is_commercial",
		"isCommercial", "advertisement", "native_ad", "nativeAd"} {
		if v, ok := m[k]; ok && truthy(v) {
			return true
		}
	}
	// 有些接口用 ad_type / adType 非空表示原生广告
	for _, k := range []string{"ad_type", "adType", "creative_type"} {
		if v, ok := m[k]; ok && nonEmpty(v) {
			return true
		}
	}
	// 通用投放位特征（与 Rust `is_ad_item` 同一口径）：带 ad_source/adserver
	// 且带曝光或素材 id 的对象，普通业务对象不会同时具备这几项。
	hasSource := false
	if v, ok := m["ad_source"]; ok && nonEmpty(v) {
		hasSource = true
	}
	if v, ok := m["adserver"]; ok && nonEmpty(v) {
		hasSource = true
	}
	if hasSource {
		for _, k := range []string{"impression_id", "impressionId", "creative_id", "creativeId", "ad_slot_id"} {
			if v, ok := m[k]; ok && nonEmpty(v) {
				return true
			}
		}
	}
	// 注意：business_info 单独出现不算广告——B 站股票卡片（is_stock）也带 business_info，
	// 只看它会把行情卡误删。真正的广告条目一定同时有 goto=ad / is_ad 标记。
	for _, k := range []string{"ad_info", "ad_callback", "ad_extra", "commercial_info"} {
		if v, ok := m[k]; ok && nonEmpty(v) {
			return true
		}
	}
	return false
}

// isAdCardValue 判断 B 站 card_type/card_goto 是否是商业推广枚举。
// 只接受精确的 ad/cm 或 ad_/cm_ 前缀，避免把 article、avatar 等普通值误判。
func isAdCardValue(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return s == "ad" || s == "cm" || strings.HasPrefix(s, "ad_") || strings.HasPrefix(s, "cm_")
}

// cmMark 兼容 cm_mark 为数字、字符串或 json.Number 的写法，值大于 0 才算广告。
func cmMark(v interface{}) bool {
	switch t := v.(type) {
	case json.Number:
		f, err := t.Float64()
		return err == nil && f > 0
	case float64:
		return t > 0
	case int:
		return t > 0
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		return err == nil && f > 0
	}
	return false
}

// truthy 兼容 bool / 数字 / "1" / "true" 这几种广告标记写法。
func truthy(v interface{}) bool {
	switch t := v.(type) {
	case bool:
		return t
	case json.Number:
		s := t.String()
		return s != "0" && s != "" && s != "false"
	case float64:
		return t != 0
	case string:
		str := strings.ToLower(strings.TrimSpace(t))
		return str == "1" || str == "true" || str == "yes"
	}
	return false
}
