package semantic

import (
	"bytes"
	"math"
	"sort"
	"strings"

	"golang.org/x/net/html"
)

// 块级候选观测（shadow）：把页面上可能承载广告的容器块逐个做“词法 + 结构证据”
// 打分，统计如果按内容把命中块整段删掉，会涉及多少块、多少字节。
//
// 这里刻意不调用 JSON 对象的线性模型：那套特征的训练口径是 JSON 字段
// （ad_type / ad_info 等），套到 DOM 的 class/id 上分数恒在 0.02 以下，
// 没有判别力。块级判定用与 rules/domclean.go 同口径的词根表，
// 因此这里的候选数可以直接和 Go DOMClean 实际删除数对照。

// BlockScore 是单个块的观测结果。
type BlockScore struct {
	Tag        string   `json:"tag"`
	Path       string   `json:"path"`
	Class      string   `json:"class,omitempty"`
	ID         string   `json:"id,omitempty"`
	Bytes      int      `json:"bytes"`
	Text       string   `json:"text,omitempty"`
	Score      float64  `json:"score"`
	Reasons    []string `json:"reasons,omitempty"`
	WouldClean bool     `json:"would_clean"`
}

// BlockReport 是一页的块级观测汇总。
type BlockReport struct {
	Threshold float64      `json:"threshold"`
	Scanned   int          `json:"scanned"`
	Max       float64      `json:"max"`
	Above     int          `json:"above"`
	Bytes     int          `json:"bytes"`
	Top       []BlockScore `json:"top,omitempty"`
}

var blockTags = map[string]bool{
	"div": true, "section": true, "aside": true, "article": true,
	"li": true, "ul": true, "figure": true, "ins": true, "iframe": true,
	"table": true,
}

const (
	blockMaxScan   = 400
	blockTextLimit = 256
	// blockCleanScore 是“如果按内容删块会命中”的词法分阈值，
	// 与 domclean 里 strong+证据 的组合基本等价。
	blockCleanScore = 0.6
)

// ScoreBlocks 对页面容器块做词法评分并汇总；limit 是返回的 Top 数量。
// 只读、无副作用。
func (e *Engine) ScoreBlocks(host string, page []byte, limit int) BlockReport {
	rep := BlockReport{Threshold: blockCleanScore}
	if e == nil || len(page) == 0 || len(page) > maxHTMLPage {
		return rep
	}
	if !e.Enabled(host) {
		return rep
	}
	if limit <= 0 {
		limit = 5
	}
	doc, err := html.Parse(bytes.NewReader(page))
	if err != nil || doc == nil {
		return rep
	}
	all := make([]BlockScore, 0, 32)
	count := 0
	var walk func(n *html.Node, path string)
	walk = func(n *html.Node, path string) {
		if n == nil || count >= blockMaxScan {
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			if c.Type == html.ElementNode && blockTags[c.Data] {
				count++
				if cls, id := attrOf(c, "class"), attrOf(c, "id"); cls != "" || id != "" {
					bs := scoreBlock(c, path)
					if bs.Score > 0 {
						all = append(all, bs)
						if bs.Score > rep.Max {
							rep.Max = bs.Score
						}
						if bs.Score >= blockCleanScore {
							rep.Above++
							rep.Bytes += bs.Bytes
						}
					}
				}
				walk(c, joinPath(path, c))
				continue
			}
			walk(c, path)
		}
	}
	walk(doc, "")
	rep.Scanned = count
	sort.SliceStable(all, func(i, j int) bool { return all[i].Score > all[j].Score })
	if len(all) > limit {
		all = all[:limit]
	}
	rep.Top = all
	return rep
}

func attrOf(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return strings.TrimSpace(a.Val)
		}
	}
	return ""
}

func scoreBlock(n *html.Node, parentPath string) BlockScore {
	cls, id := attrOf(n, "class"), attrOf(n, "id")
	bs := BlockScore{
		Tag:   n.Data,
		Path:  joinPath(parentPath, n),
		Class: cls,
		ID:    id,
		Bytes: subtreeBytes(n, 64*1024),
		Text:  blockText(n),
	}
	score, reasons := lexScore(n, cls, id)
	bs.Score = math.Round(score*100) / 100
	bs.Reasons = reasons
	bs.WouldClean = score >= blockCleanScore
	return bs
}

// lexScore 与 rules/domclean.go 的口径保持一致：强词根命中即高基础分，
// 弱词根要结构证据；正文/导航/播放器等保护词或 role 会把分压低。
func lexScore(n *html.Node, cls, id string) (float64, []string) {
	var reasons []string
	score := 0.0
	strong, weak, hits := rootHits(cls, id)
	if strong > 0 {
		score += 0.55
		reasons = append(reasons, "strong="+strings.Join(hits, ","))
	}
	if weak > 0 {
		score += 0.25
		reasons = append(reasons, "weak")
	}
	if strong == 0 && weak == 0 {
		// 没有广告词根时不参与判定（贴合 domclean 的硬前提）。
		return 0, nil
	}
	if ev, why := structEvidence(n, cls, id); ev {
		score += 0.25
		reasons = append(reasons, why)
	}
	if hasContentToken(cls, id) {
		score -= 0.6
		reasons = append(reasons, "content-token")
	}
	if role := strings.ToLower(attrOf(n, "role")); role == "main" || role == "navigation" || role == "search" || role == "banner" {
		score -= 0.6
		reasons = append(reasons, "role="+role)
	}
	if strong == 0 && weak > 0 && !hasEvidence(n, cls, id) {
		// 弱词根无证据：不构成候选。
		return math.Round(score*100) / 100 * 0.4, reasons
	}
	if score < 0 {
		score = 0
	}
	if score > 1 {
		score = 1
	}
	return score, reasons
}

var lexStrongRoots = []string{
	"advert", "adsbygoogle", "adslot", "adunit", "adbox", "adwrap", "adzone",
	"adplace", "adholder", "adframe", "adlayer", "adlabel", "sponsor",
	"commercial", "dfp", "taboola", "outbrain", "prebid", "guanggao", "tuiguang",
}

var lexTokenStrong = map[string]bool{
	"ad": true, "ads": true, "adv": true, "advert": true, "adverts": true,
	"advertising": true, "advertisement": true, "advertorial": true,
	"sponsor": true, "sponsored": true, "adsbygoogle": true,
	"adslot": true, "adunit": true, "adbox": true, "adwrap": true, "adzone": true,
}

var lexWeakRoots = map[string]bool{
	"promo": true, "promos": true, "banner": true, "banners": true,
	"gg": true, "adx": true, "tj": true,
}

var lexContentTokens = map[string]bool{
	"content": true, "article": true, "main": true, "search": true, "result": true,
	"results": true, "comment": true, "comments": true, "player": true, "video": true,
	"post": true, "detail": true, "story": true, "header": true, "footer": true,
	"nav": true, "navigation": true, "menu": true, "toolbar": true, "sidebar": true,
	"cover": true, "gallery": true, "product": true, "price": true, "rating": true,
	"review": true, "author": true, "profile": true, "avatar": true, "thumbnail": true,
	"media": true, "image": true, "figure": true, "form": true, "input": true,
	"button": true, "modal": true, "dialog": true, "title": true, "heading": true,
	"description": true, "summary": true, "logo": true, "icon": true, "brand": true,
	"wenzhang": true, "zhengwen": true, "neirong": true, "xiangqing": true,
}

func blockTokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		switch r {
		case ' ', '-', '_', ':', '.', '/', '>':
			return true
		}
		return false
	})
}

func rootHits(cls, id string) (strong, weak int, hits []string) {
	seen := map[string]bool{}
	for _, tok := range blockTokens(id + " " + cls) {
		if tok == "" || seen[tok] {
			continue
		}
		seen[tok] = true
		if lexTokenStrong[tok] {
			strong++
			hits = append(hits, tok)
			continue
		}
		hit := false
		for _, root := range lexStrongRoots {
			if strings.Contains(tok, root) {
				strong++
				hits = append(hits, tok)
				hit = true
				break
			}
		}
		if hit {
			continue
		}
		if lexWeakRoots[tok] {
			weak++
		}
	}
	return strong, weak, hits
}

func hasContentToken(cls, id string) bool {
	for _, tok := range blockTokens(id + " " + cls) {
		if lexContentTokens[tok] {
			return true
		}
	}
	return false
}

func hasEvidence(n *html.Node, cls, id string) bool {
	for _, a := range n.Attr {
		k := strings.ToLower(a.Key)
		if strings.HasPrefix(k, "data-ad") || strings.HasPrefix(k, "data-google-query") ||
			strings.HasPrefix(k, "data-sponsored") || strings.HasPrefix(k, "data-promoted") {
			return true
		}
	}
	ev, _ := structEvidence(n, cls, id)
	return ev
}

// structEvidence 找块内（和自身属性上）的广告结构证据。
func structEvidence(n *html.Node, cls, id string) (bool, string) {
	for _, a := range n.Attr {
		k := strings.ToLower(a.Key)
		if strings.HasPrefix(k, "data-ad") || strings.HasPrefix(k, "data-google-query") ||
			strings.HasPrefix(k, "data-sponsored") || strings.HasPrefix(k, "data-promoted") {
			return true, "attr=" + k
		}
	}
	if strings.Contains(strings.ToLower(cls), "adsbygoogle") || strings.Contains(strings.ToLower(id), "adsbygoogle") {
		return true, "adsbygoogle"
	}
	// 子节点里的 iframe / ins.adsbygoogle / 广告文案。
	found := ""
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if found != "" || x == nil {
			return
		}
		if x.Type == html.ElementNode {
			switch x.Data {
			case "iframe", "ins", "amp-ad":
				found = x.Data
				return
			}
		}
		if x.Type == html.TextNode {
			s := x.Data
			for _, m := range []string{"广告", "赞助", "推广"} {
				if strings.Contains(s, m) {
					found = m
					return
				}
			}
		}
		for c := x.FirstChild; c != nil && found == ""; c = c.NextSibling {
			walk(c)
		}
	}
	for c := n.FirstChild; c != nil && found == ""; c = c.NextSibling {
		walk(c)
	}
	if found != "" {
		return true, "inner=" + found
	}
	return false, ""
}

func blockText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if x == nil || b.Len() >= blockTextLimit {
			return
		}
		if x.Type == html.TextNode {
			s := strings.TrimSpace(x.Data)
			if s != "" {
				b.WriteString(s)
				b.WriteByte(' ')
			}
			return
		}
		if x.Type == html.ElementNode && (x.Data == "script" || x.Data == "style") {
			return
		}
		for c := x.FirstChild; c != nil && b.Len() < blockTextLimit; c = c.NextSibling {
			walk(c)
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		walk(c)
	}
	s := strings.Join(strings.Fields(b.String()), " ")
	if len(s) > blockTextLimit {
		s = s[:blockTextLimit]
	}
	return s
}

// subtreeBytes 统计块自身序列化后的近似字节数（含标签），stops 为上限。
func subtreeBytes(n *html.Node, stop int) int {
	if stop <= 0 {
		stop = 64 * 1024
	}
	total := 0
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if x == nil || total >= stop {
			return
		}
		switch x.Type {
		case html.ElementNode:
			total += len(x.Data) + 2
			for _, a := range x.Attr {
				total += len(a.Key) + len(a.Val) + 4
			}
		case html.TextNode:
			total += len(x.Data)
		}
		for c := x.FirstChild; c != nil && total < stop; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return total
}

func joinPath(path string, n *html.Node) string {
	seg := n.Data
	if cls := attrOf(n, "class"); cls != "" {
		if f := strings.Fields(cls); len(f) > 0 {
			seg += "." + f[0]
		}
	}
	if id := attrOf(n, "id"); id != "" {
		seg += "#" + id
	}
	if path == "" {
		return seg
	}
	return path + ">" + seg
}
