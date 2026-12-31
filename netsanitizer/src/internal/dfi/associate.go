package dfi

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/flow"
)

// twoLevelSuffix 只收录与本站流量相关的常见国别两级后缀。用途是粗略估算
// 注册域（eTLD+1），宁可把 a.example.com.cn 与 b.example.com.cn 判为同站，
// 也不要把它们当成两个站点互相关联。
var twoLevelSuffix = map[string]bool{
	"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true, "ac.cn": true,
	"com.hk": true, "com.tw": true, "com.sg": true, "com.my": true, "com.jp": true,
	"co.jp": true, "ne.jp": true, "co.uk": true, "org.uk": true, "co.kr": true,
	"com.au": true, "com.br": true, "com.ru": true, "com.tr": true,
}

// registrableDomain 返回近似的 eTLD+1，用于第一方判断。
func registrableDomain(host string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return ""
	}
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if twoLevelSuffix[last2] && len(parts) >= 3 {
		return parts[len(parts)-3] + "." + last2
	}
	return last2
}

// 视频广告流关联：不判断单条流的类别，而是在一个短窗口内把同一
// 客户端、同一端口/协议的流放在一起，找“体量差明显、短时
// 突发下载、存在播放间隙”的候选，并与同组的大流量流做关联打分。
//
// r38 起分组不再要求同服务端 IP：同一客户端 60 秒内跨 CDN IP 的
// 广告/内容流也能进入同一组。跨 IP 候选默认只输出、不参与拦截，
// 需要显式开启 dfi_assoc_cross_ip 才允许进入 block 判断。
const (
	defaultAssocWindow   = 60 * time.Second
	defaultAssocMaxFlows = 2000
	maxAssocMembers      = 8
)

// AssocMember 是关联组内的一条流。DownBPS 用下行字节/持续秒计算，
// 便于把“同样 64KB，2 秒下完”和“同样 64KB，拖 20 秒”区分开。
type AssocMember struct {
	ID         string  `json:"id"`
	Role       string  `json:"role"` // content / candidate / other
	Host       string  `json:"host,omitempty"`
	Server     string  `json:"server,omitempty"`
	Bytes      uint64  `json:"bytes"`
	DownBytes  uint64  `json:"down_bytes"`
	DurationMS int64   `json:"duration_ms"`
	DownBPS    float64 `json:"down_bytes_per_sec"`
	MaxGapMS   int64   `json:"max_gap_ms"`
	Score      int     `json:"score,omitempty"`
}

// Association 是一组流之间的关联结论。Score 是关联分，不是单流分类分。
type Association struct {
	ID             string        `json:"id"`
	Client         string        `json:"client"`
	Server         string        `json:"server"`
	ServerPort     uint16        `json:"server_port"`
	Proto          string        `json:"proto"`
	Scope          string        `json:"scope,omitempty"` // same-ip / cross-ip
	CandidateID    string        `json:"candidate_id"`
	CandidateHost  string        `json:"candidate_host,omitempty"`
	ContentID      string        `json:"content_id"`
	ContentHost    string        `json:"content_host,omitempty"`
	ContentServer  string        `json:"content_server,omitempty"`
	CandidateBytes uint64        `json:"candidate_bytes"`
	ContentBytes   uint64        `json:"content_bytes"`
	VolumeRatio    float64       `json:"volume_ratio"`
	BurstRatio     float64       `json:"burst_ratio"`
	GapMS          int64         `json:"gap_ms"`
	Score          int           `json:"score"`
	Confidence     int           `json:"confidence"`
	Reasons        []string      `json:"reasons,omitempty"`
	Members        []AssocMember `json:"members,omitempty"`
	FirstSeen      time.Time     `json:"first_seen"`
	LastSeen       time.Time     `json:"last_seen"`
}

type assocFlow struct {
	rec     flow.Record
	host    string
	blocked bool
	seen    time.Time
}

// Associator 是 DFI 进程内单写者的短窗口流表；不需要额外锁。
type Associator struct {
	window time.Duration
	max    int
	flows  map[string]*assocFlow
}

func NewAssociator(window time.Duration, max int) *Associator {
	if window <= 0 {
		window = defaultAssocWindow
	}
	if max <= 0 {
		max = defaultAssocMaxFlows
	}
	return &Associator{
		window: window,
		max:    max,
		flows:  make(map[string]*assocFlow),
	}
}

// Observe 更新一条流。active 快照会反复送来同一条流，按 ID 覆盖；
// closed.jsonl 里的短流也要送进来，否则广告流可能在两次 latest 之间消失。
func (a *Associator) Observe(rec flow.Record, host string, blocked bool, now time.Time) {
	if a == nil || rec.ID == "" || rec.Client == "" || rec.Server == "" {
		return
	}
	if rec.ServerPort != 443 || (rec.Proto != "tcp" && rec.Proto != "udp") {
		return
	}
	if rec.Bytes < 2048 || rec.DownBytes < 1024 || rec.Packets < 3 {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	old := a.flows[rec.ID]
	if old != nil && old.rec.LastSeen.After(rec.LastSeen) && old.rec.Bytes >= rec.Bytes {
		return
	}
	a.flows[rec.ID] = &assocFlow{rec: rec, host: host, blocked: blocked, seen: now}
	if len(a.flows) > a.max {
		a.trim(now)
	}
}

func (a *Associator) Len() int {
	if a == nil {
		return 0
	}
	return len(a.flows)
}

func (a *Associator) trim(now time.Time) {
	cutoff := now.Add(-a.window)
	for id, f := range a.flows {
		if f.rec.LastSeen.Before(cutoff) || f.seen.Before(cutoff) {
			delete(a.flows, id)
		}
	}
	if len(a.flows) <= a.max {
		return
	}
	// 仍超限时只保留最近 seen 的流；关联窗口通常远小于 max，很少走到这里。
	items := make([]*assocFlow, 0, len(a.flows))
	for _, f := range a.flows {
		items = append(items, f)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].seen.After(items[j].seen) })
	for i := a.max; i < len(items); i++ {
		delete(a.flows, items[i].rec.ID)
	}
}

// Snapshot 返回当前窗口内的关联候选。一个组只输出得分最高的候选，
// 避免同一段内容旁边多个普通视频分片被重复列出。
func (a *Associator) Snapshot(now time.Time) []Association {
	if a == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	a.trim(now)

	groups := make(map[string][]*assocFlow)
	for _, f := range a.flows {
		if !assocVideoShape(f.rec, false) {
			continue
		}
		// 不把服务端 IP 放进分组键：同一客户端 + 443 + 协议即可跨 CDN 聚合。
		// 组内仍用体量、突发、时间重叠与前后位置做严格筛选。
		k := fmt.Sprintf("%s|%d|%s", f.rec.Client, f.rec.ServerPort, f.rec.Proto)
		groups[k] = append(groups[k], f)
	}

	out := make([]Association, 0, len(groups))
	for k, list := range groups {
		if len(list) < 2 {
			continue
		}
		contents := dominantFlows(list, 8)
		best := Association{}
		var bestContent, bestCand *assocFlow
		for _, cand := range list {
			if cand.blocked || !assocVideoShape(cand.rec, false) {
				continue
			}
			for _, content := range contents {
				if cand == content || cand.rec.DownBytes >= content.rec.DownBytes*8/10 {
					continue
				}
				assoc, ok := scoreAssociation(k, content, cand)
				if ok && assoc.Score > best.Score {
					best = assoc
					bestContent, bestCand = content, cand
				}
			}
		}
		if best.Score >= 55 && bestContent != nil && bestCand != nil {
			best.Members = assocMembers(list, bestContent, bestCand)
			best.FirstSeen, best.LastSeen = groupSpan([]*assocFlow{bestContent, bestCand})
			out = append(out, best)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].CandidateBytes > out[j].CandidateBytes
	})
	return out
}

// dominantFlows 返回最多 limit 条主内容候选。多视频并发时逐条求最佳关联，
// 不再把候选强制绑定到客户端窗口内体量最大的那一个播放会话。
func dominantFlows(list []*assocFlow, limit int) []*assocFlow {
	out := make([]*assocFlow, 0, len(list))
	for _, f := range list {
		if assocVideoShape(f.rec, true) {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].rec.DownBytes != out[j].rec.DownBytes {
			return out[i].rec.DownBytes > out[j].rec.DownBytes
		}
		return out[i].rec.DurationMS > out[j].rec.DurationMS
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func assocVideoShape(r flow.Record, dominant bool) bool {
	if r.ServerPort != 443 || (r.Proto != "tcp" && r.Proto != "udp") {
		return false
	}
	if r.DownBytes < 4096 || r.DurationMS < 300 || r.Packets < 3 {
		return false
	}
	if r.Bytes == 0 || float64(r.DownBytes)/float64(r.Bytes) < 0.72 {
		return false
	}
	avgDown := float64(r.DownBytes) / math.Max(1, float64(r.DownPackets))
	if avgDown < 450 {
		return false
	}
	if dominant {
		// 主内容流必须"够大且持续"：页面加载/接口响应虽然体量大，但通常
		// 几百毫秒就结束，把它当成"视频内容"会把同页子资源误判成前贴片。
		if r.DownBytes < 128*1024 || r.DurationMS < 3000 {
			return false
		}
	}
	return true
}

func scoreAssociation(group string, content, cand *assocFlow) (Association, bool) {
	// 第一方护栏：候选与主内容属于同一注册域（含子域）时，这只是站点自己的
	// 子资源（js/css/图片/接口），不可能是前贴片广告。没有这道判断时，
	// 论坛/门户页面的同站小流会被稳定识别成"前贴片"，是主要误报来源。
	// host 缺失（无 SNI 的流）不做第一方判断，交给下游按 host 为空丢弃。
	// host 缺失时无法判断第一方/第三方关系：主内容没有 SNI（IP 直连或抓不到
	// ClientHello）时，只能看到"一大一小两条流"，这种证据不足以认定前贴片，
	// 否则自建 CDN/QUIC 场景会稳定误报。
	if content.host == "" {
		return Association{}, false
	}
	if cand.host != "" && registrableDomain(cand.host) == registrableDomain(content.host) {
		return Association{}, false
	}
	// 候选体量下限：真实前贴片即使低码率也在数十 KB 以上；几 KB 却持续几十秒
	// 的流是长轮询/心跳（WebSocket、埋点上报），形状上永远"体量差很大"，
	// 会被稳定误判成前贴片。超过 5 分钟的"候选"同理不是广告。
	if cand.rec.DownBytes < 32*1024 || cand.rec.DurationMS > 5*60*1000 {
		return Association{}, false
	}
	volume := float64(cand.rec.DownBytes) / math.Max(1, float64(content.rec.DownBytes))
	cbps := downBPS(cand.rec)
	dbps := downBPS(content.rec)
	burst := 0.0
	if dbps > 0 {
		burst = cbps / dbps
	}
	gap := cand.rec.MaxGapMS
	slow := slowGapRatio(cand.rec)
	scope := "same-ip"
	if cand.rec.Server != content.rec.Server {
		scope = "cross-ip"
		// 跨 IP 组更大，必须要求内容与候选在时间上真正相邻或重叠，
		// 否则同客户端 60 秒内两个无关播放会被拼在一起。
		if overlapScore(content.rec, cand.rec) == 0 {
			return Association{}, false
		}
	}

	volScore := 30 * clamp01((0.75-volume)/0.65)
	burstScore := 25 * clamp01((burst-1)/2.5)
	gapScore := 20 * math.Max(clamp01(float64(gap)/3000), clamp01(slow*1.5))
	timeScore := overlapScore(content.rec, cand.rec)
	shapeScore := 5.0
	if float64(cand.rec.DownBytes)/math.Max(1, float64(cand.rec.Bytes)) >= 0.85 {
		shapeScore = 10
	}
	posScore, posReason := positionScore(content.rec, cand.rec)
	score := int(math.Round(volScore + burstScore + gapScore + timeScore + shapeScore + posScore))
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	if score < 55 {
		return Association{}, false
	}

	reasons := []string{
		fmt.Sprintf("体量差 %.2fx（候选 %.1fKB / 主流量 %.1fKB）", volume,
			float64(cand.rec.DownBytes)/1024, float64(content.rec.DownBytes)/1024),
		fmt.Sprintf("突发下载 %.2fx", burst),
	}
	if gap > 0 {
		reasons = append(reasons, fmt.Sprintf("播放间隙 %dms", gap))
	} else if slow > 0 {
		reasons = append(reasons, fmt.Sprintf("慢间隙占比 %.0f%%", slow*100))
	}
	if timeScore >= 10 {
		reasons = append(reasons, "与主流量时间重叠")
	}
	if posReason != "" {
		reasons = append(reasons, posReason)
	}
	if scope == "cross-ip" {
		reasons = append(reasons, "跨 CDN IP 关联")
	}
	return Association{
		ID:             group + "#" + cand.rec.ID,
		Client:         cand.rec.Client,
		Server:         cand.rec.Server,
		ServerPort:     cand.rec.ServerPort,
		Proto:          cand.rec.Proto,
		Scope:          scope,
		CandidateID:    cand.rec.ID,
		CandidateHost:  cand.host,
		ContentID:      content.rec.ID,
		ContentHost:    content.host,
		ContentServer:  content.rec.Server,
		CandidateBytes: cand.rec.DownBytes,
		ContentBytes:   content.rec.DownBytes,
		VolumeRatio:    Round(volume),
		BurstRatio:     Round(burst),
		GapMS:          gap,
		Score:          score,
		Confidence:     score,
		Reasons:        reasons,
	}, true
}

// positionScore 区分“内容前贴片/中插”与“内容开始后很久才出现的普通流”。
// 跨 IP 组里仅靠时间重叠不够，前后脚位置是更便宜的会话级证据。
func positionScore(content, cand flow.Record) (float64, string) {
	if cand.FirstSeen.Before(content.FirstSeen) {
		gap := content.FirstSeen.Sub(cand.LastSeen)
		if gap >= 0 && gap <= 5*time.Second {
			return 10, "紧邻内容前贴片"
		}
		if gap >= 0 && gap <= 15*time.Second {
			return 6, "内容前 15 秒内"
		}
	}
	if !cand.FirstSeen.Before(content.FirstSeen) {
		startGap := cand.FirstSeen.Sub(content.FirstSeen)
		if startGap >= 0 && startGap <= 10*time.Second {
			return 6, "内容开场后 10 秒内"
		}
	}
	if cand.FirstSeen.Before(content.LastSeen) && cand.LastSeen.After(content.FirstSeen) {
		return 4, "与内容部分重叠"
	}
	return 0, ""
}

func assocMembers(list []*assocFlow, content, cand *assocFlow) []AssocMember {
	all := make([]*assocFlow, 0, len(list))
	all = append(all, list...)
	sort.Slice(all, func(i, j int) bool {
		return all[i].rec.DownBytes > all[j].rec.DownBytes
	})
	if len(all) > maxAssocMembers {
		all = all[:maxAssocMembers]
	}
	// 小候选可能不在体量 TopN 中，但证据视图必须保留本次裁决的双方。
	for _, required := range []*assocFlow{content, cand} {
		found := false
		for _, f := range all {
			if f == required {
				found = true
				break
			}
		}
		if !found && required != nil {
			all = append(all, required)
		}
	}
	out := make([]AssocMember, 0, len(all))
	for _, f := range all {
		role := "other"
		switch f {
		case content:
			role = "content"
		case cand:
			role = "candidate"
		}
		out = append(out, AssocMember{
			ID:         f.rec.ID,
			Role:       role,
			Host:       f.host,
			Server:     f.rec.Server,
			Bytes:      f.rec.Bytes,
			DownBytes:  f.rec.DownBytes,
			DurationMS: f.rec.DurationMS,
			DownBPS:    Round(downBPS(f.rec)),
			MaxGapMS:   f.rec.MaxGapMS,
			Score:      scoreMember(f.rec),
		})
	}
	return out
}

func scoreMember(r flow.Record) int {
	// 组内成员分只用于 UI 排序，不参与关联分。
	res, _ := Analyze(r)
	return res.Score
}

func groupSpan(list []*assocFlow) (time.Time, time.Time) {
	var first, last time.Time
	for _, f := range list {
		if first.IsZero() || f.rec.FirstSeen.Before(first) {
			first = f.rec.FirstSeen
		}
		if last.IsZero() || f.rec.LastSeen.After(last) {
			last = f.rec.LastSeen
		}
	}
	return first, last
}

func downBPS(r flow.Record) float64 {
	if r.DurationMS <= 0 {
		return 0
	}
	return float64(r.DownBytes) * 1000 / float64(r.DurationMS)
}

func slowGapRatio(r flow.Record) float64 {
	slow := r.IATBins[5] + r.IATBins[6] + r.IATBins[7]
	return float64(slow) / math.Max(1, float64(r.Packets-1))
}

func overlapScore(a, b flow.Record) float64 {
	start := a.FirstSeen
	if b.FirstSeen.After(start) {
		start = b.FirstSeen
	}
	end := a.LastSeen
	if b.LastSeen.Before(end) {
		end = b.LastSeen
	}
	if !end.Before(start) {
		return 15
	}
	// 不完全重叠时，允许 15 秒内的前后脚关系；间隔越短分越高。
	gap := start.Sub(end)
	if gap < 0 {
		gap = -gap
	}
	if gap > 15*time.Second {
		return 0
	}
	return 15 * (1 - float64(gap)/float64(15*time.Second))
}
