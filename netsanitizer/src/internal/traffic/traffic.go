// Package traffic 汇总 P0 流快照，给 LuCI 概览页提供协议与应用流量视图。
//
// 数据源只用 /tmp/netsanitizer-flow/latest.json：它已经包含每条活跃流的
// sni、proto、上下行字节数。这里做增量差分，避免把已有活跃流的总字节
// 每次轮询都重复累计。
package traffic

import (
	"encoding/json"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	windowMinutes = 30
	maxApps       = 12
	// dnsMapPath 由 netsanitizerd 的 DNS 缓存每 30 秒导出，把目的 IP 还原成域名。
	// 流快照里大量复用连接没有 SNI，这张表是应用归类的兜底依据。
	dnsMapPath    = "/tmp/netsanitizer-dns-map.json"
	dnsMapRefresh = 30 * time.Second
)

type Slice struct {
	Name  string  `json:"name"`
	Bytes uint64  `json:"bytes"`
	Pct   float64 `json:"pct"`
}

type Bucket struct {
	Time  string `json:"time"`
	Bytes uint64 `json:"bytes"`
}

type Snapshot struct {
	WindowSec   int      `json:"window_sec"`
	TotalBytes  uint64   `json:"total_bytes"`
	UpBytes     uint64   `json:"up_bytes"`
	DownBytes   uint64   `json:"down_bytes"`
	ActiveFlows int      `json:"active_flows"`
	Protocols   []Slice  `json:"protocols"`
	Apps        []Slice  `json:"apps"`
	Buckets     []Bucket `json:"buckets"`
	UpdatedAt   string   `json:"updated_at"`
	Source      string   `json:"source"`
}

type flowFile struct {
	Flows []struct {
		ID       string `json:"id"`
		Proto    string `json:"proto"`
		Server   string `json:"server"`
		Port     int    `json:"server_port"`
		Bytes    uint64 `json:"bytes"`
		UpBytes  uint64 `json:"up_bytes"`
		Down     uint64 `json:"down_bytes"`
		SNI      string `json:"sni"`
		State    string `json:"state"`
		LastSeen string `json:"last_seen"`
	} `json:"flows"`
}

type minuteAgg struct {
	at    int64
	bytes uint64
}

type Collector struct {
	mu        sync.Mutex
	path      string
	dnsPath   string
	last      map[string]uint64
	day       string
	buckets   []minuteAgg
	protocol  map[string]uint64
	apps      map[string]uint64
	total     uint64
	up        uint64
	down      uint64
	active    int
	updated   time.Time
	hostByIP  map[string]string
	dnsLoaded time.Time
}

func NewCollector(path string) *Collector {
	return NewCollectorWithDNS(path, dnsMapPath)
}

// NewCollectorWithDNS 允许调用方跟随 netsanitizerd 的 dns_map 配置，而不是写死
// /tmp/netsanitizer-dns-map.json；改配置后流量应用归类不会继续读旧文件。
func NewCollectorWithDNS(path, dnsPath string) *Collector {
	if path == "" {
		path = "/tmp/netsanitizer-flow/latest.json"
	}
	if dnsPath == "" {
		dnsPath = dnsMapPath
	}
	return &Collector{
		path:     path,
		dnsPath:  dnsPath,
		last:     map[string]uint64{},
		protocol: map[string]uint64{},
		apps:     map[string]uint64{},
		hostByIP: map[string]string{},
	}
}

// Start 在后台按 3 秒采样；Status 只读快照，不阻塞页面 RPC。
func (c *Collector) Start() {
	go func() {
		t := time.NewTicker(3 * time.Second)
		defer t.Stop()
		for range t.C {
			c.Sample()
		}
	}()
}

func (c *Collector) Sample() {
	b, err := os.ReadFile(c.path)
	if err != nil {
		return
	}
	var ff flowFile
	if err := json.Unmarshal(b, &ff); err != nil {
		return
	}
	now := time.Now()
	day := now.Format("2006-01-02")

	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.dnsLoaded) >= dnsMapRefresh {
		// 文件很小（DNS 缓存通常几百到几千条），30 秒读一次不会影响采样。
		c.hostByIP = loadHostMap(c.dnsPath)
		c.dnsLoaded = now
	}
	if c.day != day {
		c.day = day
		c.last = map[string]uint64{}
		c.protocol = map[string]uint64{}
		c.apps = map[string]uint64{}
		c.total, c.up, c.down = 0, 0, 0
		c.buckets = nil
	}
	seen := make(map[string]struct{}, len(ff.Flows))
	minute := now.Truncate(time.Minute).Unix()
	var upDelta, downDelta uint64
	for _, f := range ff.Flows {
		if f.ID == "" {
			continue
		}
		seen[f.ID] = struct{}{}
		prev := c.last[f.ID]
		cur := f.Bytes
		if cur < prev {
			prev = 0
		}
		d := cur - prev
		if d == 0 {
			continue
		}
		c.last[f.ID] = cur
		up, down := ratioSplit(f.UpBytes, f.Down, d)
		upDelta += up
		downDelta += down
		c.total += d
		c.protocol[protocolName(f.Proto, f.Port, f.SNI)] += d
		c.apps[appName(f.SNI, f.Server, c.hostByIP)] += d
	}
	// 已关闭/消失的流只保留最后一轮，避免 last 无限增长。
	for id := range c.last {
		if _, ok := seen[id]; !ok {
			delete(c.last, id)
		}
	}
	c.active = len(ff.Flows)
	c.up += upDelta
	c.down += downDelta
	d := upDelta + downDelta
	if d > 0 {
		c.buckets = append(c.buckets, minuteAgg{at: minute, bytes: d})
		c.compactBuckets(minute)
	}
	c.updated = now
}

func (c *Collector) compactBuckets(now int64) {
	cutoff := now - windowMinutes*60
	out := c.buckets[:0]
	var lastAt int64 = -1
	for _, b := range c.buckets {
		if b.at < cutoff {
			continue
		}
		if b.at == lastAt && len(out) > 0 {
			out[len(out)-1].bytes += b.bytes
			continue
		}
		out = append(out, b)
		lastAt = b.at
	}
	c.buckets = out
}

func (c *Collector) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := Snapshot{
		WindowSec:   windowMinutes * 60,
		TotalBytes:  c.total,
		UpBytes:     c.up,
		DownBytes:   c.down,
		ActiveFlows: c.active,
		Protocols:   topSlices(c.protocol, 0),
		Apps:        topSlices(c.apps, maxApps),
		Source:      c.path,
	}
	if !c.updated.IsZero() {
		s.UpdatedAt = c.updated.Format("15:04:05")
	}
	// 补满 30 个一分钟桶，前端画连续柱图。
	now := time.Now().Truncate(time.Minute)
	byMinute := map[int64]uint64{}
	for _, b := range c.buckets {
		byMinute[b.at] += b.bytes
	}
	for i := windowMinutes - 1; i >= 0; i-- {
		t := now.Add(-time.Duration(i) * time.Minute)
		s.Buckets = append(s.Buckets, Bucket{
			Time:  t.Format("15:04"),
			Bytes: byMinute[t.Unix()],
		})
	}
	return s
}

func topSlices(m map[string]uint64, limit int) []Slice {
	var total uint64
	out := make([]Slice, 0, len(m))
	for k, v := range m {
		total += v
		out = append(out, Slice{Name: k, Bytes: v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Bytes > out[j].Bytes })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	for i := range out {
		if total > 0 {
			out[i].Pct = float64(out[i].Bytes) * 100 / float64(total)
		}
	}
	return out
}

func ratioSplit(up, down, total uint64) (uint64, uint64) {
	if up+down == 0 {
		return total / 2, total - total/2
	}
	u := total * up / (up + down)
	return u, total - u
}

func protocolName(proto string, port int, sni string) string {
	p := strings.ToLower(proto)
	switch {
	case p == "udp" && (port == 443 || sni != ""):
		return "QUIC / HTTP3"
	case p == "tcp" && (port == 443 || port == 8443 || sni != ""):
		return "HTTPS / TLS"
	case p == "tcp":
		return "TCP 其他"
	case p == "udp":
		return "UDP 其他"
	case p == "icmp":
		return "ICMP"
	default:
		if p == "" {
			return "未知"
		}
		return strings.ToUpper(p)
	}
}

// appName 按 SNI 或 DNS 缓存还原出的域名做本地归属，不接外网。
// 已知品牌归一成中文名，未知域名按可注册主域名拆分；只有拿不到域名的
// IP 直连流才落到“其他 HTTPS”。
func appName(sni, server string, hosts map[string]string) string {
	h := normalizeHost(sni)
	if h == "" && server != "" {
		if ip := normalizeIP(server); ip != "" {
			h = hosts[ip]
		} else {
			h = normalizeHost(server)
		}
	}
	if h == "" {
		return "其他 HTTPS"
	}
	if name := brandName(h); name != "" {
		return name
	}
	if md := mainDomain(h); md != "" {
		return md
	}
	return "其他 HTTPS"
}

func brandName(h string) string {
	patterns := []struct {
		needle string
		name   string
	}{
		{"doubao.com", "豆包"}, {"doubao", "豆包"},
		{"10086.cn", "移动云"}, {"ecloud", "移动云"}, {"cmecloud", "移动云"},
		{"qznovelvod", "红果短剧"}, {"fqnovel", "番茄小说"}, {"fanqienovel", "番茄小说"},
		{"douyin", "抖音"}, {"iesdouyin", "抖音"}, {"amemv", "抖音"},
		{"bytedance", "字节跳动"}, {"zijieapi", "字节跳动"}, {"snssdk", "字节跳动"},
		{"byteimg", "字节跳动"}, {"bytecdn", "字节跳动"}, {"ixigua", "西瓜视频"},
		{"toutiao", "今日头条"}, {"feishu.cn", "飞书"}, {"larksuite", "飞书"},
		{"bilibili.com", "哔哩哔哩"}, {"b23.tv", "哔哩哔哩"}, {"hdslb", "哔哩哔哩"},
		{"bilivideo", "哔哩哔哩"}, {"acgvideo", "哔哩哔哩"},
		{"iqiyi", "爱奇艺"}, {"qiyi.com", "爱奇艺"}, {"71.am", "爱奇艺"},
		{"youku", "优酷"}, {"ykimg", "优酷"},
		{"mgtv", "芒果TV"}, {"hitv.com", "芒果TV"},
		{"v.qq.com", "腾讯视频"}, {"tencentvideo", "腾讯视频"}, {"gtimg", "腾讯"},
		{"taobao", "淘宝/阿里"}, {"tmall", "淘宝/阿里"}, {"alicdn", "淘宝/阿里"},
		{"aliyun", "淘宝/阿里"}, {"1688.com", "淘宝/阿里"}, {"alibaba", "淘宝/阿里"},
		{"jd.com", "京东"}, {"360buyimg", "京东"},
		{"pinduoduo", "拼多多"}, {"yangkeduo", "拼多多"},
		{"meituan", "美团"}, {"dianping", "美团"},
		{"weixin", "微信"}, {"wechat", "微信"}, {"weixin.qq.com", "微信"},
		{"qqmusic", "QQ音乐"}, {"y.qq.com", "QQ音乐"}, {"qqmail", "QQ邮箱"},
		{"qq.com", "腾讯/QQ"},
		{"xiaohongshu", "小红书"}, {"xhscdn", "小红书"},
		{"zhihu", "知乎"}, {"zhimg", "知乎"},
		{"weibo", "微博"}, {"sinaimg", "微博"}, {"sina.com", "新浪"},
		{"kuaishou", "快手"}, {"gifshow", "快手"}, {"chenzhongtech", "快手"},
		{"baidu", "百度"}, {"bdstatic", "百度"}, {"bcebos", "百度"},
		{"google", "Google"}, {"gstatic", "Google"}, {"googleapis", "Google"},
		{"youtube", "YouTube"}, {"ytimg", "YouTube"}, {"googlevideo", "YouTube"},
		{"apple.com", "Apple"}, {"icloud", "Apple"}, {"mzstatic", "Apple"},
		{"microsoft", "Microsoft"}, {"msft", "Microsoft"}, {"windows", "Microsoft"},
		{"huawei", "华为"}, {"hicloud", "华为"}, {"hwcloud", "华为"},
		{"xiaomi", "小米"}, {"mi.com", "小米"}, {"miui", "小米"},
		{"netease", "网易"}, {"163.com", "网易"}, {"126.net", "网易"},
		{"steam", "游戏平台"}, {"epicgames", "游戏平台"}, {"riot", "游戏平台"},
		{"github", "GitHub"}, {"gitlab", "GitLab"},
		{"cloudflare", "Cloudflare"}, {"akamai", "Akamai"},
	}
	for _, p := range patterns {
		if strings.Contains(h, p.needle) {
			return p.name
		}
	}
	if strings.Contains(h, "qcloud") || strings.Contains(h, "myqcloud") {
		return "腾讯云"
	}
	return ""
}

// normalizeHost 去掉端口、方括号和末尾点；IP 字面量返回空，交由 IP 归属表处理。
func normalizeHost(raw string) string {
	h := strings.TrimSpace(strings.ToLower(raw))
	if h == "" {
		return ""
	}
	if strings.HasPrefix(h, "[") {
		if end := strings.Index(h, "]"); end > 0 {
			h = h[1:end]
		}
	}
	if net.ParseIP(h) != nil {
		return ""
	}
	if i := strings.LastIndex(h, ":"); i > 0 && onlyDigits(h[i+1:]) {
		h = h[:i]
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || net.ParseIP(h) != nil || !strings.Contains(h, ".") {
		return ""
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" {
			return ""
		}
	}
	return h
}

func normalizeIP(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	ip := net.ParseIP(s)
	if ip == nil {
		return ""
	}
	return ip.String()
}

func onlyDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// mainDomain 取可注册主域名。国内常见双后缀（com.cn 等）取三段，其余取两段。
func mainDomain(h string) string {
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return ""
	}
	n := 2
	if len(labels) >= 3 {
		switch strings.Join(labels[len(labels)-2:], ".") {
		case "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "mil.cn",
			"com.hk", "com.tw", "com.mo", "com.sg", "com.my", "com.au",
			"co.uk", "co.jp", "co.kr", "com.br":
			n = 3
		}
	}
	return strings.Join(labels[len(labels)-n:], ".")
}

// loadHostMap 读取 netsanitizerd 导出的 域名->IP 表，反转成 IP->主域名。
// 同一 IP 被多个主域名共用时（共享 CDN）直接放弃映射，避免错归应用。
func loadHostMap(path string) map[string]string {
	b, err := os.ReadFile(path)
	if err != nil {
		return map[string]string{}
	}
	var raw struct {
		Hosts map[string][]string `json:"hosts"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return map[string]string{}
	}
	rev := make(map[string]string, len(raw.Hosts))
	conflict := map[string]struct{}{}
	for host, ips := range raw.Hosts {
		md := mainDomain(normalizeHost(host))
		if md == "" {
			continue
		}
		for _, rawIP := range ips {
			ip := normalizeIP(rawIP)
			if ip == "" {
				continue
			}
			if old, ok := rev[ip]; ok && old != md {
				conflict[ip] = struct{}{}
				continue
			}
			rev[ip] = md
		}
	}
	for ip := range conflict {
		delete(rev, ip)
	}
	return rev
}
