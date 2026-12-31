// Package c2 从已关闭流记录里找周期性外联、短连接心跳和异常扇出。
//
// 它只读 flow.Record，不碰载荷。默认只写状态和事件；只有显式启用
// BlockEnabled 且组合信号（周期分 + 目的 IP 信誉 + 事件数）同时达标时，
// 才调用外部 Blocker 下发临时阻断。
package c2

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/flow"
	"github.com/netsanitizer/netsanitizer/internal/ipinfo"
)

const (
	defaultWindow = 30 * time.Minute
	maxEvents     = 24
)

type Config struct {
	Enabled    bool
	Window     time.Duration
	StatusPath string
	EventPath  string
	// AllowSNI 是正常 App/浏览器的轮询域名；这些 SNI 不做周期心跳评分。
	AllowSNI []string
	// AllowCloudPeriodic 允许把云主机/国内 IDC 上的稳定小流量心跳当作 C2 告警。
	// 默认 false：腾讯云/阿里云/Google Cloud 以及国内运营商 IDC 上的 App
	// 轮询极其常见，仅凭“周期稳定 + 小包”不足以证明是 C2；只有流量明显
	// 异常时才升级。
	AllowCloudPeriodic bool
	// MaxClients 限制内存中的客户端数；家庭环境通常只有个位数。
	MaxClients int
	// IPInfo 是本地 IP 归属库；为空时只输出 IP，不补充服务器名称。
	IPInfo *ipinfo.Resolver

	// BlockEnabled 默认为 false：满足条件也只记录，不改变网络。
	// 只有显式打开后才调用 Blocker，且 Blocker 必须是目标地址语义。
	BlockEnabled   bool
	BlockTTL       time.Duration
	BlockScore     int
	BlockThreshold int
	BlockMinEvents int
	// BlockMinBytes / BlockMinUploadBytes 防止把正常云服务的小心跳当成 C2。
	// 周期性外联必须累计足够流量，上传型外联必须有足够上行，才允许真正下发封禁。
	BlockMinBytes       uint64
	BlockMinUploadBytes uint64
	Blocker             func(ip string, ttl time.Duration, reason string) error
}

func DefaultConfig() Config {
	return Config{
		Enabled:    true,
		Window:     defaultWindow,
		StatusPath: "/tmp/netsanitizer-security/c2.json",
		EventPath:  "/tmp/netsanitizer-security/events.jsonl",
		AllowSNI: []string{
			"doubao.com", "amemv.com", "snssdk.com", "bytedance.com", "byteimg.com",
			"bilibili.com", "hdslb.com", "iqiyi.com", "qiyi.com",
			"quark.cn", "uc.cn", "ucweb.com", "alipay.com", "dingtalk.com",
			"xiaohongshu.com", "xhscdn.com", "kuaishou.com", "kwimgs.com",
			"douyin.com", "douyinpic.com", "douyinvod.com", "jd.com", "mi.com", "xiaomi.com",
			"qq.com", "tencent.com", "weixin.qq.com", "wechat.com",
			"aliyun.com", "alicdn.com", "taobao.com", "tmall.com", "baidu.com",
			"google.com", "gstatic.com", "googleapis.com", "apple.com", "icloud.com",
			"microsoft.com", "windows.com", "cloudflare.com", "cloudfront.net",
			"akamai.net", "akamaized.net", "bing.com",
		},
		MaxClients: 128,
	}
}

type beacon struct {
	Client    string
	Server    string
	Port      uint16
	SNI       string
	Times     []time.Time
	UpBytes   uint64 // 生命周期累计，仅用于状态展示
	DownBytes uint64
	// UpEvents/DownEvents 与 Times 一一对应，记录窗口内每条流的字节数。
	// 不能直接用生命周期累计值算平均包大小，否则长连接会随时间把分数压到 0。
	UpEvents   []uint64
	DownEvents []uint64
	Last       time.Time
	Score      int
	Reason     string
	// LastAlert/LastAlertScore 只用于告警去重：同一目标 10 分钟内不重复刷，
	// 分数明显升高时才提前再报一次。
	LastAlert      time.Time
	LastAlertScore int
}

type clientState struct {
	Name      string
	Servers   map[string]time.Time // server -> last seen
	Ports     map[uint16]time.Time // 目的端口 -> last seen（不是 server:port）
	HostPorts map[string]map[uint16]time.Time
	LastAt    time.Time
	Beacons   int
	Alerts    int
	lastEvent time.Time
}

// reputation 是目的 IP 的轻量信誉分：只由已确认的周期心跳/大上行累加，
// 按 30 分钟半衰衰减。它不直接封禁，供策略层判断是否需要临时阻断。
type reputation struct {
	Server string
	SNI    string
	Score  int
	Events int
	First  time.Time
	Last   time.Time
}

type banEntry struct {
	Server string
	SNI    string
	Reason string
	Since  time.Time
	Until  time.Time
}

type Monitor struct {
	cfg Config

	mu      sync.Mutex
	clients map[string]*clientState
	beacons map[string]*beacon
	reps    map[string]*reputation
	bans    map[string]*banEntry
	// uploadSeen 让活流的大上行判断幂等：latest.json 每个周期都会重复
	// 提供同一条长连接，不能每轮都写事件/尝试封禁。
	uploadSeen map[string]time.Time

	flows      uint64
	beaconN    uint64
	alerts     uint64
	suppressed uint64
	blockedN   uint64
	blockErrs  uint64
	started    time.Time

	eventsMu sync.Mutex
	events   *os.File

	flushMu sync.Mutex
}

func New(cfg Config) *Monitor {
	if cfg.Window <= 0 {
		cfg.Window = defaultWindow
	}
	if cfg.MaxClients <= 0 {
		cfg.MaxClients = 128
	}
	if len(cfg.AllowSNI) == 0 {
		cfg.AllowSNI = DefaultConfig().AllowSNI
	}
	if cfg.StatusPath == "" {
		cfg.StatusPath = "/tmp/netsanitizer-security/c2.json"
	}
	if cfg.EventPath == "" {
		cfg.EventPath = "/tmp/netsanitizer-security/events.jsonl"
	}
	if cfg.BlockTTL <= 0 {
		cfg.BlockTTL = 30 * time.Minute
	}
	if cfg.BlockScore <= 0 {
		cfg.BlockScore = 90
	}
	if cfg.BlockThreshold <= 0 {
		cfg.BlockThreshold = 85
	}
	if cfg.BlockMinEvents <= 0 {
		cfg.BlockMinEvents = 6
	}
	if cfg.BlockMinBytes == 0 {
		// 只有周期性和小流量时不足以封禁；至少累计 1MB 证据。
		cfg.BlockMinBytes = 1 << 20
	}
	if cfg.BlockMinUploadBytes == 0 {
		cfg.BlockMinUploadBytes = 16 << 20
	}
	m := &Monitor{
		cfg:        cfg,
		clients:    map[string]*clientState{},
		beacons:    map[string]*beacon{},
		reps:       map[string]*reputation{},
		bans:       map[string]*banEntry{},
		uploadSeen: map[string]time.Time{},
		started:    time.Now(),
	}
	if cfg.Enabled {
		if err := os.MkdirAll(filepath.Dir(cfg.EventPath), 0o755); err == nil {
			if f, err := os.OpenFile(cfg.EventPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
				m.events = f
			}
		}
	}
	return m
}

func (m *Monitor) Enabled() bool { return m != nil && m.cfg.Enabled }

// Close 关闭事件文件；长期运行的侧车不需要调用，测试和重启路径用。
func (m *Monitor) Close() {
	if m == nil {
		return
	}
	m.eventsMu.Lock()
	defer m.eventsMu.Unlock()
	if m.events != nil {
		_ = m.events.Close()
		m.events = nil
	}
}

// Observe 消费一条已关闭流；同一连接只应调用一次。
func (m *Monitor) Observe(rec flow.Record) {
	if m == nil || !m.cfg.Enabled {
		return
	}
	if rec.Server == "" || rec.Client == "" {
		return
	}
	server, err := netip.ParseAddr(rec.Server)
	if err != nil || !external(server) {
		return
	}
	client, err := netip.ParseAddr(rec.Client)
	if err != nil || !private(client) {
		// 只有“内网客户端 -> 公网服务”的连接参与外联分析。
		return
	}
	if benignSNI(rec.SNI, m.cfg.AllowSNI) {
		return
	}
	at := rec.FirstSeen
	if at.IsZero() {
		at = rec.LastSeen
	}
	if at.IsZero() {
		at = time.Now()
	}
	now := time.Now()
	m.mu.Lock()
	m.flows++
	cs := m.clientLocked(rec.Client)
	cs.LastAt = now
	m.observeFanoutLocked(cs, rec.Server, rec.ServerPort, at, now)

	key := beaconKey(rec.Client, rec.Server, rec.ServerPort)
	b := m.beacons[key]
	if b == nil {
		if len(m.beacons) >= 4096 {
			m.evictBeaconLocked(now)
		}
		b = &beacon{Client: rec.Client, Server: rec.Server, Port: rec.ServerPort, SNI: rec.SNI}
		m.beacons[key] = b
	}
	b.SNI = rec.SNI
	b.UpBytes += rec.UpBytes
	b.DownBytes += rec.DownBytes
	b.Last = at
	b.Times = append(b.Times, at)
	b.UpEvents = append(b.UpEvents, rec.UpBytes)
	b.DownEvents = append(b.DownEvents, rec.DownBytes)
	if len(b.Times) > maxEvents {
		drop := len(b.Times) - maxEvents
		b.Times = b.Times[drop:]
		b.UpEvents = b.UpEvents[drop:]
		b.DownEvents = b.DownEvents[drop:]
	}
	pruneBeaconWindow(b, now.Add(-m.cfg.Window))

	score, reason := beaconScore(b)
	if score > 0 && benignSNI(b.SNI, m.cfg.AllowSNI) {
		score, reason = 0, ""
	}
	// 公有云和国内运营商 IDC 上的 App 推送、IM、游戏后端大量使用稳定小包
	// 心跳。仅凭“周期 + 小流量”无法区分 C2；默认把这类主机心跳降为观察分，
	// 只有累计流量明显异常时才重新进入告警/信誉链路。
	if score >= 75 && !m.cfg.AllowCloudPeriodic && (m.cloudServer(rec.Server) || m.domesticServer(rec.Server)) && !beaconStrong(b) {
		// 只统计“本来已进入告警线、被云心跳规则压下去”的次数，
		// 避免每个观察窗口都累加一次造成 Suppressed 虚高。
		if b.Score >= 60 {
			m.suppressed++
		}
		score = 55
		if reason != "" {
			reason += ",cloud-periodic"
		} else {
			reason = "cloud-periodic"
		}
	}
	b.Score, b.Reason = score, reason
	var rep *reputation
	alertMin := m.cfg.BlockScore
	if alertMin < 75 {
		alertMin = 75
	}
	if score >= alertMin {
		m.beaconN++
		cs.Beacons++
		rep = m.observeRepLocked(rec.Server, rec.SNI, score, now)
		// 同一个 beacon 10 分钟内只报一次；分数明显升高（例如从周期心跳
		// 升级为带大上行）时才提前再报。
		if b.LastAlert.IsZero() || now.Sub(b.LastAlert) >= 10*time.Minute || score >= b.LastAlertScore+10 {
			b.LastAlert = now
			b.LastAlertScore = score
			m.alerts++
			m.eventLocked(rec.Client, rec.Server, rec.SNI, score, reason, "alert")
		}
	}
	if score > 0 && score >= 60 {
		cs.Alerts++
	}
	m.mu.Unlock()
	m.maybeBlock(rep, score, reason, b.UpBytes+b.DownBytes)

	// 大上行、小下行是外联/隧道的一个独立信号，不依赖周期性。
	// 这里使用高于默认 BlockScore 的分数：70 分在默认阈值 80 下永远不会
	// 进入 maybeBlock 的封禁分支，upload-heavy 实际上只是“记录不处置”。
	if rec.UpBytes >= m.cfg.BlockMinUploadBytes && rec.DownBytes*10 < rec.UpBytes {
		uploadScore := 96
		if m.cfg.BlockScore > uploadScore {
			uploadScore = m.cfg.BlockScore
		}
		m.observeUploadHeavy(rec, uploadScore)
	}
}

// ObserveLive 观察仍未关闭的长连接。已关闭流由 Observe 处理；长连接在
// 关闭前不会进入 Observe，因此持续隧道/大上行外联会完全绕过 C2 判断。
// 这里只对“已出现明显上传特征”的活流做一次幂等的上传侧判断，避免把
// 每次快照都当成一次新的周期心跳。
func (m *Monitor) ObserveLive(rec flow.Record) {
	if m == nil || !m.cfg.Enabled {
		return
	}
	if rec.Server == "" || rec.Client == "" {
		return
	}
	server, err := netip.ParseAddr(rec.Server)
	if err != nil || !external(server) {
		return
	}
	client, err := netip.ParseAddr(rec.Client)
	if err != nil || !private(client) {
		return
	}
	if benignSNI(rec.SNI, m.cfg.AllowSNI) {
		return
	}
	if rec.UpBytes >= 2<<20 && rec.DownBytes*10 < rec.UpBytes && m.markUploadOnce(rec) {
		uploadScore := 96
		if m.cfg.BlockScore > uploadScore {
			uploadScore = m.cfg.BlockScore
		}
		m.observeUploadHeavy(rec, uploadScore)
	}
}

// markUploadOnce 用流 ID 去重；没有 ID 时退化为五元组+首见时间。
func (m *Monitor) markUploadOnce(rec flow.Record) bool {
	key := rec.ID
	if key == "" {
		key = rec.Client + "|" + rec.Server + "|" + fmt.Sprintf("%d", rec.ServerPort) + "|" + rec.FirstSeen.String()
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if last, ok := m.uploadSeen[key]; ok && now.Sub(last) < 10*time.Minute {
		return false
	}
	if len(m.uploadSeen) > 2048 {
		for k, t := range m.uploadSeen {
			if now.Sub(t) > 10*time.Minute {
				delete(m.uploadSeen, k)
			}
		}
	}
	m.uploadSeen[key] = now
	return true
}

func (m *Monitor) observeUploadHeavy(rec flow.Record, score int) {
	if m == nil || !m.cfg.Enabled || score <= 0 {
		return
	}
	// 公有云主机的备份、同步和远程桌面本身就是大上行，不能按 C2 外联告警。
	// 这里与封禁路径共用同一个云厂商判定，避免只堵封禁、仍刷告警。
	// 同时跳过已知正常 SNI：observeRep 会因 benignSNI 返回 nil，但 event
	// 仍会写日志，必须在入口处直接返回，否则网盘上传会持续制造误报。
	if m.cloudServer(rec.Server) || benignSNI(rec.SNI, m.cfg.AllowSNI) {
		return
	}
	now := time.Now()
	rep := m.observeRep(rec.Server, rec.SNI, score, now)
	m.maybeBlock(rep, score, "upload-heavy", rec.UpBytes)
	m.event(rec.Client, rec.Server, rec.SNI, score, "upload-heavy", "alert")
}

func (m *Monitor) cloudServer(server string) bool {
	if m == nil || m.cfg.IPInfo == nil || server == "" {
		return false
	}
	label := m.cfg.IPInfo.Lookup(server).Label()
	for _, cloud := range []string{"腾讯云", "阿里云", "华为云", "金山云", "百度云", "移动云", "天翼云", "AWS", "Amazon", "Azure", "Google Cloud"} {
		if strings.Contains(label, cloud) {
			return true
		}
	}
	return false
}

// domesticServer 判断目的地址是否落在国内运营商/IDC。国内 App 的后端
// 大量部署在移动/电信/联通 IDC，周期小包心跳与 C2 特征高度重合；默认
// 同样降级，避免把手机推送、网盘同步当成外连 C2。
func (m *Monitor) domesticServer(server string) bool {
	if m == nil || m.cfg.IPInfo == nil || server == "" {
		return false
	}
	info := m.cfg.IPInfo.Lookup(server)
	if info.CountryCode != "" {
		return strings.EqualFold(info.CountryCode, "CN")
	}
	return strings.Contains(info.Country, "中国")
}

func (m *Monitor) observeRep(server, sni string, score int, now time.Time) *reputation {
	if m == nil || !m.cfg.Enabled {
		return nil
	}
	m.mu.Lock()
	r := m.observeRepLocked(server, sni, score, now)
	m.mu.Unlock()
	return r
}

func (m *Monitor) observeRepLocked(server, sni string, score int, now time.Time) *reputation {
	if server == "" || benignSNI(sni, m.cfg.AllowSNI) {
		return nil
	}
	r := m.reps[server]
	if r == nil {
		if len(m.reps) >= 4096 {
			m.evictRepLocked()
		}
		r = &reputation{Server: server, SNI: sni, First: now}
		m.reps[server] = r
	}
	if !r.Last.IsZero() {
		r.Score = int(float64(r.Score) * math.Exp(-now.Sub(r.Last).Seconds()/1800.0))
	}
	r.Events++
	add := score / 3
	if add < 15 {
		add = 15
	}
	r.Score = min(100, r.Score+add)
	r.SNI = sni
	r.Last = now
	return r
}

// Unban 清理内存中的临时封禁记录；nft 侧由调用方同步删除。
// 统计里的累计 Bans 不回退，只影响 active_bans 展示。
func (m *Monitor) Unban(ip string) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.bans[ip]; !ok {
		return false
	}
	delete(m.bans, ip)
	return true
}

func (m *Monitor) maybeBlock(rep *reputation, score int, reason string, evidenceBytes uint64) {
	if m == nil || rep == nil || !m.cfg.BlockEnabled || m.cfg.Blocker == nil {
		return
	}
	if score < m.cfg.BlockScore || rep.Score < m.cfg.BlockThreshold || rep.Events < m.cfg.BlockMinEvents {
		return
	}
	if evidenceBytes < m.cfg.BlockMinBytes {
		return
	}
	if benignSNI(rep.SNI, m.cfg.AllowSNI) {
		return
	}
	// 云厂商/公有云主机常做 30-60 秒心跳；仅有周期性和小流量时只告警。
	// 真正 C2 若走这些云主机，仍会因上行/事件量或信誉分留下记录，交由后续人工复核。
	if m.cloudServer(rep.Server) {
		return
	}
	now := time.Now()
	m.mu.Lock()
	if old := m.bans[rep.Server]; old != nil && now.Before(old.Until) {
		m.mu.Unlock()
		return
	}
	m.bans[rep.Server] = &banEntry{
		Server: rep.Server,
		SNI:    rep.SNI,
		Reason: reason,
		Since:  now,
		Until:  now.Add(m.cfg.BlockTTL),
	}
	m.blockedN++
	m.mu.Unlock()

	if err := m.cfg.Blocker(rep.Server, m.cfg.BlockTTL, reason); err != nil {
		m.mu.Lock()
		delete(m.bans, rep.Server)
		m.blockErrs++
		m.mu.Unlock()
		m.event("security", rep.Server, rep.SNI, score, reason+",block-failed", "block-failed")
		return
	}
	m.event("security", rep.Server, rep.SNI, score, reason, "block")
}

func (m *Monitor) evictRepLocked() {
	var oldestKey string
	var oldest time.Time
	for k, r := range m.reps {
		if oldest.IsZero() || (!r.Last.IsZero() && r.Last.Before(oldest)) {
			oldestKey, oldest = k, r.Last
		}
	}
	if oldestKey != "" {
		delete(m.reps, oldestKey)
	}
}

func (m *Monitor) observeFanoutLocked(cs *clientState, server string, port uint16, at, now time.Time) {
	cut := now.Add(-5 * time.Minute)
	for k, t := range cs.Servers {
		if t.Before(cut) {
			delete(cs.Servers, k)
		}
	}
	cs.Servers[server] = at
	for k, t := range cs.Ports {
		if t.Before(cut) {
			delete(cs.Ports, k)
		}
	}
	if port != 0 {
		cs.Ports[port] = at
	}
	if cs.HostPorts == nil {
		cs.HostPorts = map[string]map[uint16]time.Time{}
	}
	hp := cs.HostPorts[server]
	if hp == nil {
		hp = map[uint16]time.Time{}
		cs.HostPorts[server] = hp
	}
	for k, t := range hp {
		if t.Before(cut) {
			delete(hp, k)
		}
	}
	if port != 0 {
		hp[port] = at
	}
	// 清理已过期的 server -> ports，避免长期运行后 map 无界。
	for k, ports := range cs.HostPorts {
		if len(ports) == 0 {
			delete(cs.HostPorts, k)
		}
	}
	if now.Sub(cs.lastEvent) < 5*time.Minute {
		return
	}
	maxHostPorts, maxHost := 0, ""
	for host, ports := range cs.HostPorts {
		if len(ports) > maxHostPorts {
			maxHostPorts, maxHost = len(ports), host
		}
	}
	// 真正的端口扫描是“同一目标很多目的端口”；浏览器访问很多 CDN
	// 但目的端口通常只有 443/80/8080/8443，不能按 server:port 去重。
	if maxHostPorts >= 24 {
		cs.lastEvent = now
		m.alerts++
		m.eventLocked(cs.Name, maxHost, "", 85, fmt.Sprintf("port-scan:%s/%d/5m", maxHost, maxHostPorts), "alert")
		return
	}
	// 大规模扇出只有在目的端口也足够分散时才提示；单纯打开很多网页
	// （160 个 CDN、全部 443）不算 C2。
	if len(cs.Servers) >= 160 && len(cs.Ports) >= 12 {
		cs.lastEvent = now
		m.alerts++
		m.eventLocked(cs.Name, "", "", 65, fmt.Sprintf("fanout:%d/5m,ports=%d", len(cs.Servers), len(cs.Ports)), "alert")
	}
}

func (m *Monitor) clientLocked(name string) *clientState {
	if cs := m.clients[name]; cs != nil {
		return cs
	}
	if len(m.clients) >= m.cfg.MaxClients {
		var oldestKey string
		var oldest time.Time
		for k, cs := range m.clients {
			if oldest.IsZero() || (!cs.LastAt.IsZero() && cs.LastAt.Before(oldest)) {
				oldestKey, oldest = k, cs.LastAt
			}
		}
		if oldestKey != "" {
			delete(m.clients, oldestKey)
		}
	}
	cs := &clientState{
		Name:      name,
		Servers:   map[string]time.Time{},
		Ports:     map[uint16]time.Time{},
		HostPorts: map[string]map[uint16]time.Time{},
	}
	m.clients[name] = cs
	return cs
}

func (m *Monitor) evictBeaconLocked(now time.Time) {
	var oldestKey string
	var oldest time.Time
	for k, b := range m.beacons {
		if oldest.IsZero() || (!b.Last.IsZero() && b.Last.Before(oldest)) {
			oldestKey, oldest = k, b.Last
		}
	}
	if oldestKey != "" {
		delete(m.beacons, oldestKey)
	}
}

func (m *Monitor) event(client, server, sni string, score int, reason, action string) {
	if m == nil || !m.cfg.Enabled || m.events == nil {
		return
	}
	m.mu.Lock()
	cs := m.clients[client]
	if cs != nil {
		if time.Since(cs.lastEvent) < 30*time.Second {
			m.mu.Unlock()
			return
		}
		cs.lastEvent = time.Now()
	}
	m.alerts++
	m.mu.Unlock()
	m.eventLocked(client, server, sni, score, reason, action)
}

func (m *Monitor) eventLocked(client, server, sni string, score int, reason, action string) {
	if m.events == nil {
		return
	}
	b, err := json.Marshal(map[string]any{
		"time":   time.Now().Format(time.RFC3339),
		"engine": "c2",
		"client": client,
		"server": server,
		"sni":    sni,
		"score":  score,
		"action": action,
		"reason": reason,
	})
	if err != nil {
		return
	}
	m.eventsMu.Lock()
	_, _ = m.events.Write(append(b, '\n'))
	m.eventsMu.Unlock()
}

// beaconStrong 判断云主机心跳是否已经带有明显异常流量。
// 正常的推送/IM 心跳通常只有几 KB；累计超过 1MB 或单向上行超过 512KB
// 才值得让云主机重新进入 C2 告警链路。
func beaconStrong(b *beacon) bool {
	if b == nil {
		return false
	}
	return b.UpBytes+b.DownBytes >= 1<<20 || b.UpBytes >= 512<<10
}

func beaconScore(b *beacon) (int, string) {

	if b == nil || len(b.Times) < 6 {
		return 0, ""
	}
	var gaps []float64
	for i := 1; i < len(b.Times); i++ {
		g := b.Times[i].Sub(b.Times[i-1]).Seconds()
		if g <= 0 {
			continue
		}
		gaps = append(gaps, g)
	}
	if len(gaps) < 5 {
		return 0, ""
	}
	mean := 0.0
	for _, g := range gaps {
		mean += g
	}
	mean /= float64(len(gaps))
	if mean < 10 || mean > 1800 {
		return 0, ""
	}
	var variance float64
	for _, g := range gaps {
		d := g - mean
		variance += d * d
	}
	variance /= float64(len(gaps))
	std := math.Sqrt(variance)
	cv := std / mean
	if cv > 0.20 {
		return 0, ""
	}
	// 每个连接都应是小上行、小下行；大流量连接是正常视频/下载，不按心跳处理。
	// 只用当前窗口内的事件字节，生命周期累计值会让长连接越来越不像心跳。
	var winUp, winDown uint64
	for i := range b.Times {
		if i < len(b.UpEvents) {
			winUp += b.UpEvents[i]
		}
		if i < len(b.DownEvents) {
			winDown += b.DownEvents[i]
		}
	}
	if len(b.Times) == 0 {
		return 0, ""
	}
	avgUp := winUp / uint64(len(b.Times))
	avgDown := winDown / uint64(len(b.Times))
	if avgUp > 8192 || avgDown > 16384 {
		return 0, ""
	}
	score := 80
	why := fmt.Sprintf("periodic:mean=%.0fs,cv=%.2f,n=%d", mean, cv, len(b.Times))
	if cv <= 0.10 {
		score += 10
		why += ",stable"
	}
	if len(b.Times) >= 8 {
		score += 5
	}
	return min(score, 95), why
}

func pruneTimes(times []time.Time, cut time.Time) []time.Time {
	i := 0
	for i < len(times) && times[i].Before(cut) {
		i++
	}
	return times[i:]
}

// pruneBeaconWindow 同步裁剪 Times 和逐事件字节数组，避免窗口外的事件
// 继续参与平均包大小计算。
func pruneBeaconWindow(b *beacon, cut time.Time) {
	i := 0
	for i < len(b.Times) && b.Times[i].Before(cut) {
		i++
	}
	if i == 0 {
		return
	}
	b.Times = b.Times[i:]
	if i < len(b.UpEvents) {
		b.UpEvents = b.UpEvents[i:]
	} else {
		b.UpEvents = nil
	}
	if i < len(b.DownEvents) {
		b.DownEvents = b.DownEvents[i:]
	} else {
		b.DownEvents = nil
	}
}

func beaconKey(client, server string, port uint16) string {
	return client + "|" + server + fmt.Sprintf("|%d", port)
}

func external(ip netip.Addr) bool {
	return ip.IsValid() && !nonPublic(ip)
}

// nonPublic 覆盖 RFC1918、CGNAT、回环、链路本地、组播、保留段和文档网段。
// netip.Addr.IsPrivate() 不包含 100.64.0.0/10；如果不单独处理，Tailscale、
// 运营商 CGNAT 等地址会被当成公网 C2 目标。
func nonPublic(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip.Is4() {
		o := ip.As4()
		switch {
		case o[0] == 0:
			return true
		case o[0] == 100 && o[1] >= 64 && o[1] <= 127: // 100.64.0.0/10 CGNAT
			return true
		case o[0] == 192 && o[1] == 0 && o[2] == 0: // 192.0.0.0/24
			return true
		case o[0] == 192 && o[1] == 0 && o[2] == 2: // 192.0.2.0/24 TEST-NET-1
			return true
		case o[0] == 198 && (o[1] == 18 || o[1] == 19): // 198.18.0.0/15
			return true
		case o[0] == 198 && o[1] == 51 && o[2] == 100: // 198.51.100.0/24 TEST-NET-2
			return true
		case o[0] == 203 && o[1] == 0 && o[2] == 113: // 203.0.113.0/24 TEST-NET-3
			return true
		case o[0] >= 240: // 240.0.0.0/4 保留/广播
			return true
		}
		return false
	}
	if ip.Is6() {
		b := ip.As16()
		// 2001:db8::/32 文档网段
		if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8 {
			return true
		}
	}
	return false
}

func private(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

func benignSNI(sni string, allow []string) bool {
	sni = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(sni)), ".")
	for _, a := range allow {
		a = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a)), ".")
		if a == "" {
			continue
		}
		if sni == a || strings.HasSuffix(sni, "."+a) {
			return true
		}
	}
	return false
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

type Top struct {
	Client       string `json:"client"`
	Server       string `json:"server,omitempty"`
	Port         uint16 `json:"port,omitempty"`
	SNI          string `json:"sni,omitempty"`
	Score        int    `json:"score"`
	Reason       string `json:"reason,omitempty"`
	Count        int    `json:"count,omitempty"`
	ServerName   string `json:"server_name,omitempty"`
	ServerISP    string `json:"server_isp,omitempty"`
	ServerRegion string `json:"server_region,omitempty"`
	ServerCity   string `json:"server_city,omitempty"`
}

type ReputationTop struct {
	Server       string    `json:"server"`
	SNI          string    `json:"sni,omitempty"`
	Score        int       `json:"score"`
	Events       int       `json:"events"`
	Last         time.Time `json:"last"`
	ServerName   string    `json:"server_name,omitempty"`
	ServerISP    string    `json:"server_isp,omitempty"`
	ServerRegion string    `json:"server_region,omitempty"`
	ServerCity   string    `json:"server_city,omitempty"`
}

type BanTop struct {
	Server       string    `json:"server"`
	SNI          string    `json:"sni,omitempty"`
	Reason       string    `json:"reason,omitempty"`
	Since        time.Time `json:"since"`
	Until        time.Time `json:"until"`
	ServerName   string    `json:"server_name,omitempty"`
	ServerISP    string    `json:"server_isp,omitempty"`
	ServerRegion string    `json:"server_region,omitempty"`
	ServerCity   string    `json:"server_city,omitempty"`
}

type Status struct {
	Running             bool            `json:"running"`
	Enabled             bool            `json:"enabled"`
	Engine              string          `json:"engine"`
	Mode                string          `json:"mode"`
	WindowSec           int             `json:"window_sec"`
	Flows               uint64          `json:"flows"`
	Beacons             uint64          `json:"beacons"`
	Alerts              uint64          `json:"alerts"`
	Suppressed          uint64          `json:"suppressed"`
	Clients             int             `json:"clients"`
	Top                 []Top           `json:"top"`
	Reputation          []ReputationTop `json:"reputation,omitempty"`
	ReputationCount     int             `json:"reputation_count"`
	BlockEnabled        bool            `json:"block_enabled"`
	BlockTTL            int             `json:"block_ttl_sec"`
	BlockThreshold      int             `json:"block_threshold"`
	BlockScore          int             `json:"block_min_score"`
	BlockMinEvents      int             `json:"block_min_events"`
	AllowCloudPeriodic  bool            `json:"allow_cloud_periodic"`
	BlockMinBytes       uint64          `json:"block_min_bytes"`
	BlockMinUploadBytes uint64          `json:"block_min_upload_bytes"`
	Bans                uint64          `json:"bans"`
	BlockErrors         uint64          `json:"block_errors"`
	ActiveBans          []BanTop        `json:"active_bans,omitempty"`
	StartedAt           time.Time       `json:"started_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
	Note                string          `json:"note,omitempty"`
}

func (m *Monitor) serverInfo(server string) ipinfo.Info {
	if m == nil || m.cfg.IPInfo == nil {
		return ipinfo.Info{}
	}
	return m.cfg.IPInfo.Lookup(server)
}

func (m *Monitor) Status() Status {
	if m == nil {
		return Status{Running: false, Enabled: false, UpdatedAt: time.Now()}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	mode := "shadow"
	if m.cfg.BlockEnabled && m.cfg.Blocker != nil {
		mode = "block"
	}
	st := Status{
		Running:             m.cfg.Enabled,
		Enabled:             m.cfg.Enabled,
		Engine:              "c2-beacon",
		Mode:                mode,
		WindowSec:           int(m.cfg.Window.Seconds()),
		Flows:               m.flows,
		Beacons:             m.beaconN,
		Alerts:              m.alerts,
		Suppressed:          m.suppressed,
		Clients:             len(m.clients),
		ReputationCount:     len(m.reps),
		BlockEnabled:        m.cfg.BlockEnabled && m.cfg.Blocker != nil,
		BlockTTL:            int(m.cfg.BlockTTL.Seconds()),
		BlockThreshold:      m.cfg.BlockThreshold,
		BlockScore:          m.cfg.BlockScore,
		BlockMinEvents:      m.cfg.BlockMinEvents,
		AllowCloudPeriodic:  m.cfg.AllowCloudPeriodic,
		BlockMinBytes:       m.cfg.BlockMinBytes,
		BlockMinUploadBytes: m.cfg.BlockMinUploadBytes,
		Bans:                m.blockedN,
		BlockErrors:         m.blockErrs,
		StartedAt:           m.started,
		UpdatedAt:           time.Now(),
	}
	for _, b := range m.beacons {
		if b.Score < 60 {
			continue
		}
		info := m.serverInfo(b.Server)
		st.Top = append(st.Top, Top{
			Client:       b.Client,
			Server:       b.Server,
			Port:         b.Port,
			SNI:          b.SNI,
			Score:        b.Score,
			Reason:       b.Reason,
			Count:        len(b.Times),
			ServerName:   info.Label(),
			ServerISP:    info.ISP,
			ServerRegion: info.Province,
			ServerCity:   info.City,
		})
	}
	sort.Slice(st.Top, func(i, j int) bool {
		if st.Top[i].Score != st.Top[j].Score {
			return st.Top[i].Score > st.Top[j].Score
		}
		return st.Top[i].Count > st.Top[j].Count
	})
	if len(st.Top) > 8 {
		st.Top = st.Top[:8]
	}
	for _, r := range m.reps {
		if r.Score < 50 {
			continue
		}
		info := m.serverInfo(r.Server)
		st.Reputation = append(st.Reputation, ReputationTop{
			Server: r.Server, SNI: r.SNI, Score: r.Score, Events: r.Events, Last: r.Last,
			ServerName: info.Label(), ServerISP: info.ISP, ServerRegion: info.Province, ServerCity: info.City,
		})
	}
	sort.Slice(st.Reputation, func(i, j int) bool {
		if st.Reputation[i].Score != st.Reputation[j].Score {
			return st.Reputation[i].Score > st.Reputation[j].Score
		}
		return st.Reputation[i].Events > st.Reputation[j].Events
	})
	if len(st.Reputation) > 8 {
		st.Reputation = st.Reputation[:8]
	}
	now := time.Now()
	for k, b := range m.bans {
		if !now.Before(b.Until) {
			delete(m.bans, k)
			continue
		}
		info := m.serverInfo(b.Server)
		st.ActiveBans = append(st.ActiveBans, BanTop{
			Server: b.Server, SNI: b.SNI, Reason: b.Reason, Since: b.Since, Until: b.Until,
			ServerName: info.Label(), ServerISP: info.ISP, ServerRegion: info.Province, ServerCity: info.City,
		})
	}
	sort.Slice(st.ActiveBans, func(i, j int) bool { return st.ActiveBans[i].Until.Before(st.ActiveBans[j].Until) })
	if len(st.ActiveBans) > 8 {
		st.ActiveBans = st.ActiveBans[:8]
	}
	return st
}

func (m *Monitor) Flush() {
	if m == nil || !m.cfg.Enabled || m.cfg.StatusPath == "" {
		return
	}
	m.flushMu.Lock()
	defer m.flushMu.Unlock()
	st := m.Status()
	b, err := json.MarshalIndent(&st, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(m.cfg.StatusPath), 0o755); err != nil {
		return
	}
	tmp := m.cfg.StatusPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, m.cfg.StatusPath)
}
