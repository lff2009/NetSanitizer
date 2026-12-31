package dfi

import (
	"math"
	"time"
)

// HostStats 是同一 host 在短窗口内的跨流聚合特征。DFI 只看到 P0 输出的
// Top 流，不是全量流，因此这里是“已观察到的行为”，不是绝对流量统计。
type HostStats struct {
	Flows   uint64
	Clients uint64
	IPs     uint64
}

type hostWindowState struct {
	flows   map[string]time.Time
	clients map[string]time.Time
	ips     map[string]time.Time
	last    time.Time
}

// HostContext 维护 host 在 window 内的去重流/客户端/服务端 IP 数量。
// 用于把“单流形状”升级为“域名在会话里的复用程度”，帮助区分内容 CDN
// 与反复出现的广告/埋点域名。
type HostContext struct {
	window   time.Duration
	maxHosts int
	hosts    map[string]*hostWindowState
	lastTrim time.Time
	observes uint64
}

func NewHostContext(window time.Duration, maxHosts int) *HostContext {
	if window <= 0 {
		window = 60 * time.Second
	}
	if maxHosts <= 0 {
		maxHosts = 2048
	}
	return &HostContext{
		window:   window,
		maxHosts: maxHosts,
		hosts:    make(map[string]*hostWindowState),
	}
}

func (h *HostContext) Observe(host, client, ip, id string, now time.Time) HostStats {
	if h == nil || host == "" {
		return HostStats{}
	}
	if now.IsZero() {
		now = time.Now()
	}
	h.observes++
	if h.lastTrim.IsZero() || now.Sub(h.lastTrim) >= h.window || len(h.hosts) > h.maxHosts {
		h.trim(now)
		h.lastTrim = now
	}
	st := h.hosts[host]
	if st == nil {
		if len(h.hosts) >= h.maxHosts {
			h.evictOldest()
		}
		st = &hostWindowState{
			flows:   make(map[string]time.Time),
			clients: make(map[string]time.Time),
			ips:     make(map[string]time.Time),
		}
		h.hosts[host] = st
	}
	if id == "" {
		id = client + "|" + ip
	}
	st.flows[id] = now
	if client != "" {
		st.clients[client] = now
	}
	if ip != "" {
		st.ips[ip] = now
	}
	st.last = now
	h.trimHost(st, now)
	return HostStats{
		Flows:   uint64(len(st.flows)),
		Clients: uint64(len(st.clients)),
		IPs:     uint64(len(st.ips)),
	}
}

func (h *HostContext) trim(now time.Time) {
	cutoff := now.Add(-h.window)
	for host, st := range h.hosts {
		if st.last.Before(cutoff) {
			delete(h.hosts, host)
			continue
		}
		h.trimHost(st, now)
	}
}

func (h *HostContext) trimHost(st *hostWindowState, now time.Time) {
	cutoff := now.Add(-h.window)
	for k, t := range st.flows {
		if t.Before(cutoff) {
			delete(st.flows, k)
		}
	}
	for k, t := range st.clients {
		if t.Before(cutoff) {
			delete(st.clients, k)
		}
	}
	for k, t := range st.ips {
		if t.Before(cutoff) {
			delete(st.ips, k)
		}
	}
}

func (h *HostContext) evictOldest() {
	var oldestHost string
	var oldest time.Time
	for host, st := range h.hosts {
		if oldestHost == "" || st.last.Before(oldest) {
			oldestHost, oldest = host, st.last
		}
	}
	if oldestHost != "" {
		delete(h.hosts, oldestHost)
	}
}

// AddHostFeatures 把跨流聚合压到 0..1，避免线性模型被绝对计数支配。
func AddHostFeatures(x map[string]float64, s HostStats) {
	x["h:flows"] = clamp01(math.Log1p(float64(s.Flows)) / 4)
	x["h:clients"] = clamp01(math.Log1p(float64(s.Clients)) / 3)
	x["h:ips"] = clamp01(math.Log1p(float64(s.IPs)) / 3)
	if s.Flows >= 2 {
		x["h:repeat"] = 1
	}
	if s.Flows > 0 {
		// 同一 host 的流/客户端/IP 比例：广告 SDK 常见“多客户端复用少量
		// 固定 IP”，内容 CDN 则相反。压到 0..1，避免绝对计数支配线性模型。
		x["h:clients_per_flow"] = clamp01(float64(s.Clients) / float64(s.Flows))
		x["h:ips_per_flow"] = clamp01(float64(s.IPs) / float64(s.Flows))
	}
}
