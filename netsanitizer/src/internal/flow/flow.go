package flow

import (
	"bytes"
	"container/heap"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"
)

// Config P0 观察引擎参数。所有采集只读，不做任何拦截。
type Config struct {
	Iface     string
	Interval  time.Duration
	TCPIdle   time.Duration
	UDPIdle   time.Duration
	MaxFlows  int
	MaxOutput int
	OutDir    string
	// QUICSniff 只在 quic_mode=sniff 时开启：旁路解析 UDP/443 的 QUIC Initial，
	// 提取 SNI 写文件；不参与拦截，也不影响 P0 原有流统计。
	QUICSniff bool
}

// Packet 是解析后的 L3/L4 元数据；不保存载荷。
type Packet struct {
	Time     time.Time
	Iface    string
	SrcIP    [16]byte
	DstIP    [16]byte
	Family   byte // 4 / 6
	SrcPort  uint16
	DstPort  uint16
	Proto    byte // 6 TCP / 17 UDP
	Length   uint32
	TCPFlags byte
	SrcLAN   bool // 源地址属于采集接口所在网段
	DstLAN   bool // 目的地址属于采集接口所在网段
	// Payload 只在 UDP/443 上填充，指向 capture 的临时缓冲；调用方不得保留。
	// P0 默认不使用它；quic_mode=sniff 时用于旁路解析 QUIC Initial。
	Payload []byte
	// SNI 是 TCP/443 TLS ClientHello 中解析出的目标域名，仅用于观察/DFI 标签。
	SNI string
}

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10
)

// TCPFlags 只统计握手/结束相关标志，用于识别短连接与异常流。
type TCPFlags struct {
	SYN uint64 `json:"syn"`
	FIN uint64 `json:"fin"`
	RST uint64 `json:"rst"`
}

// PacketSample 是流开头若干包的形状样本，供后续特征/模型使用。
type PacketSample struct {
	Dir      string `json:"dir"` // up=客户端到服务端，down=服务端到客户端
	Len      uint32 `json:"len"`
	OffsetMS int64  `json:"offset_ms"`
}

// Record 是一条可写入 JSONL/最新快照的流记录。
type Record struct {
	ID         string    `json:"id"`
	State      string    `json:"state"` // active / closed
	Iface      string    `json:"iface"`
	Client     string    `json:"client"`
	ClientPort uint16    `json:"client_port"`
	Server     string    `json:"server"`
	ServerPort uint16    `json:"server_port"`
	Proto      string    `json:"proto"`
	SNI        string    `json:"sni,omitempty"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	DurationMS int64     `json:"duration_ms"`

	Packets     uint64 `json:"packets"`
	Bytes       uint64 `json:"bytes"`
	UpPackets   uint64 `json:"up_packets"`
	DownPackets uint64 `json:"down_packets"`
	UpBytes     uint64 `json:"up_bytes"`
	DownBytes   uint64 `json:"down_bytes"`

	PktLenBins   [8]uint64      `json:"pkt_len_bins"`
	IATBins      [8]uint64      `json:"iat_bins"`
	Bursts       uint64         `json:"bursts"`
	DirSwitches  uint64         `json:"dir_switches"`
	MaxGapMS     int64          `json:"max_gap_ms"`
	TCPFlags     TCPFlags       `json:"tcp_flags"`
	FirstPackets []PacketSample `json:"first_packets,omitempty"`
}

type key struct {
	family byte
	a, b   [16]byte
	pa, pb uint16
	proto  byte
}

type flow struct {
	key           key
	iface         string
	client        [16]byte
	clientPort    uint16
	server        [16]byte
	serverPort    uint16
	family        byte
	proto         byte
	first, last   time.Time
	packets       uint64
	bytes         uint64
	upPackets     uint64
	downPackets   uint64
	upBytes       uint64
	downBytes     uint64
	pktLenBins    [8]uint64
	iatBins       [8]uint64
	bursts        uint64
	dirSwitches   uint64
	maxGap        time.Duration
	lastUp        bool
	lastDirSet    bool
	syn, fin, rst uint64
	samples       []PacketSample
	sni           string
}

// topByBytes 是快照用的最小堆：堆顶是当前 top-N 里最差的一条流。
// 只对候选流做比较，不在锁内为所有流生成 Record。
type topByBytes []*flow

func (h topByBytes) Len() int { return len(h) }
func (h topByBytes) Less(i, j int) bool {
	if h[i].bytes != h[j].bytes {
		return h[i].bytes < h[j].bytes
	}
	return h[i].last.Before(h[j].last)
}
func (h topByBytes) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *topByBytes) Push(x any)   { *h = append(*h, x.(*flow)) }
func (h *topByBytes) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	*h = old[:n-1]
	return x
}

type evictItem struct {
	k key
	f *flow
}

// oldestByLast 是淘汰用的最大堆：堆顶是「要保留的最老流」里最新的那条。
type oldestByLast []evictItem

func (h oldestByLast) Len() int { return len(h) }
func (h oldestByLast) Less(i, j int) bool {
	return h[i].f.last.After(h[j].f.last)
}
func (h oldestByLast) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *oldestByLast) Push(x any)   { *h = append(*h, x.(evictItem)) }
func (h *oldestByLast) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	*h = old[:n-1]
	return x
}

// Table 是进程内 LRU-ish 流表；每次快照/过期时加锁，采集热路径不阻塞。
type Table struct {
	mu       sync.Mutex
	flows    map[key]*flow
	maxFlows int
	tcpIdle  time.Duration
	udpIdle  time.Duration
}

func NewTable(cfg Config) *Table {
	max := cfg.MaxFlows
	if max <= 0 {
		max = 50000
	}
	tcpIdle := cfg.TCPIdle
	if tcpIdle <= 0 {
		tcpIdle = 3 * time.Minute
	}
	udpIdle := cfg.UDPIdle
	if udpIdle <= 0 {
		udpIdle = 30 * time.Second
	}
	return &Table{
		flows:    make(map[key]*flow),
		maxFlows: max,
		tcpIdle:  tcpIdle,
		udpIdle:  udpIdle,
	}
}

func endpointLess(a [16]byte, ap uint16, b [16]byte, bp uint16) bool {
	if c := bytes.Compare(a[:], b[:]); c != 0 {
		return c < 0
	}
	return ap < bp
}

func makeKey(p Packet) key {
	a, b, pa, pb := p.SrcIP, p.DstIP, p.SrcPort, p.DstPort
	if !endpointLess(a, pa, b, pb) {
		a, b, pa, pb = b, a, pb, pa
	}
	return key{family: p.Family, a: a, b: b, pa: pa, pb: pb, proto: p.Proto}
}

func ipString(ip [16]byte, family byte) string {
	if family == 4 {
		return fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3])
	}
	// 必须和 dnsstrip/traffic 的反查键一致：Go 的标准压缩形式
	// (2001:db8::1)，不能输出未压缩的 16 组十六进制。
	return net.IP(ip[:]).String()
}

func protoName(p byte) string {
	if p == 6 {
		return "tcp"
	}
	if p == 17 {
		return "udp"
	}
	return fmt.Sprintf("ip-%d", p)
}

func packetLenBin(n uint32) int {
	switch {
	case n < 64:
		return 0
	case n < 128:
		return 1
	case n < 256:
		return 2
	case n < 512:
		return 3
	case n < 1024:
		return 4
	case n < 1280:
		return 5
	case n < 1500:
		return 6
	default:
		return 7
	}
}

func iatBin(d time.Duration) int {
	switch {
	case d < time.Millisecond:
		return 0
	case d < 5*time.Millisecond:
		return 1
	case d < 20*time.Millisecond:
		return 2
	case d < 100*time.Millisecond:
		return 3
	case d < 500*time.Millisecond:
		return 4
	case d < time.Second:
		return 5
	case d < 2*time.Second:
		return 6
	default:
		return 7
	}
}

func newFlow(p Packet) *flow {
	clientIP, clientPort := p.SrcIP, p.SrcPort
	serverIP, serverPort := p.DstIP, p.DstPort
	// 如果首个包是 SYN-ACK（例如抓包错过 SYN），把源端纠正为服务端。
	if p.Proto == 6 && p.TCPFlags&tcpSYN != 0 && p.TCPFlags&tcpACK != 0 {
		clientIP, clientPort, serverIP, serverPort = serverIP, serverPort, clientIP, clientPort
	} else if p.DstLAN && !p.SrcLAN {
		// 服务端先发包（UDP/DNS 应答、错过 SYN 的 TCP 数据、端口映射回包）：
		// 目的端才是 LAN 客户端，否则 client 会被写成公网服务器。
		clientIP, clientPort, serverIP, serverPort = serverIP, serverPort, clientIP, clientPort
	}
	return &flow{
		key:        makeKey(p),
		iface:      p.Iface,
		client:     clientIP,
		clientPort: clientPort,
		server:     serverIP,
		serverPort: serverPort,
		family:     p.Family,
		proto:      p.Proto,
		first:      p.Time,
		last:       p.Time,
	}
}

func (f *flow) add(p Packet) {
	up := p.SrcIP == f.client && p.SrcPort == f.clientPort
	if f.sni == "" && p.SNI != "" {
		f.sni = p.SNI
	}
	if f.packets > 0 {
		gap := p.Time.Sub(f.last)
		if gap > 0 {
			f.iatBins[iatBin(gap)]++
			if gap > f.maxGap {
				f.maxGap = gap
			}
			if gap > 200*time.Millisecond {
				f.bursts++
			}
		}
		if f.lastDirSet && up != f.lastUp {
			f.dirSwitches++
		}
	}
	if f.packets == 0 {
		f.bursts = 1
	}
	f.lastUp = up
	f.lastDirSet = true
	f.last = p.Time
	f.packets++
	f.bytes += uint64(p.Length)
	f.pktLenBins[packetLenBin(p.Length)]++
	if up {
		f.upPackets++
		f.upBytes += uint64(p.Length)
	} else {
		f.downPackets++
		f.downBytes += uint64(p.Length)
	}
	if p.Proto == 6 {
		if p.TCPFlags&tcpSYN != 0 {
			f.syn++
		}
		if p.TCPFlags&tcpFIN != 0 {
			f.fin++
		}
		if p.TCPFlags&tcpRST != 0 {
			f.rst++
		}
	}
	if len(f.samples) < 16 {
		dir := "down"
		if up {
			dir = "up"
		}
		f.samples = append(f.samples, PacketSample{
			Dir:      dir,
			Len:      p.Length,
			OffsetMS: p.Time.Sub(f.first).Milliseconds(),
		})
	}
}

func (f *flow) record(state string, now time.Time, withSamples bool) Record {
	first := f.first
	last := f.last
	dur := last.Sub(first).Milliseconds()
	if dur < 0 {
		dur = 0
	}
	flags := TCPFlags{SYN: f.syn, FIN: f.fin, RST: f.rst}
	client := ipString(f.client, f.family)
	server := ipString(f.server, f.family)
	proto := protoName(f.proto)
	r := Record{
		ID:          fmt.Sprintf("%s:%d>%s:%d/%s", client, f.clientPort, server, f.serverPort, proto),
		State:       state,
		Iface:       f.iface,
		Client:      client,
		ClientPort:  f.clientPort,
		Server:      server,
		ServerPort:  f.serverPort,
		Proto:       proto,
		SNI:         f.sni,
		FirstSeen:   first,
		LastSeen:    last,
		DurationMS:  dur,
		Packets:     f.packets,
		Bytes:       f.bytes,
		UpPackets:   f.upPackets,
		DownPackets: f.downPackets,
		UpBytes:     f.upBytes,
		DownBytes:   f.downBytes,
		PktLenBins:  f.pktLenBins,
		IATBins:     f.iatBins,
		Bursts:      f.bursts,
		DirSwitches: f.dirSwitches,
		MaxGapMS:    f.maxGap.Milliseconds(),
		TCPFlags:    flags,
	}
	if withSamples && len(f.samples) > 0 {
		r.FirstPackets = append([]PacketSample(nil), f.samples...)
	}
	return r
}

func (t *Table) Add(p Packet) {
	k := makeKey(p)
	t.mu.Lock()
	f := t.flows[k]
	if f == nil {
		f = newFlow(p)
		t.flows[k] = f
	}
	f.add(p)
	t.mu.Unlock()
}

// Expire 关闭空闲流并返回 closed 记录；同时按 maxFlows 淘汰最老的流。
func (t *Table) Expire(now time.Time) []Record {
	t.mu.Lock()
	defer t.mu.Unlock()
	var closed []Record
	for k, f := range t.flows {
		idle := t.tcpIdle
		if f.proto == 17 {
			idle = t.udpIdle
		}
		if now.Sub(f.last) >= idle {
			closed = append(closed, f.record("closed", now, true))
			delete(t.flows, k)
		}
	}
	// 超过 maxFlows 时一次性选出最老的 excess 条，避免原来「每删一条扫全表」的 O(n²)。
	if excess := len(t.flows) - t.maxFlows; excess > 0 {
		h := make(oldestByLast, 0, excess)
		for k, f := range t.flows {
			it := evictItem{k: k, f: f}
			if h.Len() < excess {
				heap.Push(&h, it)
				continue
			}
			if f.last.Before(h[0].f.last) {
				h[0] = it
				heap.Fix(&h, 0)
			}
		}
		for h.Len() > 0 {
			it := heap.Pop(&h).(evictItem)
			closed = append(closed, it.f.record("closed", now, true))
			delete(t.flows, it.k)
		}
	}
	return closed
}

// Snapshot 返回按总字节降序的活跃流；total 是快照前的全部活跃流数。
func (t *Table) Snapshot(max int) (int, []Record, time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	total := len(t.flows)
	if max <= 0 || total <= max {
		recs := make([]Record, 0, total)
		for _, f := range t.flows {
			recs = append(recs, f.record("active", now, false))
		}
		sort.Slice(recs, func(i, j int) bool {
			if recs[i].Bytes != recs[j].Bytes {
				return recs[i].Bytes > recs[j].Bytes
			}
			return recs[i].LastSeen.After(recs[j].LastSeen)
		})
		return total, recs, now
	}
	// 只保留 top-N 的候选流，最后才为它们生成 Record；避免为几万条流
	// 逐个格式化 IP/字符串并在锁内做全表排序。
	h := make(topByBytes, 0, max)
	for _, f := range t.flows {
		if h.Len() < max {
			heap.Push(&h, f)
			continue
		}
		if f.bytes > h[0].bytes || (f.bytes == h[0].bytes && f.last.After(h[0].last)) {
			h[0] = f
			heap.Fix(&h, 0)
		}
	}
	recs := make([]Record, 0, h.Len())
	for _, f := range h {
		recs = append(recs, f.record("active", now, false))
	}
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].Bytes != recs[j].Bytes {
			return recs[i].Bytes > recs[j].Bytes
		}
		return recs[i].LastSeen.After(recs[j].LastSeen)
	})
	return total, recs, now
}

// Active 返回当前活跃流数量，供状态文件使用。
func (t *Table) Active() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.flows)
}
