package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"strings"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/sniblock"
)

// labelLoader 把 block-events.jsonl 从“每轮全量重读”改为“首次全量 + 之后 tail”。
// 当前文件缩小时视为轮转，重置 offset 并重读 .1 和当前文件；DNS/QUIC map
// 只在 size/mtime 变化时重建 hostByIP，避免每秒解析 1.6MB JSONL。
type labelLoader struct {
	blockPath string
	dnsPath   string
	quicPath  string
	sniPath   string

	labels   labelSet
	blockOff int64
	init     bool

	dnsSize  int64
	dnsMod   time.Time
	quicSize int64
	quicMod  time.Time
	sniMod   time.Time
}

func newLabelLoader(block, dns, quic, sni string) *labelLoader {
	l := &labelLoader{blockPath: block, dnsPath: dns, quicPath: quic, sniPath: sni}
	l.bootstrap()
	l.init = true
	return l
}

func (l *labelLoader) current() labelSet { return l.labels }

func (l *labelLoader) bootstrap() {
	l.labels = loadLabels(l.blockPath, l.dnsPath, l.quicPath, l.sniPath)
	l.blockOff = 0
	if st, err := os.Stat(l.blockPath); err == nil {
		l.blockOff = st.Size()
	}
	if st, err := os.Stat(l.dnsPath); err == nil {
		l.dnsSize, l.dnsMod = st.Size(), st.ModTime()
	}
	if st, err := os.Stat(l.quicPath); err == nil {
		l.quicSize, l.quicMod = st.Size(), st.ModTime()
	}
	if st, err := os.Stat(l.sniPath); err == nil {
		l.sniMod = st.ModTime()
	}
}

// refresh 返回同一个 labelSet 的可复制快照。blocked 是累积集合，hostByIP
// 在 DNS/QUIC 文件变化时重建；调用方只读，不做原地修改。
func (l *labelLoader) refresh() labelSet {
	if !l.init {
		l.bootstrap()
		l.init = true
		return l.labels
	}
	st, err := os.Stat(l.blockPath)
	if err == nil {
		if st.Size() < l.blockOff {
			// 轮转/截断：旧文件已变成 .1，重新做一次全量，避免 offset 越界。
			l.bootstrap()
		} else if st.Size() > l.blockOff {
			l.tailBlock(st.Size())
		}
	}
	changed := false
	if st, err := os.Stat(l.dnsPath); err == nil && (st.Size() != l.dnsSize || !st.ModTime().Equal(l.dnsMod)) {
		l.dnsSize, l.dnsMod, changed = st.Size(), st.ModTime(), true
	}
	if st, err := os.Stat(l.quicPath); err == nil && (st.Size() != l.quicSize || !st.ModTime().Equal(l.quicMod)) {
		l.quicSize, l.quicMod, changed = st.Size(), st.ModTime(), true
	}
	if st, err := os.Stat(l.sniPath); err == nil && !st.ModTime().Equal(l.sniMod) {
		if set, _ := sniblock.Load(l.sniPath); set != nil {
			l.labels.sni = set
		}
		l.sniMod = st.ModTime()
	}
	if changed {
		l.reloadHostMaps()
	}
	return l.labels
}

func (l *labelLoader) tailBlock(size int64) {
	f, err := os.Open(l.blockPath)
	if err != nil {
		return
	}
	defer f.Close()
	if _, err := f.Seek(l.blockOff, io.SeekStart); err != nil {
		return
	}
	br := bufio.NewReaderSize(f, 64*1024)
	for {
		line, err := br.ReadString('\n')
		if len(line) == 0 && err != nil {
			break
		}
		// 只消费以换行结束的完整行；最后半行下一轮继续读。
		if !strings.HasSuffix(line, "\n") {
			break
		}
		l.blockOff += int64(len(line))
		l.addBlockJSON([]byte(line))
		if err != nil {
			break
		}
	}
}

func (l *labelLoader) addBlockJSON(b []byte) {
	var ev struct {
		Host   string `json:"host"`
		Kind   string `json:"kind"`
		Engine string `json:"engine"`
	}
	if json.Unmarshal(b, &ev) != nil {
		return
	}
	if ev.Host == "" || ev.Kind == "css" || ev.Kind == "semantic" || ev.Engine == "dfi" {
		return
	}
	if l.labels.blocked == nil {
		l.labels.blocked = map[string]bool{}
	}
	l.labels.blocked[strings.ToLower(strings.TrimSuffix(ev.Host, "."))] = true
}

func (l *labelLoader) reloadHostMaps() {
	hostByIP := map[string][]string{}
	add := func(ip, host string) {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if ip == "" || host == "" {
			return
		}
		for _, old := range hostByIP[ip] {
			if old == host {
				return
			}
		}
		hostByIP[ip] = append(hostByIP[ip], host)
	}
	var hostCount int
	var updated time.Time
	if l.dnsPath != "" {
		if b, err := os.ReadFile(l.dnsPath); err == nil {
			var m struct {
				UpdatedAt time.Time           `json:"updated_at"`
				Hosts     map[string][]string `json:"hosts"`
			}
			if json.Unmarshal(b, &m) == nil {
				updated = m.UpdatedAt
				hostCount = len(m.Hosts)
				for host, ips := range m.Hosts {
					for _, ip := range ips {
						add(ip, host)
					}
				}
			}
		}
	}
	if l.quicPath != "" {
		if b, err := os.ReadFile(l.quicPath); err == nil {
			var m struct {
				Hosts map[string][]string `json:"hosts"`
			}
			if json.Unmarshal(b, &m) == nil {
				for ip, names := range m.Hosts {
					for _, host := range names {
						add(ip, host)
					}
				}
			}
		}
	}
	l.labels.hostByIP = hostByIP
	l.labels.hostCount = hostCount
	if !updated.IsZero() {
		l.labels.updated = updated
	}
}
