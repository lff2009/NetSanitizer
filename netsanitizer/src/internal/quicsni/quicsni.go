// Package quicsni 从 QUIC Initial 包里旁路提取 TLS ClientHello 的 SNI。
// 它不终止 QUIC，也不解密后续载荷，只供观察/诊断和 DFI 主机标注使用。
package quicsni

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/sni"
)

var errNotInitial = errors.New("not initial")

const (
	version1 = 0x00000001
	version2 = 0x6b3343cf
	maxEvent = 64 * 1024 * 1024
)

var (
	saltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	saltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

// Initial 是解出的 QUIC Initial 中与 SNI 有关的最小结果。
type Initial struct {
	Version     uint32
	DCID        []byte
	SCID        []byte
	CryptoOff   uint64
	Crypto      []byte
	PacketBytes int
}

type flowKey struct {
	family byte
	client [16]byte
	server [16]byte
	sport  uint16
	dport  uint16
	dcid   string
}

type stream struct {
	data    []byte
	emitted bool
	seen    time.Time
}

type hostEntry struct {
	sni  string
	seen time.Time
}

// Status 是旁路 sniff 的计数器，会写进 P0 status.json 的 quic_sni 字段。
type Status struct {
	Packets     uint64    `json:"packets"`
	Initials    uint64    `json:"initials"`
	Parsed      uint64    `json:"parsed"`
	WithSNI     uint64    `json:"with_sni"`
	ECH         uint64    `json:"ech"`
	Ignored     uint64    `json:"ignored"`
	ParseErrors uint64    `json:"parse_errors"`
	Hosts       int       `json:"hosts"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type event struct {
	Time    time.Time `json:"time"`
	Client  string    `json:"client"`
	Server  string    `json:"server"`
	SrcPort uint16    `json:"src_port"`
	DstPort uint16    `json:"dst_port"`
	SNI     string    `json:"sni"`
	ECH     bool      `json:"ech"`
	Version uint32    `json:"version"`
	DCID    string    `json:"dcid"`
}

type mapDoc struct {
	UpdatedAt time.Time           `json:"updated_at"`
	Hosts     map[string][]string `json:"hosts"`
}

// Sniffer 维护按 4 元组和 DCID 分开的 CRYPTO 重组缓冲。
type Sniffer struct {
	dir     string
	log     *log.Logger
	mu      sync.Mutex
	streams map[flowKey]*stream
	hosts   map[string]hostEntry

	stat Status
}

func New(dir string, logger *log.Logger) (*Sniffer, error) {
	if dir == "" {
		dir = "/tmp/netsanitizer-flow"
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = log.Default()
	}
	return &Sniffer{
		dir:     dir,
		log:     logger,
		streams: map[flowKey]*stream{},
		hosts:   map[string]hostEntry{},
	}, nil
}

func ipString(ip [16]byte, family byte) string {
	if family == 4 {
		return net.IP(ip[:4]).String()
	}
	return net.IP(ip[:]).String()
}

func (s *Sniffer) Observe(src, dst [16]byte, family byte, sport, dport uint16, srcLAN, dstLAN bool, payload []byte, at time.Time) {
	if len(payload) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// 只处理客户端 -> 服务端的 UDP/443；反向 Initial 不是客户端握手。
	if dport != 443 || !srcLAN || dstLAN {
		return
	}
	init, err := ParseInitial(payload)
	if err != nil {
		s.stat.Packets++
		if errors.Is(err, errNotInitial) {
			s.stat.Ignored++
		} else {
			s.stat.ParseErrors++
		}
		return
	}
	s.stat.Packets++
	s.stat.Initials++

	key := flowKey{
		family: family,
		client: src,
		server: dst,
		sport:  sport,
		dport:  dport,
		dcid:   hex.EncodeToString(init.DCID),
	}
	st := s.streams[key]
	if st == nil {
		st = &stream{}
		s.streams[key] = st
	}
	st.seen = at
	if init.CryptoOff > uint64(len(st.data)) {
		// 正常 Initial 从 offset 0 开始；异常偏移不猜，直接丢弃。
		return
	}
	need := int(init.CryptoOff) + len(init.Crypto)
	if need > 64*1024 {
		return
	}
	if need > len(st.data) {
		st.data = append(st.data, make([]byte, need-len(st.data))...)
	}
	copy(st.data[int(init.CryptoOff):], init.Crypto)

	if st.emitted || len(st.data) < 4 {
		return
	}
	if st.data[0] != 1 {
		return
	}
	hsLen := 4 + int(be24(st.data[1:4]))
	if hsLen > len(st.data) {
		return
	}
	info := sni.ParseClientHello(st.data[:hsLen])
	st.emitted = true
	s.stat.Parsed++
	if info.SNI != "" {
		s.stat.WithSNI++
	}
	if info.ECH {
		s.stat.ECH++
	}
	if info.SNI == "" && !info.ECH {
		return
	}
	host := strings.ToLower(strings.TrimSuffix(info.SNI, "."))
	if host != "" {
		s.hosts[ipString(dst, family)] = hostEntry{sni: host, seen: at}
	}
	ev := event{
		Time:    at,
		Client:  ipString(src, family),
		Server:  ipString(dst, family),
		SrcPort: sport,
		DstPort: dport,
		SNI:     host,
		ECH:     info.ECH,
		Version: init.Version,
		DCID:    key.dcid,
	}
	if err := s.appendEvent(ev); err != nil {
		s.log.Printf("quic-sni append: %v", err)
	}
}

func (s *Sniffer) appendEvent(ev event) error {
	path := filepath.Join(s.dir, "quic-sni.jsonl")
	if info, err := os.Stat(path); err == nil && info.Size() > maxEvent {
		_ = os.Remove(path + ".1")
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	return enc.Encode(ev)
}

// Flush 把当前 SNI -> server IP 映射写成 DFI 可读的 quic-sni.json。
func (s *Sniffer) Flush(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := now.Add(-10 * time.Minute)
	for ip, h := range s.hosts {
		if h.seen.Before(cutoff) {
			delete(s.hosts, ip)
		}
	}
	if len(s.hosts) > 5000 {
		// 极端情况下只保留最近的一批，避免 map 无界增长。
		for ip := range s.hosts {
			delete(s.hosts, ip)
			if len(s.hosts) <= 5000 {
				break
			}
		}
	}
	streamCutoff := now.Add(-2 * time.Minute)
	for k, st := range s.streams {
		if st.seen.Before(streamCutoff) || (!st.emitted && len(st.data) == 0) {
			delete(s.streams, k)
		}
	}
	doc := mapDoc{UpdatedAt: now, Hosts: map[string][]string{}}
	for ip, h := range s.hosts {
		doc.Hosts[ip] = []string{h.sni}
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	path := filepath.Join(s.dir, "quic-sni.json")
	tmp, err := os.CreateTemp(s.dir, "quic-sni.XXXXXX")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	s.stat.Hosts = len(s.hosts)
	s.stat.UpdatedAt = now
	return nil
}

func (s *Sniffer) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stat
	st.Hosts = len(s.hosts)
	return st
}

// ParseInitial 解出 QUIC Initial 的 CRYPTO 数据；支持 v1/v2，其它版本返回错误。
func ParseInitial(pkt []byte) (Initial, error) {
	var out Initial
	if len(pkt) < 7 {
		return out, fmt.Errorf("short packet")
	}
	if pkt[0]&0x80 == 0 || pkt[0]&0x40 == 0 {
		return out, errNotInitial
	}
	if (pkt[0]>>4)&0x03 != 0 {
		return out, errNotInitial
	}
	version := binary.BigEndian.Uint32(pkt[1:5])
	if version != version1 && version != version2 {
		return out, fmt.Errorf("unsupported version %08x", version)
	}
	out.Version = version

	p := 5
	if p >= len(pkt) {
		return out, fmt.Errorf("short dcid")
	}
	dcidLen := int(pkt[p])
	p++
	if dcidLen == 0 || p+dcidLen > len(pkt) {
		return out, fmt.Errorf("bad dcid")
	}
	out.DCID = append([]byte(nil), pkt[p:p+dcidLen]...)
	p += dcidLen
	if p >= len(pkt) {
		return out, fmt.Errorf("short scid")
	}
	scidLen := int(pkt[p])
	p++
	if p+scidLen > len(pkt) {
		return out, fmt.Errorf("bad scid")
	}
	out.SCID = append([]byte(nil), pkt[p:p+scidLen]...)
	p += scidLen

	tokenLen, n, err := readVarint(pkt[p:])
	if err != nil {
		return out, err
	}
	p += n
	if p+int(tokenLen) > len(pkt) {
		return out, fmt.Errorf("bad token")
	}
	p += int(tokenLen)

	length, n, err := readVarint(pkt[p:])
	if err != nil {
		return out, err
	}
	p += n
	if length < 1 || length > uint64(len(pkt)-p) {
		return out, fmt.Errorf("bad packet length")
	}
	pnOffset := p
	packetEnd := pnOffset + int(length)
	if packetEnd > len(pkt) {
		return out, fmt.Errorf("truncated packet")
	}
	out.PacketBytes = packetEnd
	if packetEnd < pnOffset+4+16 {
		return out, fmt.Errorf("short sample")
	}

	keys, err := initialKeys(version, out.DCID)
	if err != nil {
		return out, err
	}
	mask, err := hpMask(keys.hp, pkt[pnOffset+4:pnOffset+20])
	if err != nil {
		return out, err
	}
	first := pkt[0] ^ (mask[0] & 0x0f)
	pnLen := int(first&0x03) + 1
	if pnOffset+pnLen > packetEnd {
		return out, fmt.Errorf("bad pn length")
	}
	aad := append([]byte(nil), pkt[:pnOffset+pnLen]...)
	aad[0] = first
	for i := 0; i < pnLen; i++ {
		aad[pnOffset+i] ^= mask[1+i]
	}
	var pn uint64
	for i := 0; i < pnLen; i++ {
		pn = pn<<8 | uint64(aad[pnOffset+i])
	}
	nonce := make([]byte, len(keys.iv))
	copy(nonce, keys.iv)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	block, err := aes.NewCipher(keys.key)
	if err != nil {
		return out, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return out, err
	}
	plain, err := gcm.Open(nil, nonce, pkt[pnOffset+pnLen:packetEnd], aad)
	if err != nil {
		return out, fmt.Errorf("decrypt: %w", err)
	}
	out.CryptoOff, out.Crypto, err = cryptoFrame(plain)
	if err != nil {
		return out, err
	}
	return out, nil
}

type keys struct {
	key []byte
	iv  []byte
	hp  []byte
}

func initialKeys(version uint32, dcid []byte) (keys, error) {
	var salt []byte
	switch version {
	case version1:
		salt = saltV1
	case version2:
		salt = saltV2
	default:
		return keys{}, fmt.Errorf("unsupported version")
	}
	prk := hkdfExtract(salt, dcid)
	client := hkdfExpandLabel(prk, "client in", 32)
	return keys{
		key: hkdfExpandLabel(client, "quic key", 16),
		iv:  hkdfExpandLabel(client, "quic iv", 12),
		hp:  hkdfExpandLabel(client, "quic hp", 16),
	}, nil
}

func hpMask(hpKey, sample []byte) ([]byte, error) {
	block, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 16)
	block.Encrypt(out, sample)
	return out[:5], nil
}

func hkdfExtract(salt, ikm []byte) []byte {
	h := hmac.New(sha256.New, salt)
	h.Write(ikm)
	return h.Sum(nil)
}

func hkdfExpand(prk, info []byte, length int) []byte {
	out := make([]byte, 0, length)
	var t []byte
	for i := 1; len(out) < length; i++ {
		h := hmac.New(sha256.New, prk)
		h.Write(t)
		h.Write(info)
		h.Write([]byte{byte(i)})
		t = h.Sum(nil)
		out = append(out, t...)
	}
	return out[:length]
}

func hkdfExpandLabel(secret []byte, label string, length int) []byte {
	info := []byte{byte(length >> 8), byte(length), byte(len(label))}
	info = append(info, label...)
	info = append(info, 0)
	return hkdfExpand(secret, info, length)
}

func readVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, fmt.Errorf("short varint")
	}
	prefix := b[0] >> 6
	size := 1 << prefix
	if len(b) < size {
		return 0, 0, fmt.Errorf("truncated varint")
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < size; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, size, nil
}

func cryptoFrame(payload []byte) (uint64, []byte, error) {
	p := 0
	for p < len(payload) {
		typ, n, err := readVarint(payload[p:])
		if err != nil {
			return 0, nil, err
		}
		p += n
		switch typ {
		case 0x00, 0x01: // PADDING / PING
			continue
		case 0x02, 0x03: // ACK
			if err := skipAck(payload, &p); err != nil {
				return 0, nil, err
			}
		case 0x06: // CRYPTO
			off, n, err := readVarint(payload[p:])
			if err != nil {
				return 0, nil, err
			}
			p += n
			l, n, err := readVarint(payload[p:])
			if err != nil {
				return 0, nil, err
			}
			p += n
			if l > 64*1024 || p+int(l) > len(payload) {
				return 0, nil, fmt.Errorf("bad crypto length")
			}
			return off, append([]byte(nil), payload[p:p+int(l)]...), nil
		default:
			return 0, nil, fmt.Errorf("unsupported frame %02x", typ)
		}
	}
	return 0, nil, fmt.Errorf("no crypto frame")
}

func skipAck(payload []byte, p *int) error {
	// largest_ack, delay, range_count, first_range
	largest, n, err := readVarint(payload[*p:])
	if err != nil {
		return err
	}
	_ = largest
	*p += n
	delay, n, err := readVarint(payload[*p:])
	if err != nil {
		return err
	}
	_ = delay
	*p += n
	rangeCount, n, err := readVarint(payload[*p:])
	if err != nil {
		return err
	}
	*p += n
	first, n, err := readVarint(payload[*p:])
	if err != nil {
		return err
	}
	_ = first
	*p += n
	for i := uint64(0); i < rangeCount; i++ {
		gap, n, err := readVarint(payload[*p:])
		if err != nil {
			return err
		}
		_ = gap
		*p += n
		length, n, err := readVarint(payload[*p:])
		if err != nil {
			return err
		}
		_ = length
		*p += n
	}
	return nil
}

func be24(b []byte) uint32 {
	return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
}
