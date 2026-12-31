package quicsni

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/sni"
)

func be24b(v int) []byte {
	return []byte{byte(v >> 16), byte(v >> 8), byte(v)}
}

func testVarint(v uint64) []byte {
	switch {
	case v < 64:
		return []byte{byte(v)}
	case v < 16384:
		return []byte{byte(v>>8) | 0x40, byte(v)}
	case v < 1<<30:
		return []byte{byte(v>>24) | 0x80, byte(v >> 16), byte(v >> 8), byte(v)}
	default:
		return []byte{byte(v>>56) | 0xc0, byte(v >> 48), byte(v >> 40), byte(v >> 32), byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
	}
}

func testClientHello(host string) []byte {
	sni := []byte(host)
	sniData := make([]byte, 0, 5+len(sni))
	sniData = append(sniData, 0, byte(3+len(sni)))
	sniData = append(sniData, 0)
	sniData = append(sniData, 0, byte(len(sni)))
	sniData = append(sniData, sni...)
	ext := []byte{0, 0, 0, byte(len(sniData))}
	ext = append(ext, sniData...)

	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)                // session id
	body = append(body, 0, 2, 0x13, 0x01) // cipher suite
	body = append(body, 1, 0)             // compression
	body = append(body, 0, byte(len(ext)))
	body = append(body, ext...)
	hs := []byte{1}
	hs = append(hs, be24b(len(body))...)
	hs = append(hs, body...)
	return hs
}

func buildInitial(t *testing.T, version uint32, dcid []byte, pn uint64, plain []byte) []byte {
	t.Helper()
	keys, err := initialKeys(version, dcid)
	if err != nil {
		t.Fatal(err)
	}
	pnLen := 4
	cipherBlock, err := aes.NewCipher(keys.key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(cipherBlock)
	if err != nil {
		t.Fatal(err)
	}
	header := []byte{0xc3, 0, 0, 0, byte(version)}
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, 0) // SCID
	header = append(header, 0) // token length
	// 先放一个占位 length，再按实际密文长度重写。
	header = append(header, 0, 0)
	header = append(header, testVarint(0)...)
	header = header[:len(header)-len(testVarint(0))]
	header = append(header, make([]byte, pnLen)...)
	for i := 0; i < pnLen; i++ {
		header[len(header)-pnLen+i] = byte(pn >> (8 * (pnLen - 1 - i)))
	}
	pnOffset := len(header) - pnLen
	nonce := make([]byte, len(keys.iv))
	copy(nonce, keys.iv)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	ciphertext := gcm.Seal(nil, nonce, plain, header)
	length := pnLen + len(ciphertext)
	// 重新构造带正确 length 的 header。
	header = []byte{0xc3, 0, 0, 0, byte(version)}
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, 0)
	header = append(header, 0)
	header = append(header, testVarint(uint64(length))...)
	pnOffset = len(header)
	header = append(header, make([]byte, pnLen)...)
	for i := 0; i < pnLen; i++ {
		header[pnOffset+i] = byte(pn >> (8 * (pnLen - 1 - i)))
	}
	nonce = make([]byte, len(keys.iv))
	copy(nonce, keys.iv)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	ciphertext = gcm.Seal(nil, nonce, plain, header)
	packet := append(append([]byte(nil), header...), ciphertext...)
	sample := packet[pnOffset+4 : pnOffset+20]
	mask, err := hpMask(keys.hp, sample)
	if err != nil {
		t.Fatal(err)
	}
	packet[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		packet[pnOffset+i] ^= mask[1+i]
	}
	return packet
}

func TestParseInitialSNI(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	host := "video.example.com"
	hs := testClientHello(host)
	plain := append(testVarint(6), testVarint(0)...)
	plain = append(plain, testVarint(uint64(len(hs)))...)
	plain = append(plain, hs...)
	packet := buildInitial(t, version1, dcid, 0x01020304, plain)
	init, err := ParseInitial(packet)
	if err != nil {
		t.Fatal(err)
	}
	if init.Version != version1 || string(init.DCID) != string(dcid) {
		t.Fatalf("version/dcid mismatch: %+v", init)
	}
	info := parseTestHello(t, init.Crypto)
	if info.SNI != host {
		t.Fatalf("sni=%q want %q", info.SNI, host)
	}
}

func parseTestHello(t *testing.T, crypto []byte) *sniInfo {
	t.Helper()
	hsLen := 4 + int(be24(crypto[1:4]))
	if hsLen > len(crypto) {
		t.Fatalf("crypto len=%d want >=%d", len(crypto), hsLen)
	}
	return &sniInfo{SNI: parseSNIForTest(crypto[:hsLen])}
}

// 避免测试直接依赖 internal/sni 的完整结构；这里只复用其公开解析结果。
type sniInfo struct{ SNI string }

func parseSNIForTest(hs []byte) string {
	// 测试 ClientHello 固定只放一个 SNI 扩展，直接按结构取即可。
	// 调用生产解析器能更真实地覆盖 sni.ParseClientHello。
	return sni.ParseClientHello(hs).SNI
}

func TestSnifferWritesMap(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	host := "video.example.com"
	hs := testClientHello(host)
	plain := append(testVarint(6), testVarint(0)...)
	plain = append(plain, testVarint(uint64(len(hs)))...)
	plain = append(plain, hs...)
	packet := buildInitial(t, version1, []byte{1, 2, 3, 4, 5, 6, 7, 8}, 1, plain)
	var src, dst [16]byte
	copy(src[:4], []byte{192, 168, 10, 20})
	copy(dst[:4], []byte{203, 0, 113, 9})
	now := time.Now()
	s.Observe(src, dst, 4, 5555, 443, true, false, packet, now)
	if err := s.Flush(now); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "quic-sni.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc mapDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if got := doc.Hosts["203.0.113.9"]; len(got) != 1 || got[0] != host {
		t.Fatalf("hosts=%v", doc.Hosts)
	}
}
