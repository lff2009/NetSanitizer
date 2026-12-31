package sni

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// Info 是从 ClientHello 中提取的元数据。
type Info struct {
	SNI      string
	ALPN     []string
	Versions []uint16
	SigAlgs  []uint16
	ECH      bool
	ECHID    byte // ECHClientHello 的 config_id；0xFF 是浏览器 GREASE 用的保留值
	ECHKDF   uint16
	ECHAEAD  uint16
	ECHENC   int    // HPKE enc 长度：真 ECH 的 X25519 为 32，GREASE 通常随机
	ECHOuter string // 外层 SNI（ECH 的 public_name）
	JA3      string
	HasEarly bool
}

type replayConn struct {
	net.Conn
	r io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// ReadFrom 把响应方向的写操作委托给底层 TCPConn。passthrough 的
// io.Copy(c, upstream) 目标如果是 replayConn/readerConn，没有 ReaderFrom
// 就会退回用户态 32KB 拷贝；这里显式实现后可以走 Linux 的 splice。
func (c *replayConn) ReadFrom(src io.Reader) (int64, error) {
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		return rf.ReadFrom(src)
	}
	return io.Copy(c.Conn, src)
}

// Peek 读取并解析 ClientHello，然后把已消费的字节原样接回连接。
// 解析失败不会阻断连接：返回空 Info + 可继续使用的 conn。
func Peek(c net.Conn, maxBytes int) (*Info, net.Conn, error) {
	if maxBytes <= 0 {
		maxBytes = 16 * 1024
	}
	var raw, hs []byte
	for {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return nil, nil, err
		}
		l := int(binary.BigEndian.Uint16(hdr[3:5]))
		if l <= 0 || l > 16384 {
			return nil, nil, fmt.Errorf("bad TLS record length %d", l)
		}
		payload := make([]byte, l)
		if _, err := io.ReadFull(c, payload); err != nil {
			return nil, nil, err
		}
		raw = append(raw, hdr...)
		raw = append(raw, payload...)
		if len(raw) > maxBytes {
			break
		}
		hs = append(hs, payload...)
		if len(hs) < 4 {
			continue
		}
		need := 4 + int(be24(hs[1:4]))
		if len(hs) >= need {
			break
		}
	}

	wrapped := &replayConn{Conn: c, r: io.MultiReader(bytes.NewReader(raw), c)}

	info := &Info{}
	if len(hs) < 4 || hs[0] != 1 {
		return info, wrapped, nil
	}
	need := 4 + int(be24(hs[1:4]))
	if need > len(hs) {
		return info, wrapped, nil
	}
	parseHello(info, hs[4:need])
	return info, wrapped, nil
}

// ParseClientHello 解析完整的 TLS Handshake 字节（以 handshake type=1 开头）。
// QUIC Initial 解出的 CRYPTO 数据没有 TLS record 头，可直接走这个入口。
func ParseClientHello(b []byte) *Info {
	info := &Info{}
	if len(b) < 4 || b[0] != 1 {
		return info
	}
	need := 4 + int(be24(b[1:4]))
	if need > len(b) {
		return info
	}
	parseHello(info, b[4:need])
	return info
}

func parseHello(info *Info, b []byte) {
	if len(b) < 34 {
		return
	}
	ver := be16(b[0:2])
	p := 34 // version(2) + random(32)
	if p >= len(b) {
		return
	}
	sidLen := int(b[p])
	p++
	p += sidLen
	if p+2 > len(b) {
		return
	}
	csLen := int(be16(b[p : p+2]))
	p += 2
	if p+csLen > len(b) {
		return
	}
	ciphers := make([]uint16, 0, csLen/2)
	for i := p; i+1 < p+csLen; i += 2 {
		ciphers = append(ciphers, be16(b[i:i+2]))
	}
	p += csLen
	if p >= len(b) {
		return
	}
	compLen := int(b[p])
	p++
	p += compLen
	if p+2 > len(b) {
		return
	}
	extLen := int(be16(b[p : p+2]))
	p += 2
	end := p + extLen
	if end > len(b) {
		end = len(b)
	}

	var extTypes, curves, formats []uint16
	for p+4 <= end {
		et := be16(b[p : p+2])
		el := int(be16(b[p+2 : p+4]))
		p += 4
		if p+el > end {
			break
		}
		d := b[p : p+el]
		p += el
		extTypes = append(extTypes, et)

		switch et {
		case 0: // server_name
			parseSNI(info, d)
		case 16: // ALPN
			parseALPN(info, d)
		case 43: // supported_versions
			parseVersions(info, d)
		case 13: // signature_algorithms
			parseSigAlgs(info, d)
		case 0xfe0d: // encrypted_client_hello
			info.ECH = true
			// ECHClientHello 第一个字节是 config_id。Chrome 在没有 ECHConfig 时
			// 会发 GREASE ECH（config_id=0xFF），其内层并没有加密 SNI，可正常解密。
			if len(d) > 0 {
				info.ECHID = d[0]
			}
			if len(d) >= 5 {
				info.ECHKDF = be16(d[1:3])
				info.ECHAEAD = be16(d[3:5])
			}
			if len(d) >= 7 {
				info.ECHENC = int(be16(d[5:7]))
			}
		case 10: // supported_groups
			if len(d) >= 2 {
				n := int(be16(d[0:2]))
				for i := 2; i+1 < len(d) && i < 2+n; i += 2 {
					curves = append(curves, be16(d[i:i+2]))
				}
			}
		case 11: // ec_point_formats
			if len(d) >= 1 {
				n := int(d[0])
				for i := 1; i < len(d) && i <= n; i++ {
					formats = append(formats, uint16(d[i]))
				}
			}
		case 42: // early_data
			info.HasEarly = true
		}
	}

	info.JA3 = ja3(ver, ciphers, extTypes, curves, formats)
}

func parseSNI(info *Info, d []byte) {
	if len(d) < 2 {
		return
	}
	n := int(be16(d[0:2]))
	p := 2
	for p+3 <= len(d) && p < 2+n {
		typ := d[p]
		l := int(be16(d[p+1 : p+3]))
		p += 3
		if p+l > len(d) {
			return
		}
		if typ == 0 {
			info.SNI = strings.ToLower(strings.TrimSuffix(string(d[p:p+l]), "."))
			return
		}
		p += l
	}
}

func parseALPN(info *Info, d []byte) {
	if len(d) < 2 {
		return
	}
	n := int(be16(d[0:2]))
	p := 2
	for p+1 <= len(d) && p < 2+n {
		l := int(d[p])
		p++
		if p+l > len(d) {
			return
		}
		info.ALPN = append(info.ALPN, string(d[p:p+l]))
		p += l
	}
}

func parseVersions(info *Info, d []byte) {
	if len(d) < 1 {
		return
	}
	n := int(d[0])
	for i := 1; i+1 < len(d) && i < 1+n; i += 2 {
		info.Versions = append(info.Versions, be16(d[i:i+2]))
	}
}

func parseSigAlgs(info *Info, d []byte) {
	if len(d) < 2 {
		return
	}
	n := int(be16(d[0:2]))
	for i := 2; i+1 < len(d) && i < 2+n; i += 2 {
		info.SigAlgs = append(info.SigAlgs, be16(d[i:i+2]))
	}
}

func ja3(ver uint16, ciphers, exts, curves, formats []uint16) string {
	parts := []string{
		strconv.Itoa(int(ver)),
		joinU16(ciphers, "-"),
		joinU16(exts, "-"),
		joinU16(curves, "-"),
		joinU16(formats, "-"),
	}
	sum := md5.Sum([]byte(strings.Join(parts, ",")))
	return hex.EncodeToString(sum[:])
}

func joinU16(v []uint16, sep string) string {
	if len(v) == 0 {
		return ""
	}
	s := make([]string, len(v))
	for i, x := range v {
		s[i] = strconv.Itoa(int(x))
	}
	return strings.Join(s, sep)
}

func be16(b []byte) uint16 {
	if len(b) < 2 {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func be24(b []byte) uint32 {
	if len(b) < 3 {
		return 0
	}
	return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
}
