package decode

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"fmt"
	"io"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// maxDecodedBody 是单个响应体解压后的硬上限。解压炸弹和异常大页面
// 必须在进入 HTML/JSON 处理前被拒绝，不能只依赖调用方的 MaxBodyKB。
const maxDecodedBody = 8 << 20

// readDecoded 读取解压结果，超过硬上限时返回错误而不是静默截断。
// io.LimitReader 在达到上限时不会报错，因此额外读 1 字节用于判定溢出。
func readDecoded(r io.Reader) ([]byte, error) {
	out, err := io.ReadAll(io.LimitReader(r, maxDecodedBody+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxDecodedBody {
		return nil, fmt.Errorf("decoded body exceeds %d bytes", maxDecodedBody)
	}
	return out, nil
}

// Decode 按 Content-Encoding 解压。返回实际使用的编码（identity 表示未解压）。
func Decode(encoding string, body []byte, allowBr, allowZstd bool) ([]byte, string, error) {
	enc := strings.ToLower(strings.TrimSpace(encoding))
	switch enc {
	case "", "identity":
		return body, "identity", nil
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, enc, err
		}
		defer zr.Close()
		out, err := readDecoded(zr)
		return out, "gzip", err
	case "deflate":
		// 有些服务端返回 raw deflate，先试 zlib 再试 flate。
		if zr, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			defer zr.Close()
			out, err := readDecoded(zr)
			if err == nil {
				return out, "deflate", nil
			}
		}
		fr := flate.NewReader(bytes.NewReader(body))
		defer fr.Close()
		out, err := readDecoded(fr)
		return out, "deflate", err
	case "br":
		if !allowBr {
			return nil, enc, fmt.Errorf("brotli disabled")
		}
		out, err := readDecoded(brotli.NewReader(bytes.NewReader(body)))
		return out, "br", err
	case "zstd":
		if !allowZstd {
			return nil, enc, fmt.Errorf("zstd disabled")
		}
		zr, err := zstd.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, enc, err
		}
		defer zr.Close()
		out, err := readDecoded(zr)
		return out, "zstd", err
	default:
		return nil, enc, fmt.Errorf("unsupported content-encoding %q", enc)
	}
}

// Encode 按原编码重新压缩。
func Encode(encoding string, body []byte) ([]byte, error) {
	switch strings.ToLower(encoding) {
	case "gzip":
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(body); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	case "deflate":
		var buf bytes.Buffer
		zw := zlib.NewWriter(&buf)
		if _, err := zw.Write(body); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	case "br":
		var buf bytes.Buffer
		zw := brotli.NewWriter(&buf)
		if _, err := zw.Write(body); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	case "zstd":
		var buf bytes.Buffer
		zw, err := zstd.NewWriter(&buf)
		if err != nil {
			return nil, err
		}
		if _, err := zw.Write(body); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	default:
		return body, nil
	}
}

// DecodeLayers 递归解开 Base64 / data URI，最多 maxDepth 层。
// 只接受“解码后明显更像文本”的结果，避免把二进制误判成编码。
func DecodeLayers(body []byte, maxDepth int) []byte {
	if maxDepth <= 0 {
		return body
	}
	cur := body
	for i := 0; i < maxDepth; i++ {
		s := strings.TrimSpace(string(cur))
		if strings.HasPrefix(s, "data:") {
			if idx := strings.Index(s, "base64,"); idx > 0 {
				s = s[idx+len("base64,"):]
			}
		}
		s = strings.TrimSpace(s)
		if len(s) < 16 || len(s) > 4<<20 {
			break
		}
		var decoded []byte
		var err error
		if decoded, err = base64.StdEncoding.DecodeString(s); err != nil {
			if decoded, err = base64.RawStdEncoding.DecodeString(s); err != nil {
				if decoded, err = base64.URLEncoding.DecodeString(s); err != nil {
					break
				}
			}
		}
		if !looksText(decoded) {
			break
		}
		cur = decoded
	}
	return cur
}

func looksText(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	printable := 0
	for _, c := range b {
		if c >= 0x20 && c < 0x7f || c == '\n' || c == '\r' || c == '\t' || c >= 0x80 {
			printable++
		}
	}
	return float64(printable)/float64(len(b)) > 0.85
}
