// Package rustipc 是 Go 边缘与 Rust 侧车共用的有界 IPC 传输原语。
//
// 之前 engine/yara/html 三个客户端各自实现读写：JSONL 用 ReadBytes('\n') 没有
// 上限，侧车吐出异常长行时会把边缘进程内存打爆；yara 的 Dial 也没有超时。
// 这里统一收口：所有行/帧都有硬上限，连接建立有超时，错误语义一致。
package rustipc

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	// MaxLine 是 JSONL 协议单行上限。960KB 页面的 yara 请求走 base64 后
	// 约 1.3MB，5MB 样本约 6.7MB，留到 8MB 足够，同时限制异常输出。
	MaxLine = 8 << 20
	// MaxFrame 是二进制帧默认上限（4 字节长度前缀）。
	MaxFrame = 4 << 20
	// DialTimeout 是 Unix socket 建连默认上限。
	DialTimeout = 300 * time.Millisecond
)

var (
	ErrLineTooLong  = errors.New("rustipc: line exceeds limit")
	ErrFrameTooLong = errors.New("rustipc: frame exceeds limit")
)

// ReadLine 读取以 '\n' 结尾的一行（返回内容不含换行符），超过 max 立即报错。
// 实现用 ReadSlice 分片追加，内存上限就是 max，不会像 ReadBytes 那样随输入增长。
func ReadLine(r *bufio.Reader, max int) ([]byte, error) {
	if max <= 0 {
		max = MaxLine
	}
	var out []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(out)+len(frag) > max {
			return nil, ErrLineTooLong
		}
		out = append(out, frag...)
		if err == nil {
			// ReadSlice 成功表示已经读到分隔符。
			out = out[:len(out)-1]
			if n := len(out); n > 0 && out[n-1] == '\r' {
				out = out[:n-1]
			}
			return out, nil
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return nil, err
	}
}

// ReadFrame 读取 4 字节大端长度前缀 + 正文，长度上限 max。
func ReadFrame(r io.Reader, max uint32) ([]byte, error) {
	if max == 0 {
		max = MaxFrame
	}
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > max {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLong, n, max)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// WriteFrame 把长度前缀和正文合并成一次 Write，减少一次系统调用和唤醒。
func WriteFrame(w io.Writer, body []byte) error {
	if len(body) == 0 {
		return errors.New("rustipc: empty frame")
	}
	frame := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(body)))
	copy(frame[4:], body)
	_, err := w.Write(frame)
	return err
}

// Dial 建立一个有超时上限的 Unix socket 连接。
func Dial(path string, timeout time.Duration) (net.Conn, error) {
	if path == "" {
		return nil, errors.New("rustipc: empty socket path")
	}
	if timeout <= 0 {
		timeout = DialTimeout
	}
	return net.DialTimeout("unix", path, timeout)
}
