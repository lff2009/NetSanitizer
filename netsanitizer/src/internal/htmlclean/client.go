// Package htmlclean 是 Rust netsanitizer-html sidecar 的 Unix socket 客户端。
//
// 协议见 rust/src/html_main.rs：u32 header_len | header_json | u32 body_len | body。
// HTML body 不走 JSON 转义，避免 2MB 页面膨胀后超过 IPC 帧上限。
package htmlclean

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/rustipc"
)

const (
	maxHeader = 256 * 1024
	maxBody   = 4 * 1024 * 1024
)

type request struct {
	Host      string   `json:"host,omitempty"`
	Selectors []string `json:"selectors"`
	// Generic 让侧车在没有站点选择器时也按通用词根 + 结构证据识别广告容器。
	Generic bool `json:"generic,omitempty"`
}

type response struct {
	OK      bool   `json:"ok"`
	Removed int    `json:"removed"`
	Changed bool   `json:"changed"`
	Aborted string `json:"aborted,omitempty"`
	Error   string `json:"error,omitempty"`
	MS      uint64 `json:"ms"`
	// Hide 是命中广告但内容太重、改判为 CSS 隐藏的容器选择器。
	Hide []string `json:"hide,omitempty"`
}

// GenericSelectorFloor：站点选择器少于此数时，除选择器外再开通用词根识别，
// 把规则覆盖不到的容器也纳入净化。规则充足的站点不开，避免多余的误删面。
// 40 是折中：热门站点的 $$ 规则通常上百条，中小站点普遍在几十条以内，
// 这类站点规则最容易缺位，正好由通用识别补上。
const GenericSelectorFloor = 40

type Client struct {
	Socket string
}

func New(socket string) *Client {
	return &Client{Socket: socket}
}

func (c *Client) Available() bool {
	if c == nil || c.Socket == "" {
		return false
	}
	conn, err := net.DialTimeout("unix", c.Socket, 20*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// Clean 对已解压的 HTML 做广告容器删除：先按站点选择器删，选择器不足时
// 自动叠加通用模式（词根 + 结构证据），保证规则覆盖不到的页面也参与净化。
// 调用方负责超时与回退。
func (c *Client) Clean(ctx context.Context, host string, body []byte, selectors []string) ([]byte, int, bool, string, error) {
	out, n, changed, aborted, _, err := c.CleanEx(ctx, host, body, selectors)
	return out, n, changed, aborted, err
}

// CleanEx 是 Clean 的完整版：除删除结果外，还回传“改判为 CSS 隐藏”的
// 容器选择器（内容太重的广告位不物理删除，交给调用方注入 CSS 隐藏）。
func (c *Client) CleanEx(ctx context.Context, host string, body []byte, selectors []string) ([]byte, int, bool, string, []string, error) {
	if c == nil || c.Socket == "" {
		return nil, 0, false, "", nil, errors.New("htmlclean: no socket")
	}
	if len(body) == 0 || len(body) > maxBody {
		return body, 0, false, "", nil, nil
	}
	generic := len(selectors) < GenericSelectorFloor

	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return nil, 0, false, "", nil, err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(80 * time.Millisecond))
	}

	h, err := json.Marshal(request{Host: host, Selectors: selectors, Generic: generic})
	if err != nil {
		return nil, 0, false, "", nil, err
	}
	if len(h) > maxHeader {
		return nil, 0, false, "", nil, fmt.Errorf("htmlclean: header too large: %d", len(h))
	}
	if err := writeFrame(conn, h, body); err != nil {
		return nil, 0, false, "", nil, err
	}

	rh, err := rustipc.ReadFrame(conn, maxHeader)
	if err != nil {
		return nil, 0, false, "", nil, err
	}
	var r response
	if err := json.Unmarshal(rh, &r); err != nil {
		return nil, 0, false, "", nil, err
	}
	rb, err := rustipc.ReadFrame(conn, maxBody)
	if err != nil {
		return nil, 0, false, "", nil, err
	}
	if r.Error != "" {
		return nil, 0, false, "", nil, errors.New("htmlclean: " + r.Error)
	}
	if r.Aborted != "" {
		return nil, r.Removed, false, r.Aborted, r.Hide, nil
	}
	if !r.OK && !r.Changed {
		return nil, 0, false, "", nil, errors.New("htmlclean: not ok")
	}
	return rb, r.Removed, r.Changed, "", r.Hide, nil
}

func writeFrame(w io.Writer, header, body []byte) error {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(len(header)))
	if _, err := w.Write(b[:]); err != nil {
		return err
	}
	if _, err := w.Write(header); err != nil {
		return err
	}
	binary.BigEndian.PutUint32(b[:], uint32(len(body)))
	if _, err := w.Write(b[:]); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}
