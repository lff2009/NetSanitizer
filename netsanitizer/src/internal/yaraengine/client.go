// Package yaraengine 是 netsanitizer-yara 侧车的 Unix socket 客户端。
//
// 协议是一行一个 JSON：请求体用 base64 承载，响应带命中规则、动作和耗时。
// 客户端只做有界传输；超时/断连由调用方按 fail-open 处理。
package yaraengine

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/rustipc"
)

type Config struct {
	Socket  string
	Timeout time.Duration
	MaxKB   int
	Mode    string
	Logger  *log.Logger
}

type Result struct {
	Hit         bool      `json:"hit"`
	Rules       []string  `json:"rules,omitempty"`
	RuleDetails []RuleHit `json:"rule_details,omitempty"`
	Rule        string    `json:"rule,omitempty"`
	Action      string    `json:"action"`
	Severity    string    `json:"severity"`
	Score       uint32    `json:"score"`
	Category    string    `json:"category"`
	Confidence  string    `json:"confidence"`
	ElapsedMS   int64     `json:"elapsed_ms"`
	Timeout     bool      `json:"timeout"`
	Skipped     bool      `json:"skipped"`
	Reason      string    `json:"reason,omitempty"`
}

type request struct {
	ID      uint64 `json:"id"`
	Host    string `json:"host"`
	URL     string `json:"url"`
	MIME    string `json:"mime"`
	BodyB64 string `json:"body_b64"`
	Partial bool   `json:"partial"`
}

type response struct {
	ID         uint64    `json:"id"`
	OK         bool      `json:"ok"`
	Error      string    `json:"error,omitempty"`
	Hit        bool      `json:"hit"`
	Rules      []RuleHit `json:"rules,omitempty"`
	Rule       string    `json:"rule,omitempty"`
	Action     string    `json:"action"`
	Severity   string    `json:"severity"`
	Score      uint32    `json:"score"`
	Category   string    `json:"category"`
	Confidence string    `json:"confidence"`
	ElapsedMS  int64     `json:"elapsed_ms"`
	Timeout    bool      `json:"timeout"`
	Skipped    bool      `json:"skipped"`
	Reason     string    `json:"reason,omitempty"`
}

type RuleHit struct {
	Rule     string            `json:"rule"`
	Action   string            `json:"action"`
	Severity string            `json:"severity"`
	Tags     []string          `json:"tags"`
	Meta     map[string]string `json:"meta"`
}

type Client struct {
	cfg    Config
	log    *log.Logger
	mu     sync.Mutex
	conn   net.Conn
	reader *bufio.Reader
	next   atomic.Uint64
	lastOK atomic.Int64
	fails  atomic.Uint64

	cacheMu   sync.Mutex
	cache     map[[32]byte]yaraCacheEntry
	cacheKeys [][32]byte
	cacheTTL  time.Duration
	cacheMax  int
	cacheHit  atomic.Uint64
	cacheMiss atomic.Uint64
}

type yaraCacheEntry struct {
	res Result
	exp time.Time
}

// resultCacheable 只缓存确定性结论：超时、跳过、空 body 都不缓存，
// 否则一次侧车抖动会把“未扫描”固化 10 分钟。
func resultCacheable(res Result, err error, bodyLen int) bool {
	return err == nil && bodyLen > 0 && !res.Timeout && !res.Skipped
}

func (c *Client) cacheKey(host, url, mime string, body []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(host))
	h.Write([]byte{0})
	h.Write([]byte(url))
	h.Write([]byte{0})
	h.Write([]byte(mime))
	h.Write([]byte{0})
	h.Write(body)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (c *Client) cacheGet(key [32]byte) (Result, bool) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	e, ok := c.cache[key]
	if !ok {
		return Result{}, false
	}
	if time.Now().After(e.exp) {
		delete(c.cache, key)
		return Result{}, false
	}
	c.cacheHit.Add(1)
	return e.res, true
}

func (c *Client) cachePut(key [32]byte, res Result) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.cache == nil {
		c.cache = map[[32]byte]yaraCacheEntry{}
		c.cacheTTL = 10 * time.Minute
		c.cacheMax = 128
	}
	if _, exists := c.cache[key]; !exists {
		if len(c.cacheKeys) >= c.cacheMax {
			old := c.cacheKeys[0]
			c.cacheKeys = c.cacheKeys[1:]
			delete(c.cache, old)
		}
		c.cacheKeys = append(c.cacheKeys, key)
	}
	c.cache[key] = yaraCacheEntry{res: res, exp: time.Now().Add(c.cacheTTL)}
}

// CacheStats 返回命中/未命中计数，供概览页判断缓存是否在生效。
func (c *Client) CacheStats() (hit, miss uint64) {
	if c == nil {
		return 0, 0
	}
	return c.cacheHit.Load(), c.cacheMiss.Load()
}

func New(cfg Config) *Client {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 150 * time.Millisecond
	}
	if cfg.MaxKB <= 0 {
		cfg.MaxKB = 5120
	}
	if cfg.Mode == "" {
		cfg.Mode = "shadow"
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.New(os.Stderr, "[yara] ", log.LstdFlags)
	}
	return &Client{cfg: cfg, log: logger}
}

func (c *Client) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.reader = nil
	}
}

func (c *Client) dial() error {
	// 建连必须有上限：侧车 accept 队列满或进程卡死时，无超时的 Dial
	// 会一直挂住调用方（请求 path 上是整页响应）。
	conn, err := rustipc.Dial(c.cfg.Socket, rustipc.DialTimeout)
	if err != nil {
		return err
	}
	c.conn = conn
	c.reader = bufio.NewReaderSize(conn, 64*1024)
	return nil
}

// Scan 是阻塞调用：侧车忙时等待当前扫描结束。请求路径应优先使用 TryScan。
func (c *Client) Scan(ctx context.Context, host, url, mime string, body []byte, partial bool) (Result, error) {
	if c == nil {
		return Result{}, errors.New("yara client is nil")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.scanLocked(ctx, host, url, mime, body, partial)
}

// TryScan 是非阻塞抢占：侧车正在扫描时立即返回 busy，不排队等锁。
// 第二个并发请求跳过本次扫描，避免低配设备被一个慢样本拖住整页响应。
func (c *Client) TryScan(ctx context.Context, host, url, mime string, body []byte, partial bool) (Result, bool, error) {
	if c == nil {
		return Result{}, false, errors.New("yara client is nil")
	}
	key := c.cacheKey(host, url, mime, body)
	if res, ok := c.cacheGet(key); ok {
		return res, true, nil
	}
	c.cacheMiss.Add(1)
	if !c.mu.TryLock() {
		return Result{Action: "pass", Skipped: true, Reason: "busy"}, false, nil
	}
	defer c.mu.Unlock()
	res, err := c.scanLocked(ctx, host, url, mime, body, partial)
	if resultCacheable(res, err, len(body)) {
		c.cachePut(key, res)
	}
	return res, true, err
}

func (c *Client) scanLocked(ctx context.Context, host, url, mime string, body []byte, partial bool) (Result, error) {
	if len(body) > c.cfg.MaxKB*1024 {
		return Result{Action: "pass", Skipped: true, Reason: "body exceeds max_kb"}, nil
	}
	// 侧车在 30s 空闲后会关闭连接；低流量下两次扫描间隔经常超过这个值。
	// 复用旧连接会先写失败再重试，重试经常被请求 deadline 吃掉。超过
	// 15s 没成功扫描就主动新建连接，保留连续扫描时的连接复用。
	if c.conn != nil {
		if last := c.lastOK.Load(); last == 0 || time.Since(time.Unix(last, 0)) > 15*time.Second {
			c.reset()
		}
	}
	if c.conn == nil {
		if err := c.dial(); err != nil {
			c.fails.Add(1)
			return Result{}, fmt.Errorf("yara dial: %w", err)
		}
	}
	id := c.next.Add(1)
	req := request{
		ID: id, Host: host, URL: url, MIME: mime,
		BodyB64: base64.StdEncoding.EncodeToString(body),
		Partial: partial,
	}
	b, err := json.Marshal(req)
	if err != nil {
		return Result{}, err
	}
	// base64 编码和写 socket 都计入同一次超时；只允许有界等待。
	deadline := time.Now().Add(c.cfg.Timeout + 80*time.Millisecond)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.conn.SetDeadline(deadline)
	if _, err := c.conn.Write(append(b, '\n')); err != nil {
		c.reset()
		c.fails.Add(1)
		return Result{}, err
	}
	line, err := rustipc.ReadLine(c.reader, rustipc.MaxLine)
	if err != nil {
		c.reset()
		c.fails.Add(1)
		return Result{}, err
	}
	var r response
	if err := json.Unmarshal(line, &r); err != nil {
		c.reset()
		return Result{}, err
	}
	if r.ID != id {
		// 复用了错位的响应说明连接状态已经不可信，直接重连而不是把旧结论
		// 当成这一页的扫描结果。
		c.reset()
		c.fails.Add(1)
		return Result{}, fmt.Errorf("yara: response id %d != request %d", r.ID, id)
	}
	if !r.OK {
		return Result{}, fmt.Errorf("yara: %s", r.Error)
	}
	res := Result{
		Hit: r.Hit, Action: r.Action, Severity: r.Severity,
		Score: r.Score, Category: r.Category, Confidence: r.Confidence,
		ElapsedMS: r.ElapsedMS, Timeout: r.Timeout, Skipped: r.Skipped, Reason: r.Reason,
	}
	for _, h := range r.Rules {
		res.Rules = append(res.Rules, h.Rule)
		res.RuleDetails = append(res.RuleDetails, h)
		if res.Rule == "" {
			res.Rule = h.Rule
		}
	}
	c.lastOK.Store(time.Now().Unix())
	return res, nil
}

func (c *Client) reset() {
	if c.conn != nil {
		_ = c.conn.Close()
	}
	c.conn = nil
	c.reader = nil
}

func (c *Client) Stats() (fails uint64, lastOK int64) {
	if c == nil {
		return 0, 0
	}
	return c.fails.Load(), c.lastOK.Load()
}
