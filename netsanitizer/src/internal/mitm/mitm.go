package mitm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/net/http2"

	"github.com/netsanitizer/netsanitizer/internal/ca"
	"github.com/netsanitizer/netsanitizer/internal/config"
	crosspkg "github.com/netsanitizer/netsanitizer/internal/cross"
	"github.com/netsanitizer/netsanitizer/internal/decision"
	"github.com/netsanitizer/netsanitizer/internal/decode"
	"github.com/netsanitizer/netsanitizer/internal/dfi"
	"github.com/netsanitizer/netsanitizer/internal/dnsstrip"
	"github.com/netsanitizer/netsanitizer/internal/enginepolicy"
	"github.com/netsanitizer/netsanitizer/internal/htmlclean"
	"github.com/netsanitizer/netsanitizer/internal/latent"
	"github.com/netsanitizer/netsanitizer/internal/orchestrator"
	"github.com/netsanitizer/netsanitizer/internal/pageguard"
	"github.com/netsanitizer/netsanitizer/internal/policy"
	"github.com/netsanitizer/netsanitizer/internal/rules"
	"github.com/netsanitizer/netsanitizer/internal/rustengine"
	"github.com/netsanitizer/netsanitizer/internal/semantic"
	"github.com/netsanitizer/netsanitizer/internal/sni"
	"github.com/netsanitizer/netsanitizer/internal/stats"
	trafficpkg "github.com/netsanitizer/netsanitizer/internal/traffic"
	"github.com/netsanitizer/netsanitizer/internal/yaraengine"
)

// upstreamHeaderTimeout 只限制“等响应头”的时间，不限制已经开始的响应体下载。
// 对 uTLS/H2 这类标准 http.Transport 之外的回源路径同样生效，见 roundTripUpstream。
// 默认值按实测放宽：跨境站点（github 等）常出现“建连很快、响应头 15~20 秒”，
// 20 秒硬顶会把还能打开的页面判成上游失败。可由 uci upstream_header_timeout 覆盖。
var upstreamHeaderTimeout = 30 * time.Second

// errUpstreamHeaderTimeout 标记“等响应头超时”。它必须和拨号失败区分开：
// 拨号失败不该重试（会翻倍等待），而等响应头超时往往是复用的 h2 连接被限速卡住，
// 换一条新的 h1 连接立刻就能拿到头——所以这类错误要允许降级重试。
var errUpstreamHeaderTimeout = errors.New("upstream header timeout")

// SetUpstreamHeaderTimeout 用配置覆盖“等响应头”上限（秒）。范围 5~120，
// 越界或 0 时保持默认；启动时由 netsanitizerd 调用一次。
func SetUpstreamHeaderTimeout(sec int) {
	if sec >= 5 && sec <= 120 {
		upstreamHeaderTimeout = time.Duration(sec) * time.Second
	}
}

// UpstreamHeaderTimeout 返回当前生效的等响应头上限，供启动日志核对。
func UpstreamHeaderTimeout() time.Duration { return upstreamHeaderTimeout }

type Stats struct {
	Decrypt      atomic.Uint64
	Passthrough  atomic.Uint64
	Block        atomic.Uint64
	SNIBlock     atomic.Uint64
	DNSCanary    atomic.Uint64
	Allow        atomic.Uint64
	AllowSamples atomic.Uint64
	Errors       atomic.Uint64
	ClientAborts atomic.Uint64
	Rewrites     atomic.Uint64
	TLSFailures  atomic.Uint64
	TotalURLs    atomic.Uint64
	BlockedURLs  atomic.Uint64
	CSSPages     atomic.Uint64
	CSSRules     atomic.Uint64
	SemPages     atomic.Uint64

	SemDropped       atomic.Uint64
	SemJSON          atomic.Uint64
	SemScanned       atomic.Uint64
	SemCandidates    atomic.Uint64
	SemShadow        atomic.Uint64
	SemSkipped       atomic.Uint64
	SemStrong        atomic.Uint64
	SemHTMLPages     atomic.Uint64
	SemHTMLSeen      atomic.Uint64
	SemHTMLDropped   atomic.Uint64
	LatentPages      atomic.Uint64
	LatentCandidates atomic.Uint64
	LatentDiffs      atomic.Uint64
	LatentDropped    atomic.Uint64
	// ConnLimited 统计 accept 背压拒绝的连接；它通常只在 P2P/扫描等突发
	// 半开连接时增长，正常浏览不应出现。
	ConnLimited           atomic.Uint64
	HLSManifests          atomic.Uint64
	HLSSeen               atomic.Uint64
	HLSNoRule             atomic.Uint64
	HLSLiveSkipped        atomic.Uint64
	HLSSegments           atomic.Uint64
	HLSDashNodes          atomic.Uint64
	HLSDashSkipped        atomic.Uint64
	AdStubMedia           atomic.Uint64
	AdSkipInject          atomic.Uint64
	MediaPreflightRuns    atomic.Uint64
	MediaPreflightAd      atomic.Uint64
	MediaPreflightSuspect atomic.Uint64
	MediaPreflightSkipped atomic.Uint64
	// MediaPreflightHint 记录“靠路径语义（/video/tos/、playurl 等）纳入预检”的次数，
	// 用于区分扩展名命中和推断命中，评估放宽候选后的实际收益。
	MediaPreflightHint atomic.Uint64
	MediaHeaderBlocks  atomic.Uint64
	// preflightSkip 记录预检被跳过的具体原因（type/head/range/status/size/read/empty）。
	// 只看 media_preflight_skipped 一个总数，无法区分“没有视频流”和“被门控挡掉”。
	preflightSkipMu sync.Mutex
	preflightSkip   map[string]uint64
	// abortByClass 按 URL 类别拆分客户端中断，避免视频拖动取消掩盖真实超时。
	abortMu         sync.Mutex
	abortByClass    map[string]uint64
	YARAScans       atomic.Uint64
	YARAHits        atomic.Uint64
	YARABlocks      atomic.Uint64
	YARATimeouts    atomic.Uint64
	YARASkipped     atomic.Uint64
	HTMLRustAttempt atomic.Uint64
	HTMLRustOK      atomic.Uint64
	HTMLRustFail    atomic.Uint64
	HTMLRustFB      atomic.Uint64
	HTMLRustShadow  atomic.Uint64
	HTMLRustRemoved atomic.Uint64
	// HTMLRustHide 统计“命中广告但内容太重，改判 CSS 隐藏”的容器数，
	// HTMLRustHideCSS 统计真正注入了隐藏规则的页面数。
	HTMLRustHide    atomic.Uint64
	HTMLRustHideCSS atomic.Uint64
	HTMLRustSkip    atomic.Uint64
	// HTML 净化现在由规则引擎（HTMLFilter/DOMClean）在响应路径上直接完成，
	// 不再经过 netsanitizer-html 侧车；上面那组 HTMLRust* 只统计“侧车调用”，
	// 侧车下线后永远是 0，必须在概览里换成这一组，否则看起来像引擎没工作。
	HTMLRulesPages   atomic.Uint64
	HTMLRulesRemoved atomic.Uint64
	HTMLRulesSeen    atomic.Uint64
	// HTML 净化的跳过原因：hydration（B站/知乎等 SSR 站点不能改 DOM）、
	// non-utf8（GBK 页面）、empty（空体）。只有这三类之外才是“真扫了没命中”，
	// 否则 seen 一直涨、removed 一直是 0，看起来像引擎失效。
	HTMLRulesSkipHydration atomic.Uint64
	HTMLRulesSkipEncoding  atomic.Uint64
	HTMLRulesSkipEmpty     atomic.Uint64
	// HTMLRulesSkipOverwide：页面元素数超阈值（>400 元素/超大 DOM）直接放弃改写，
	// 否则整页序列化开销会把首屏拖到秒级。
	HTMLRulesSkipOverwide atomic.Uint64
	// HTMLCleanCandidates 是“真的进入 HTML 净化分支”的页面数：text/html、
	// 内容处理未关闭、未命中水解保护。它和 seen 的差额就是被前置条件挡掉的量。
	HTMLCleanCandidates atomic.Uint64
	// HTMLRustGeneric 是侧车在“该站点没有 CSS 选择器”时按通用词根模式被调用
	// 的次数。以前这种情况直接不调侧车，等于没有站点规则的页面永久不净化。
	HTMLRustGeneric atomic.Uint64
	// SemPrescreen 统计被字节预筛挡掉的 JSON（不含任何广告特征词）。
	// 它与满分为 0 的现象一起，能解释“扫了 82 个 JSON 却 0 候选”。
	SemPrescreen  atomic.Uint64
	SemSkipOther  atomic.Uint64
	SemSkipDecode atomic.Uint64
	// 块级语义打分（shadow，只记录不删）：页数、超阈值块命中页数、
	// 以及历史最高块分（float64 以位模式存 atomic）。
	SemBlockPages    atomic.Uint64
	SemBlockAbove    atomic.Uint64
	SemBlockCands    atomic.Uint64
	SemBlockBytes    atomic.Uint64
	SemBlockMax      atomic.Uint64
	H3Conns          atomic.Uint64
	H3Admitted       atomic.Uint64
	H3Requests       atomic.Uint64
	H3RequestStarted atomic.Uint64
	H3RequestsDone   atomic.Uint64
	H3Errors         atomic.Uint64
	H3Passthrough    atomic.Uint64
	H3HandshakeFail  atomic.Uint64
	// 上游 H3 回源计数。客户端 H3 成功解密后，若 origin 也支持 H3，
	// 会尝试用 http3.Transport 直连；失败回退 H2/H1。
	UpstreamH3Requests  atomic.Uint64
	UpstreamH3Errors    atomic.Uint64
	UpstreamH3Fallbacks atomic.Uint64
	// UpstreamH3Skipped 统计因国外 IP/代理而放弃 H3 回源、改走 H2 代理的次数。
	UpstreamH3Skipped atomic.Uint64
	// 证书嗅探/协议兼容计数：概览和日志页用它们判断“解密率下降”是
	// 上游证书、非 HTTP ALPN 还是 WebSocket 触发的。
	CertSniffHits    atomic.Uint64
	CertSniffMisses  atomic.Uint64
	CertSniffFails   atomic.Uint64
	WebSocketTunnels atomic.Uint64
	WebSocketFails   atomic.Uint64
	ALNPPassthrough  atomic.Uint64
	// UpstreamTLSFallbacks 统计“uTLS 指纹被源站 alert 拒绝、改用标准 TLS 重放”
	// 的次数；持续增长说明指纹模拟与部分源站不兼容，需要按 host 观察。
	UpstreamTLSFallbacks atomic.Uint64
}

// countPreflightSkip 累计一次预检跳过原因。
func (s *Stats) countPreflightSkip(reason string) {
	if reason == "" {
		reason = "other"
	}
	s.preflightSkipMu.Lock()
	if s.preflightSkip == nil {
		s.preflightSkip = map[string]uint64{}
	}
	s.preflightSkip[reason]++
	s.preflightSkipMu.Unlock()
}

func (s *Stats) preflightSkipSnapshot() map[string]uint64 {
	s.preflightSkipMu.Lock()
	defer s.preflightSkipMu.Unlock()
	if len(s.preflightSkip) == 0 {
		return nil
	}
	out := make(map[string]uint64, len(s.preflightSkip))
	for k, v := range s.preflightSkip {
		out[k] = v
	}
	return out
}

// countAbort 按 URL 类别累计客户端中断（video/image/api/other）。
func (s *Stats) countAbort(class string) {
	if class == "" {
		class = "other"
	}
	s.abortMu.Lock()
	if s.abortByClass == nil {
		s.abortByClass = map[string]uint64{}
	}
	s.abortByClass[class]++
	s.abortMu.Unlock()
}

func (s *Stats) abortSnapshot() map[string]uint64 {
	s.abortMu.Lock()
	defer s.abortMu.Unlock()
	if len(s.abortByClass) == 0 {
		return nil
	}
	out := make(map[string]uint64, len(s.abortByClass))
	for k, v := range s.abortByClass {
		out[k] = v
	}
	return out
}

// abortClass 只做粗粒度归类：视频拖动/切集产生的取消不该和 API 超时混在一起。
func abortClass(rawURL string) string {
	p := strings.ToLower(rawURL)
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	switch {
	case strings.Contains(p, "/video/"), strings.Contains(p, "/tos/"),
		strings.HasSuffix(p, ".mp4"), strings.HasSuffix(p, ".m4s"),
		strings.HasSuffix(p, ".flv"), strings.HasSuffix(p, ".ts"),
		strings.HasSuffix(p, ".m3u8"):
		return "video"
	case strings.HasSuffix(p, ".png"), strings.HasSuffix(p, ".jpg"), strings.HasSuffix(p, ".jpeg"),
		strings.HasSuffix(p, ".webp"), strings.HasSuffix(p, ".gif"), strings.HasSuffix(p, ".avif"),
		strings.HasSuffix(p, ".ico"):
		return "image"
	case strings.Contains(p, "/api/"), strings.HasSuffix(p, ".json"):
		return "api"
	default:
		return "other"
	}
}

// Hit 是一条拦截记录，供概览页展示“最近过滤”。
type Hit struct {
	Time   string `json:"time"`
	TS     int64  `json:"-"` // 仅用于状态页合并排序，不对外输出
	Host   string `json:"host"`
	URL    string `json:"url"`
	Rule   string `json:"rule"`
	Client string `json:"client"`
	Kind   string `json:"kind"` // rule / domain / ech / builtin / css / semantic / dfi
	Engine string `json:"engine,omitempty"`
}

type logAggEntry struct {
	action string
	host   string
	reason string
	client string
	first  time.Time
	last   time.Time
	count  uint64
}

// AllowHit 是一条采样放行记录，用来观察“没有命中规则、但看起来像广告/
// 追踪”的请求。没有它，遗漏只能靠规则反查，无法从流量侧发现。
type AllowHit struct {
	Time   string `json:"time"`
	Host   string `json:"host"`
	URL    string `json:"url"`
	Reason string `json:"reason"`
	Client string `json:"client"`
	Engine string `json:"engine,omitempty"`
}

// SemanticHit 是语义引擎最近候选，供概览/日志页观察 shadow 命中。
type SemanticHit struct {
	Time    string   `json:"time"`
	Host    string   `json:"host"`
	Path    string   `json:"path"`
	Score   float64  `json:"score"`
	Action  string   `json:"action"`
	Engine  string   `json:"engine"`
	Reasons []string `json:"reasons,omitempty"`
}

// LatentHit 是潜在特征影子模型的候选，不参与 enforce。
type LatentHit struct {
	Time    string  `json:"time"`
	Host    string  `json:"host"`
	Path    string  `json:"path"`
	Score   float64 `json:"score"`
	Model   string  `json:"model"`
	Verdict string  `json:"verdict"`
	Reason  string  `json:"reason,omitempty"`
}

// latentJob 是异步 latent 打分的输入。body 只保留 256KB，队列满时丢弃，
// 避免影子模型把响应关键路径和内存拖垮。
type latentJob struct {
	host    string
	fullURL string
	path    string
	body    []byte
}

// yaraJob 是延迟扫描队列的输入。响应已经发给客户端，这里只产出证据。
type yaraJob struct {
	host  string
	full  string
	ctype string
	body  []byte
}

type CountItem struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// ABInstance 是 A/B 灰度期间每个进程的原始计数。实例 0 的 status 会合并
// 其他实例，原始值必须单独保留，否则无法判断新槽是否比旧槽更差。
type ABInstance struct {
	Slot             string `json:"slot"`
	Instance         int    `json:"instance"`
	BuildVersion     string `json:"build_version"`
	Uptime           string `json:"uptime"`
	Decrypt          uint64 `json:"decrypt"`
	Passthrough      uint64 `json:"passthrough"`
	Block            uint64 `json:"block"`
	SNIBlock         uint64 `json:"sni_block"`
	Errors           uint64 `json:"errors"`
	HardErrors       uint64 `json:"hard_errors"`
	TLSFailures      uint64 `json:"tls_failures"`
	ClientAborts     uint64 `json:"client_aborts"`
	H3Requests       uint64 `json:"h3_requests"`
	H3Errors         uint64 `json:"h3_errors"`
	UpstreamH3Errors uint64 `json:"upstream_h3_errors"`
	TotalURLs        uint64 `json:"total_urls"`
}

const recentMax = 30

// maxConcurrentConns 是 accept 侧的保护上限。正常家庭网络远达不到，
// 但 P2P/扫描/半开连接洪峰时能避免 goroutine 和堆无界增长。
const maxConcurrentConns = 4096

// ctxLogger 是 Go 边缘写给 DFI 的请求上下文旁路。由 netsanitizerd 启动时注入；
// 文件缺失/未启用时 DFI 自动退回纯流级特征。
var ctxLogger atomic.Pointer[dfi.ContextLog]

// SetContextLog 启用 DFI 请求上下文旁路。path 为空表示关闭。
func SetContextLog(path string) {
	if path == "" {
		ctxLogger.Store(nil)
		return
	}
	ctxLogger.Store(dfi.NewContextLog(path))
}

type Server struct {
	cfg   *config.Runtime
	ca    *ca.Authority
	pol   *policy.Engine
	rules atomic.Pointer[rules.Set]
	// dnsOnly 是“只在 DNS 层生效”的拦截表（spyware/追踪类大批量域名）。
	// 它们不进 rules.Set，避免把五十多万条域名同时塞进 Go 域名表和 Rust
	// 规则集；DNS 前置阻断仍然查得到，用户侧效果不变。
	dnsOnly     func(string) (string, bool)
	sem         atomic.Pointer[semantic.Engine]
	semEval     atomic.Pointer[SemanticHoldout]
	transport   http.RoundTripper
	transportH1 http.RoundTripper
	transportH3 http.RoundTripper
	// transportStd 是不做 uTLS 指纹模拟的标准 Transport。少数源站对 Chrome
	// 指纹的 ClientHello 直接回 alert（表现为 “local error: tls: internal error”），
	// 这类站点只有标准握手能通，命中过的 host 会黏在它上面。
	transportStd http.RoundTripper
	stdMu        sync.Mutex
	stdHosts     map[string]time.Time
	route        *hostRouter
	// tlsServer 是客户端侧共享的 TLS 配置。复用同一份 Config 才能让 Go 的
	// session ticket 密钥稳定，客户端跨连接才能 resume；每条连接新建 Config
	// 会每次生成新票据密钥，会话恢复基本失效。
	tlsServer        *tls.Config
	log              *log.Logger
	stats            Stats
	yaraDeferOnce    sync.Once
	yaraJobs         chan yaraJob
	rhtml            *htmlclean.Client
	traffic          *trafficpkg.Collector
	htmlFailStreak   atomic.Int32
	htmlCircuitUntil atomic.Int64
	// htmlEmptySeen 统计“委派到 Go 的 HTML 正文为空”的页数，用于解释
	// 净化候选很多但真正解析很少的现象（采样日志每 25 条打一次）。
	htmlEmptySeen atomic.Uint64
	htmlMu        sync.Mutex
	htmlHit       map[string]time.Time
	started       time.Time
	flowSeq       atomic.Uint64
	buildVer      string
	buildSHA      string
	buildTime     string
	rulesetID     string

	mediaEvidenceMu sync.Mutex
	mediaLastMu     sync.Mutex
	mediaLast       map[string]time.Time

	h1Mu    sync.Mutex
	h1Hosts map[string]bool

	h3Mu            sync.Mutex
	h3LastSNI       string
	h3LastReason    string
	h3LastReqHost   string
	h3LastReqReason string
	h3LastReqAt     string

	cssMu  sync.Mutex
	cssHit map[string]time.Time

	assistantMu sync.Mutex

	hitMu  sync.Mutex
	recent []Hit
	// logAgg 把同一 (action,host,reason,client) 在窗口内的重复日志合并成
	// 一条 “repeats=N”，避免 SNI/ENGINE-BLOCK 在热门站点上每秒刷屏。
	logAggMu   sync.Mutex
	logAgg     map[string]*logAggEntry
	logAggStop chan struct{}
	// contentRecent 保留下发到内容层的命中（HTML/CSS/语义）。这类事件
	// 每秒可能只有一两条，而 SNI/URL 会瞬间刷满 recent 环；只靠 recent
	// 会让“HTML 删除”筛选长期显示 0。单独留一份短环，状态页再合并。
	contentRecent []Hit
	ruleCnt       map[string]int
	hostCnt       map[string]int

	allowMu     sync.Mutex
	allowRecent []AllowHit
	allowSeen   map[string]time.Time

	semMu         sync.Mutex
	semRecent     []SemanticHit
	semSeen       map[string]time.Time
	semTopScore   float64
	semTopHost    string
	semTopPath    string
	semTopReasons []string

	page         *pageguard.Engine
	pageToken    string
	pageLogMu    sync.Mutex
	lmodel       *latent.Store
	latentMu     sync.Mutex
	latentRecent []LatentHit
	latentSeen   map[string]time.Time
	latentCh     chan latentJob
	latentDrop   atomic.Uint64
	latentTick   atomic.Uint64
	latentGate   latentGate

	connSem chan struct{}

	latentSampleMu sync.Mutex

	store *stats.Store
	dns   *dnsstrip.Metrics

	lat      latencyStats
	traceCh  chan Trace
	traceBox traceBox

	echLookup   func(string) (bool, bool)
	echMark     func(string)
	echNoECH    func(string)
	cnameLookup func(string) []string

	dohBlock  bool
	dohHosts  map[string]bool
	dohSuffix []string
	dohHits   atomic.Uint64

	shadow      *shadowEngine
	rust        *rustengine.Client
	yara        *yaraengine.Client
	orch        *orchestrator.Manager
	dfiBlocks   *dfiBlocklist
	dfiHits     atomic.Uint64
	dfiCandHits atomic.Uint64
	dfiCands    *dfiCandidateList
	dfiCandMu   sync.Mutex
	dfiCandSeen map[string]time.Time
	// dfiCandRepeat 记录候选 host 在多少个不同生成周期里被关联到，
	// 只有重复出现才允许升级 confirmed，单个窗口的巧合不算证据。
	dfiCandRepeat map[string]*candRepeat
	// dfiShadowLog 控制 DFI-SHADOW 日志频率：同一 host 10 分钟只打一行，
	// 避免论坛/门户类页面把日志刷满（误报本身也已在上游按第一方过滤）。
	dfiShadowLog map[string]time.Time
	// URL 线性模型候选：DFI 训练，netsanitizerd 按 host+path 精确执行。
	urlCands      *urlCandidateList
	urlModelHits  atomic.Uint64
	urlModelWould atomic.Uint64
	policy        *enginepolicy.Store

	// 多引擎候选入库节流：同一 (engine,host,path) 60 秒只写一次，
	// 避免 YARA/语义/HLS 在热路径上反复抢 policy 锁。
	policyMu   sync.Mutex
	policySeen map[string]time.Time

	// DFI 下发自检：block 模式下 would_block 持续增长但 blocks_emitted 不动，
	// 说明侧车版本/写盘路径与主程序不一致，必须在 status 里显性告警，
	// 而不是长期“零下发”却显示一切正常。
	dfiStallSince atomic.Int64
	dfiStalled    atomic.Bool
	dfiStallLogAt atomic.Int64
	// 只比较“本轮新增的 would_block”：累计值配瞬时 blocks_emitted 会在历史
	// 有过判定、当前无候选时永久误报，日志每 10 分钟刷一条 DFI-STALL。
	dfiLastWouldBlock atomic.Uint64

	// watch 是独立于 rules.d 的“只观察”规则集：命中写 watch.jsonl 和 status，
	// 不拦截、不改写、不参与 DFI/交叉仲裁。用于先收集证据再人工晋级。
	watch       *watchSet
	watchHits   atomic.Uint64
	watchMu     sync.Mutex
	watchRecent []WatchHit
	watchSeen   map[string]time.Time
	watchLast   atomic.Value // string: time|rule|host

	ipsMu          sync.Mutex
	ipsLastBans    uint64
	ipsLastTrig    uint64
	ipsBaselineSet bool
	cross          *crosspkg.Ledger
	mediaTap       *mediaTapSpool
	// DNSCanary 是测试客户端在 DNS 层“放行”的域名；HTTP 层在此窗口内真正阻断，
	// 从而得到可验证的 DNS→URL 对。普通客户端的 NXDOMAIN 路径不写入这里。
	canaryMu    sync.Mutex
	canaryHosts map[string]canaryHit
	// 上游错误分类和 H2 熔断状态，避免一个 COMPRESSION_ERROR 总数掩盖真实原因。
	errMu      sync.Mutex
	errClasses map[string]uint64
	errHosts   map[string]uint64
	h2Mu       sync.Mutex
	h2Fails    map[string]h2Failure
	h2Tripped  map[string]time.Time

	// 站点兼容性看门狗：按 host 统计 TLS 失败、4xx/5xx、client_abort，
	// 超阈值临时直通，避免二次 TLS/反爬/证书固定站点被持续解坏。
	watchdogMu       sync.Mutex
	watchdog         map[string]*siteWindow
	watchdogEvents   atomic.Uint64
	siteWatchdogLast atomic.Value // string: host|reason|time
	mitmMu           sync.Mutex
	mitmHosts        map[string]string
	mitmEvents       atomic.Uint64
	mitmProbeMu      sync.Mutex
	mitmProbeSeen    map[string]time.Time

	// H3 能力负缓存：源站 H3 握手失败或明显不支持时，短时间内直接走 TCP，
	// 避免每个客户端 H3 请求都先等一次 QUIC 超时再回退。
	h3BadMu sync.Mutex
	h3Bad   map[string]time.Time

	certMeta   *upstreamCertCache
	mtls       *mtlsStore
	dnsHitMu   sync.Mutex
	dnsHitLast map[string]time.Time
	blockLogMu sync.Mutex
	blockLogN  atomic.Uint64

	// rust 主模式计数器：只有 engine_mode=rust 时才累加。
	rustMatchOK      atomic.Uint64
	rustMatchFB      atomic.Uint64
	quickBlocks      atomic.Uint64
	rustCSSOK        atomic.Uint64
	rustCSSFB        atomic.Uint64
	rustSemOK        atomic.Uint64
	rustSemFB        atomic.Uint64
	rustErrors       atomic.Uint64
	rustFailStreak   atomic.Int32
	rustCircuitUntil atomic.Int64

	// Go 动作委派服务：Rust 主边缘把 Replace/URLTransform/JSONPrune/HTML/DOM/
	// WebRTC/raw scriptlet/助手/3P Cookie 等交给这里的同一份 Go 规则与实现。
	goActionSocket     string
	goActionStarted    atomic.Int64
	goActionCalls      atomic.Uint64
	goActionRewrites   atomic.Uint64
	goActionFails      atomic.Uint64
	goActionLastAction atomic.Value // string
	goActionLastAt     atomic.Int64
}

// SetDNSMetrics 挂上 DNS 层的计数，供概览展示 ECH 剥离情况。
func (s *Server) SetDNSMetrics(m *dnsstrip.Metrics) { s.dns = m }

// SetECHOracle 挂上「该域名是否发布过 ech」的查询函数，用于自动识别 GREASE ECH。
func (s *Server) SetECHOracle(f func(string) (bool, bool)) { s.echLookup = f }

// SetCNAMELookup 挂上 DNS 侧的 CNAME 链查询函数，用于别名匹配。
func (s *Server) SetCNAMELookup(f func(string) []string) { s.cnameLookup = f }

// SetDoHBlock 关闭内置 DoH 端点：命中时直接返回 503，让客户端回落到系统 DNS。
func (s *Server) SetDoHBlock(enabled bool, hosts []string) {
	s.dohBlock = enabled
	s.dohHosts = map[string]bool{}
	s.dohSuffix = nil
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(h, ".")))
		if h == "" || h == "use-application-dns.net" {
			continue
		}
		s.dohHosts[h] = true
		s.dohSuffix = append(s.dohSuffix, "."+h)
	}
}

func (s *Server) isDoHHost(host string) bool {
	if !s.dohBlock || host == "" {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if s.dohHosts[host] {
		return true
	}
	for _, suf := range s.dohSuffix {
		if strings.HasSuffix(host, suf) {
			return true
		}
	}
	return false
}

func (s *Server) cnameAliases(host string) []string {
	if s.cnameLookup == nil {
		return nil
	}
	return s.cnameLookup(host)
}

// SetECHMark 挂上「该域名实际持有 ECHConfig」的回写函数：ECH 解密握手失败时
// 说明判断错了（配置可能来自 DoH 或内置缓存），立刻改成直通，避免反复失败。
func (s *Server) SetECHMark(f func(string)) { s.echMark = f }

// SetECHNoECH 挂上「试解密成功、该域名没有真实 ech」的回写函数，
// 避免同一个域名反复触发上游 HTTPS 探测。
func (s *Server) SetECHNoECH(f func(string)) { s.echNoECH = f }

// SetBuildInfo 注入构建版本与规则版本，供 status 和 LuCI 顶部展示。
func (s *Server) SetBuildInfo(version, commit, built, rulesetID string) {
	s.buildVer, s.buildSHA, s.buildTime, s.rulesetID = version, commit, built, rulesetID
}

func New(cfg *config.Runtime, authority *ca.Authority, pol *policy.Engine, rs *rules.Set, sem *semantic.Engine, store *stats.Store) *Server {
	route, routeErr := newHostRouter(cfg)
	mtls := newMTLSStore(cfg.ClientCerts)
	tr := newTransport(cfg, cfg.UpstreamH2, mtls, route)
	trH1 := newTransport(cfg, false, mtls, route)
	trH3 := newUpstreamH3Transport(cfg, route)
	var trStd http.RoundTripper
	if cfg.UpstreamUTLS {
		trStd = newStdTransport(cfg, cfg.UpstreamH2, mtls, route)
	}

	s := &Server{
		cfg:           cfg,
		ca:            authority,
		pol:           pol,
		transport:     tr,
		transportH1:   trH1,
		transportH3:   trH3,
		transportStd:  trStd,
		stdHosts:      map[string]time.Time{},
		route:         route,
		mtls:          mtls,
		h1Hosts:       map[string]bool{},
		cssHit:        map[string]time.Time{},
		htmlHit:       map[string]time.Time{},
		mediaLast:     map[string]time.Time{},
		log:           log.New(os.Stderr, "[netsanitizer] ", log.LstdFlags),
		started:       time.Now(),
		ruleCnt:       map[string]int{},
		hostCnt:       map[string]int{},
		allowSeen:     map[string]time.Time{},
		logAgg:        map[string]*logAggEntry{},
		logAggStop:    make(chan struct{}),
		store:         store,
		cross:         crosspkg.New(cfg.CrossCheck, cfg.CrossFocus),
		orch:          orchestrator.New(time.Duration(cfg.EngineBodyBudgetMS) * time.Millisecond),
		canaryHosts:   map[string]canaryHit{},
		errClasses:    map[string]uint64{},
		errHosts:      map[string]uint64{},
		h2Fails:       map[string]h2Failure{},
		h2Tripped:     map[string]time.Time{},
		watchdog:      map[string]*siteWindow{},
		mitmHosts:     map[string]string{},
		mitmProbeSeen: map[string]time.Time{},
		h3Bad:         map[string]time.Time{},
		page:          pageguard.New(),
		pageToken:     defaultPageToken,
		latentSeen:    map[string]time.Time{},
		connSem:       make(chan struct{}, maxConcurrentConns),
		traceCh:       make(chan Trace, 256),
		traceBox:      traceBox{max: 64},
		tlsServer: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			NextProtos:     nextProtos(),
			GetCertificate: authority.GetCertificate,
		},
	}
	s.orch.SetEnabled(orchestrator.EngineDFI, cfg.DFIEnabled)
	s.orch.SetEnabled(orchestrator.EngineIPS, cfg.IPSEnabled)
	s.orch.SetEnabled(orchestrator.EngineSemantic, cfg.Semantic)
	s.orch.SetEnabled(orchestrator.EngineHLS, cfg.HLSFilter)
	s.orch.SetEnabled(orchestrator.EngineYARA, cfg.YARAEnabled)
	// DOM 净化（HTMLFilter/DOMClean）走规则引擎，只要 dom_clean 或 html_clean_css
	// 任一开启就算这个引擎在岗。以前漏了这一句，engine_health 里 html 一直是
	// enabled=false，概览上就显示成“净化引擎失效”。
	s.orch.SetEnabled(orchestrator.EngineHTML, cfg.DOMClean || cfg.HTMLCleanCSS)
	s.rules.Store(rs)
	s.sem.Store(sem)
	go s.logAggLoop()
	if routeErr != nil {
		s.log.Printf("upstream IP route disabled: %v (falling back to %q)", routeErr, cfg.ProxyURL())
	}
	if route != nil {
		s.log.Printf("upstream IP route enabled: %d CN prefixes, domestic direct / foreign via %q", route.prefixes(), cfg.ProxyURL())
	}
	if cfg.UpstreamH3 {
		switch {
		case cfg.ProxyURL() == "":
			s.log.Printf("upstream_h3 enabled: direct QUIC to origin")
		case route != nil:
			s.log.Printf("upstream_h3 enabled: CN direct, foreign via proxy falls back to H2")
		default:
			s.log.Printf("upstream_h3 disabled: HTTP proxy %q cannot carry QUIC traffic", cfg.ProxyURL())
		}
	}
	s.certMeta = newUpstreamCertCache(s)
	if cfg.UpstreamCert {
		authority.SetUpstreamMeta(s.certMeta.Get)
	}
	if cfg.RequestClientCert {
		// 只请求客户端证书，不校验身份；NetSanitizer 是过滤网关，不是认证网关。
		// 需要校验时应放到上游或单独的 mTLS 终端。
		s.tlsServer.ClientAuth = tls.RequestClientCert
	}
	s.initDFIBlock(cfg.DFIBlockPath)
	if cfg.DFIBlockPath != "" {
		s.initDFICandidate(filepath.Join(filepath.Dir(cfg.DFIBlockPath), "candidates.json"))
	}
	s.initURLModel(cfg.URLModelCandidates)
	if cfg.PolicyStorePath != "" {
		if cfg.EngineInstance == 0 {
			s.policy = enginepolicy.New(cfg.PolicyStorePath)
		} else {
			// 多实例时只允许 0 号写候选文件，其他实例只读加载并热更新。
			s.policy = enginepolicy.NewReadOnly(cfg.PolicyStorePath)
		}
		if err := s.policy.Load(); err != nil {
			s.log.Printf("policy store load: %v", err)
		}
		if cfg.EngineInstance == 0 {
			if n := s.policy.PruneEvidenceOnly(); n > 0 {
				_ = s.policy.Save()
				s.log.Printf("policy prune: removed %d content-only evidence candidates (no network rule)", n)
			}
			// 清掉静态资源噪声（字体/头像/分片/测试域名），并把无词法证据的
			// 整站候选判为拒绝，避免人工复核池里混着“拦了就出事”的条目。
			if removed, rejected := s.policy.PruneNoise(); removed > 0 || rejected > 0 {
				_ = s.policy.Save()
				s.log.Printf("policy prune noise: removed %d static/test candidates, rejected %d host-wide without lexical evidence", removed, rejected)
			}
		}
		go s.policyLoop()
	}
	// watch.d 与 rules.d 同级；规则只记录命中，不进入匹配引擎。
	watchDir := "/etc/netsanitizer/watch.d"
	if cfg.EngineRulesDir != "" {
		watchDir = filepath.Join(filepath.Dir(cfg.EngineRulesDir), "watch.d")
	}
	s.initWatch(watchDir)
	if cfg.MediaTap {
		s.mediaTap = newMediaTapSpool(cfg.MediaTapSpool)
		if s.mediaTap != nil {
			s.log.Printf("media-tap spool enabled: %s (shadow, no interception)", cfg.MediaTapSpool)
		}
	}
	if cfg.Assistant && cfg.AssistantToken == "" {
		s.cfg.AssistantToken = assistantToken()
	}
	// 旧版把页面助手的规则写在独立的 99-assistant.txt 里，用户在设置页看不到。
	// 现在助手直接写自定义规则文件，启动时把旧文件里的规则搬过去（幂等），
	// 并常驻一个轻量巡检，兼容“边缘进程还没升级、仍在写旧文件”的过渡期。
	if cfg.Assistant {
		go s.migrateLegacyAssistantRules()
		go s.watchLegacyAssistantRules()
	}
	s.page.SetConfig(cfg.AntiAdblock, cfg.BehaviorGuard, cfg.AntiMode, "shadow")
	s.page.SetRiskConfig(cfg.PageAutoEnforce, cfg.PageEnforceScore, cfg.PageEnforceWindow)
	riskPath := cfg.PageEventLog
	if riskPath != "" {
		riskPath += ".risk"
	} else {
		riskPath = "/tmp/netsanitizer-page-risk.tsv"
	}
	s.page.SetRiskStatePath(riskPath)
	if cfg.LatentEnabled {
		s.lmodel = latent.NewStore(cfg.LatentModel)
		// 影子模型只做观测，不应占用响应关键路径。队列有界，满了直接丢样本，
		// 旧行为是每个 JS/JSON/text 都同步 lower+打分，流量上来会拖慢首字节。
		s.latentCh = make(chan latentJob, 64)
		if s.lmodel.Ready() {
			s.log.Printf("latent model ready: %s version=%s dim=%d",
				cfg.LatentModel, s.lmodel.Version(), s.lmodel.Dim())
		} else {
			s.log.Printf("latent model not ready: %s (%s), using heuristic",
				cfg.LatentModel, s.lmodel.Error())
		}
		go s.latentLoop()
		go s.securityProbeLoop()
	}
	// Rust HTML 独立侧车（netsanitizer-html）已经是历史形态：现网 DOM 净化由规则引擎
	// 的 HTMLFilter/DOMClean 完成。socket 不存在时不再创建客户端，否则每页都会
	// dial 一个不存在的 unix socket，既白等 80ms 又会把 html 引擎打成熔断。
	if cfg.RustHTMLClean && cfg.HTMLCleanSocket != "" {
		// 只 Stat 是不够的：/tmp/netsanitizer-html.sock 可能是上次遗留的陈旧文件，
		// 文件在、没人 listen，仍然会每页 dial 失败并熔断。这里真实拨一次。
		// procd 拉起 sidecar 与实际进程启动是异步的，启动瞬间可能还没 listen，
		// 所以最多等 600ms 再判定“缺席”；否则整个运行期都不会再用它。
		var hc *htmlclean.Client
		for i := 0; i < 12; i++ {
			hc = htmlclean.New(cfg.HTMLCleanSocket)
			if hc.Available() {
				break
			}
			hc = nil
			time.Sleep(50 * time.Millisecond)
		}
		if hc != nil {
			s.rhtml = hc
			s.log.Printf("rust html cleaner enabled: %s", cfg.HTMLCleanSocket)
		} else {
			s.log.Printf("rust html cleaner sidecar absent (%s), DOM clean handled by rules engine", cfg.HTMLCleanSocket)
		}
	}
	if cfg.EngineInstance == 0 {
		// 所有实例读同一份 flow latest.json；重复采样只会浪费 CPU。
		s.traffic = trafficpkg.NewCollectorWithDNS("/tmp/netsanitizer-flow/latest.json", cfg.DNSMapPath)
		s.traffic.Start()
	}
	go s.traceLoop()
	return s
}

func (s *Server) enqueueLatent(host, fullURL, path string, body []byte) {
	if s == nil || s.latentCh == nil || s.lmodel == nil || len(body) == 0 {
		return
	}
	if s.orch != nil && !s.orch.AdmitDeferred(orchestrator.EngineLatent) {
		s.latentDrop.Add(1)
		s.stats.LatentDropped.Add(1)
		s.orch.Record(orchestrator.EngineLatent, orchestrator.OutcomeSkip, 0, "cost-pressure")
		return
	}
	// 模型只看前 256KB，先切再复制；调用方之后可能改写 plain，所以队列必须
	// 持有一份独立副本。
	head := body
	if len(head) > 256*1024 {
		head = head[:256*1024]
	}
	job := latentJob{host: host, fullURL: fullURL, path: path}
	job.body = append([]byte(nil), head...)
	select {
	case s.latentCh <- job:
	default:
		s.latentDrop.Add(1)
		s.stats.LatentDropped.Add(1)
	}
}

func (s *Server) latentLoop() {
	for job := range s.latentCh {
		latentStart := time.Now()
		s.stats.LatentPages.Add(1)
		res := s.lmodel.Score(job.fullURL, job.body)
		// 0.5 是通用广告倾向线；高于它才算“潜在候选”，阈值 0.3 是已判定差异。
		if res.Score >= 0.5 {
			s.stats.LatentCandidates.Add(1)
		}
		s.appendLatentSample(job.host, job.fullURL, job.body, res)
		mode := normalizeLatentMode(s.cfg.LatentMode)
		if res.Score >= s.cfg.LatentThreshold {
			s.stats.LatentDiffs.Add(1)
		}
		ready := s.lmodel != nil && s.lmodel.Ready()
		version := ""
		if s.lmodel != nil {
			version = s.lmodel.Version()
		}
		mode, _ = s.latentGateEvaluate(ready, res.Model, version, res.Score, s.cfg.LatentThreshold, mode)
		s.noteLatent(job.host, job.path, res.Score, res.Model, res.Reasons, mode)
		if s.orch != nil {
			s.orch.Record(orchestrator.EngineLatent, orchestrator.OutcomeOK, time.Since(latentStart), "")
		}
	}
}

// DNSBlock 供 DNS 前置阻断查询纯域名规则；规则集未加载时返回未命中。
func (s *Server) DNSBlock(host string) (string, bool) {
	rs := s.rules.Load()
	// 1) 显式放行优先级最高：passthrough.list / 学习直通 / 内置兼容表。
	// 这些域名在 HTTP/TLS 层本来就不会被 MITM 过滤，DNS 层再拦只会让客户端
	// 直接解析失败，既没有过滤收益，又会制造「放行无效」的假故障。
	if s.pol != nil && s.pol.ExplicitPassthrough(host) {
		return "", false
	}
	if rs != nil {
		if rule, ok := rs.DNSBlock(host, s.cfg.DNSPrefilterAggressive); ok {
			return rule, true
		}
		// 2) rules.d 里的 @@ 例外必须能覆盖 DNS-only 表。DNSBlock 返回 false
		// 无法区分「无规则」和「命中例外」，所以这里单独问一次。
		if rs.DNSAllow(host) {
			return "", false
		}
	}
	// 3) DNS-only 表（spyware/反追踪源）放在规则集和例外之后。
	if s.dnsOnly != nil {
		if rule, ok := s.dnsOnly(host); ok {
			return rule, true
		}
	}
	return "", false
}

// SetDNSOnlyBlock 挂上 DNS-only 拦截表（通常来自 internal/dnsblock）。
// 必须在开始服务前调用；热重载由 Manager 自己负责。
func (s *Server) SetDNSOnlyBlock(f func(string) (string, bool)) {
	s.dnsOnly = f
}

// WarmDNSIndex 预构建 DNS 反向标签树；只在启用 DNS 的 0 号实例启动时调用。
func (s *Server) WarmDNSIndex() (nodes, block, allow int) {
	rs := s.rules.Load()
	if rs == nil {
		return 0, 0, 0
	}
	return rs.WarmDNSIndex()
}

// ReloadRules 从快照构建全新规则集后原子替换；失败时保留旧规则继续服务。
func (s *Server) ReloadRules(path string) error {
	rs := rules.New()
	// shadow 模式下 path 为空：Go/Rust 都从同一个 rules.d 重新解析，保证对拍输入一致。
	if path == "" {
		if err := rs.LoadDir("/etc/netsanitizer/rules.d"); err != nil {
			return err
		}
		rs.Finalize()
	} else if err := rs.LoadSnapshot(path); err != nil {
		return err
	} else {
		// 解码后的规则不再引用映射，热重载也立即释放，避免 168MB 快照
		// 以 file-backed 页的形式常驻 RSS。
		rs.ReleaseSnapshot()
	}
	old := s.rules.Swap(rs)
	if old != nil {
		// 旧规则集的解码结构已独立于映射；热重载后立即释放旧 mmap，避免地址空间累积。
		old.ReleaseSnapshot()
	}
	return nil
}

// SetSemantic 原子替换第二引擎；传 nil 表示关闭。
func (s *Server) SetSemantic(sem *semantic.Engine) { s.sem.Store(sem) }

// SemanticHoldout 是内容层留出集验收指标的快照，由后台评估任务更新。
// 没有样本或样本不足时 Ready=false，概览页显示“样本不足”而不是 0%/0%。
type SemanticHoldout struct {
	Ready     bool    `json:"ready"`
	Reason    string  `json:"reason,omitempty"`
	Samples   int     `json:"samples"`
	Positives int     `json:"positives"`
	Negatives int     `json:"negatives"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
	Threshold float64 `json:"threshold"`
	Updated   int64   `json:"updated"`
	Error     string  `json:"error,omitempty"`
}

// SetSemanticHoldout 由后台评估协程写入；nil 表示清空（引擎被关闭）。
func (s *Server) SetSemanticHoldout(h *SemanticHoldout) { s.semEval.Store(h) }

// Semantic 返回当前内容层引擎，供热加载后重新评估等场景使用。
func (s *Server) Semantic() *semantic.Engine { return s.sem.Load() }

// SetRustEngine 挂上 Rust sidecar。shadow 模式只开异步对拍；rust 模式由请求路径
// 同步调用 Rust，Go 仅在超时、异常或熔断时接管。
func (s *Server) SetRustEngine(cli *rustengine.Client) {
	if s == nil {
		return
	}
	s.rust = cli
	if s.orch != nil {
		s.orch.SetEnabled(orchestrator.EngineRust, cli != nil)
	}
	if s.shadow != nil {
		s.shadow.close()
		s.shadow = nil
	}
	if strings.ToLower(s.cfg.EngineMode) != "shadow" {
		return
	}
	s.shadow = newShadow(cli, s.cfg, s.cfg.EngineInstance)
	if s.shadow == nil {
		s.log.Printf("rust shadow disabled: cannot open %s", s.cfg.EngineShadowLog)
	}
}

// SetYARA 挂上 YARA-X 内容侧车；未启用时保持 nil，避免为每个 HTML 预读。
func (s *Server) SetYARA(cli *yaraengine.Client) {
	if s == nil {
		return
	}
	s.yara = cli
	if s.orch != nil {
		s.orch.SetEnabled(orchestrator.EngineYARA, cli != nil)
	}
}

// CloseRust 关闭 shadow 日志句柄；sidecar 进程由 main 负责关闭。
func (s *Server) CloseRust() {
	if s.shadow != nil {
		s.shadow.close()
	}
}

// RuleCount 返回当前规则集条目数，供热重载日志使用。
func (s *Server) RuleCount() int {
	if rs := s.rules.Load(); rs != nil {
		return rs.Count()
	}
	return 0
}

// SmartDecrypt 供 decrypt_mode=smart 在握手前做 SNI 级判断；每次取最新规则集，
// SIGHUP 热重载后无需重新挂接。
func (s *Server) SmartDecrypt(host string) bool {
	if rs := s.rules.Load(); rs != nil {
		return rs.SmartDecrypt(host)
	}
	return false
}

// SmartMediaAdmit 是 smart 模式下的窄媒体准入：只对配置里明确列出的
// 广告视频 CDN 放行预检，普通视频站点仍然直通，不因为“是视频”就解密。
func (s *Server) SmartMediaAdmit(host string) bool {
	if !s.cfg.MediaPreflight || strings.TrimSpace(s.cfg.MediaAdmitHosts) == "" {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, p := range strings.Split(s.cfg.MediaAdmitHosts, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if ok, err := pathpkg.Match(p, host); err == nil && ok {
			return true
		}
	}
	return false
}

// semanticAdmit 只放行“显式配置的语义站点”，不把 semantic_sites='*'
// 当成全站解密。通配全站由规则/媒体准入负责，避免 smart 被悄悄退化成 all。
func (s *Server) semanticAdmit(host string) bool {
	if !s.cfg.Semantic {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, raw := range strings.Split(s.cfg.SemanticExcludeSites, ",") {
		ex := strings.ToLower(strings.TrimSpace(raw))
		ex = strings.TrimPrefix(ex, "*.")
		if ex != "" && (host == ex || strings.HasSuffix(host, "."+ex)) {
			return false
		}
	}
	for _, raw := range strings.Split(s.cfg.SemanticSites, ",") {
		site := strings.ToLower(strings.TrimSpace(raw))
		if site == "" || site == "*" {
			continue
		}
		site = strings.TrimPrefix(site, "*.")
		if host == site || strings.HasSuffix(host, "."+site) {
			return true
		}
	}
	return false
}

// Admission 是 smart 模式的统一准入入口。规则、媒体预检和显式语义站点
// 都只产出 host 级 Evidence，由 decision.ResolveAdmission 统一收敛。
func (s *Server) Admission(host string) (bool, string) {
	ev := make([]decision.Evidence, 0, 3)
	if s.SmartDecrypt(host) {
		ev = append(ev, decision.Evidence{Engine: "rule", Scope: decision.ScopeHost, Confidence: 0.92, Reason: "ad-host"})
	}
	if s.SmartMediaAdmit(host) {
		ev = append(ev, decision.Evidence{Engine: "media", Scope: decision.ScopeHost, Confidence: 0.85, Reason: "preflight-ad-host"})
	}
	if s.semanticAdmit(host) {
		ev = append(ev, decision.Evidence{Engine: "semantic", Scope: decision.ScopeHost, Confidence: 0.70, Reason: "semantic-site"})
	}
	v := decision.ResolveAdmission(ev)
	return v.Allow, v.Reason
}

// SNIMatch 返回规则集里 $sni 标注的精确 host；SIGHUP 后自动跟随新规则。
func (s *Server) SNIMatch(host string) (string, bool) {
	if rs := s.rules.Load(); rs != nil {
		return rs.SNIMatch(host)
	}
	return "", false
}

// SNIRuleCount 返回规则集里可导出的 SNI 精确 host 数。
func (s *Server) SNIRuleCount() int {
	if rs := s.rules.Load(); rs != nil {
		return rs.SNICount()
	}
	return 0
}

// SNIAllowed 返回规则集里的显式 $sni 例外（含父域例外）。
func (s *Server) SNIAllowed(host string) bool {
	if rs := s.rules.Load(); rs != nil {
		return rs.SNIAllowed(host)
	}
	return false
}

// SNIAutoMatch 把 DNS 精确 host 阻断表复用到 ClientHello 阶段。
func (s *Server) SNIAutoMatch(host string) (string, bool) {
	if rs := s.rules.Load(); rs != nil {
		return rs.SNIAutoMatch(host)
	}
	return "", false
}

// newTransport 构造上游传输。h2=false 时强制 HTTP/1.1，用于规避源站 h2 实现不兼容。
// 标准路径共享一个 TLS session cache；可选 uTLS 路径见 upstream_utls.go。
func newTransport(cfg *config.Runtime, h2 bool, mtls *mtlsStore, route *hostRouter) http.RoundTripper {
	if cfg.UpstreamUTLS && (cfg.ProxyURL() == "" || strings.HasPrefix(strings.ToLower(cfg.ProxyURL()), "http://")) {
		return newUTLSTransport(cfg, h2, mtls, route)
	}
	return newStdTransport(cfg, h2, mtls, route)
}

// roundTripUpstream 给所有回源路径加“等响应头”上限。标准 Transport 有
// ResponseHeaderTimeout，但 uTLS 的 http2.Transport 没有；H3 也可能在
// QUIC 半开连接上长期挂起。这里用请求级 timer 只取消等待响应头的阶段，
// 响应头一旦返回就停止 timer，不打断后续响应体下载。
func roundTripUpstream(tr http.RoundTripper, req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(req.Context())
	var timedOut atomic.Bool
	timer := time.AfterFunc(upstreamHeaderTimeout, func() {
		timedOut.Store(true)
		cancel()
	})
	resp, err := tr.RoundTrip(req.WithContext(ctx))
	timer.Stop()
	if err != nil && timedOut.Load() && req.Context().Err() == nil {
		return nil, fmt.Errorf("%w after %s: %w", errUpstreamHeaderTimeout, upstreamHeaderTimeout, context.DeadlineExceeded)
	}
	return resp, err
}

func newStdTransport(cfg *config.Runtime, h2 bool, mtls *mtlsStore, route *hostRouter) *http.Transport {
	tr := &http.Transport{
		ForceAttemptHTTP2:   h2,
		DisableCompression:  true,
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
		// 上游必须有明确上限：生产 r81 的 p99 上游延迟 11.4s，但 max 到 310s，
		// 少数半开连接会把请求和客户端一起拖住。20s 覆盖正常跨境/视频源站，
		// 超时后按 fail-open 或 h1/h3 回退处理，不再无限等待。
		// 出站解析必须绕开系统 resolver：系统 resolver 通常就是本机 dnsmasq，
		// 它的上游是 netsanitizer 自己的 DNS 前置阻断，走它会让「本机直连回源」被
		// 自己拦掉（passthrough failed ... lookup on 127.0.0.1:53）。
		// 直连/代理建连都走多候选拨号：解析出多个 IP 时逐个短超时尝试，
		// 失败的 IP 回报 DNS 层，避免一个坏答案把整页拖到 20 秒超时。
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialResolved(ctx, cfg, network, addr)
		},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: upstreamHeaderTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: cfg.Insecure,
			// 回源也复用 TLS 会话，减少重复握手；与客户端侧共享配置是两件独立的事。
			ClientSessionCache: tls.NewLRUClientSessionCache(512),
		},
	}
	if certs := mtls.All(); len(certs) > 0 {
		// 标准库的 GetClientCertificate 拿不到 SNI，无法做到严格按 host 选证书；
		// 这里把全部客户端证书交给标准库按 AcceptableCAs/密钥类型筛选。
		// 需要精确按 host 选择时请启用 upstream_utls。
		tr.TLSClientConfig.Certificates = certs
	}
	if cfg.UpstreamCA != "" {
		if pem, err := os.ReadFile(cfg.UpstreamCA); err == nil {
			pool, _ := x509.SystemCertPool()
			if pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig.RootCAs = pool
			}
		}
	}
	if pu := cfg.ProxyURL(); pu != "" {
		if u, err := url.Parse(pu); err == nil {
			if route != nil {
				// 国内 IP 返回 nil，让标准 Transport 直连；国外 IP 返回代理 URL，
				// 由 Transport 自己完成 CONNECT，避免在这里重复实现代理协议。
				tr.Proxy = func(req *http.Request) (*url.URL, error) {
					if route.isDirect(req.Context(), req.URL.Hostname()) {
						return nil, nil
					}
					return u, nil
				}
			} else {
				tr.Proxy = http.ProxyURL(u)
			}
		}
	}
	if h2 {
		// 标准 Transport 的 h2 由 net/http 隐式配置，拿不到 Transport 句柄，
		// 无法设置保活；这里显式配置一次，与 uTLS 路径同口径：
		// 空闲 20s 就发 PING，5s 收不到 ACK 直接判死，避免复用到被源站
		// 静默回收的连接（upstream_pool_stale）。
		if h2t, err := http2.ConfigureTransports(tr); err == nil {
			h2t.ReadIdleTimeout = 20 * time.Second
			h2t.PingTimeout = 5 * time.Second
		}
	}
	return tr
}

// recordHit 记录一次拦截并维护 TOP 统计（有上限，避免内存无界增长）。
func (s *Server) noteAllow(r *http.Request, host, fullURL, reason, engine, client string) {
	if host == "" {
		return
	}
	s.stats.Allow.Add(1)
	n := s.stats.AllowSamples.Add(1)
	adLike := adLikeHost(host)
	// 广告/追踪特征域名全部记录；普通流量按 1/20 采样，避免日志被
	// 静态资源淹没，同时仍能偶尔暴露不在关键词里的遗漏。
	// 媒体请求即使不带广告关键词也要留证据：DFI 的页面会话关联需要
	// Referer/Sec-Fetch/路径来判断“这是不是正片旁边的贴片”。
	media := strings.HasPrefix(strings.ToLower(r.Header.Get("Accept")), "video/") ||
		strings.EqualFold(r.Header.Get("Sec-Fetch-Dest"), "video") || strings.EqualFold(r.Header.Get("Sec-Fetch-Dest"), "audio")
	if p := strings.ToLower(r.URL.Path); strings.HasSuffix(p, ".mp4") || strings.HasSuffix(p, ".m4s") ||
		strings.HasSuffix(p, ".m3u8") || strings.HasSuffix(p, ".ts") || strings.HasSuffix(p, ".mpd") {
		media = true
	}
	if !adLike && !media && n%20 != 0 {
		return
	}
	now := time.Now()
	s.allowMu.Lock()
	if s.allowSeen == nil || len(s.allowSeen) > 1024 {
		s.allowSeen = map[string]time.Time{}
	}
	// 同一 host 一分钟只记一条，防止高频轮询占满 recent。
	if last, ok := s.allowSeen[host]; ok && now.Sub(last) < time.Minute {
		s.allowMu.Unlock()
		return
	}
	s.allowSeen[host] = now
	h := AllowHit{
		Time:   now.Format("15:04:05"),
		Host:   host,
		URL:    fullURL,
		Reason: reason,
		Client: client,
		Engine: engine,
	}
	if len(h.URL) > 160 {
		h.URL = h.URL[:160] + "…"
	}
	s.allowRecent = append(s.allowRecent, h)
	if len(s.allowRecent) > 30 {
		s.allowRecent = s.allowRecent[len(s.allowRecent)-30:]
	}
	s.allowMu.Unlock()
	s.log.Printf("ALLOW %s reason=%s engine=%s url=%s", host, reason, engine, h.URL)
	if s.cfg != nil && s.cfg.DFIEnabled {
		s.writeAllowEvidence(r, host, fullURL, reason, engine, client, now)
	}
}

// writeAllowEvidence 把“规则放行但值得观察”的请求上下文写成 JSONL，供
// netsanitizer-dfi 做页面会话关联。这里只写证据，不参与拦截决策，也不记录
// Cookie/Authorization 等敏感头。
func (s *Server) writeAllowEvidence(r *http.Request, host, fullURL, reason, engine, client string, now time.Time) {
	if r == nil || s.cfg == nil || s.cfg.DFIBlockPath == "" {
		return
	}
	type evidence struct {
		Time         string `json:"time"`
		Host         string `json:"host"`
		URL          string `json:"url"`
		Path         string `json:"path"`
		Referer      string `json:"referer,omitempty"`
		Origin       string `json:"origin,omitempty"`
		SecFetchSite string `json:"sec_fetch_site,omitempty"`
		SecFetchMode string `json:"sec_fetch_mode,omitempty"`
		SecFetchDest string `json:"sec_fetch_dest,omitempty"`
		Client       string `json:"client,omitempty"`
		Engine       string `json:"engine,omitempty"`
		Reason       string `json:"reason,omitempty"`
	}
	e := evidence{
		Time: now.Format(time.RFC3339), Host: host, URL: fullURL, Path: r.URL.Path,
		Referer: r.Header.Get("Referer"), Origin: r.Header.Get("Origin"),
		SecFetchSite: r.Header.Get("Sec-Fetch-Site"), SecFetchMode: r.Header.Get("Sec-Fetch-Mode"),
		SecFetchDest: r.Header.Get("Sec-Fetch-Dest"), Client: client, Engine: engine, Reason: reason,
	}
	dir := filepath.Dir(s.cfg.DFIBlockPath)
	if dir == "." || dir == "" {
		dir = "/tmp/netsanitizer-dfi"
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(dir, "allow.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

// adLikeHost 用轻量关键词判断“值得观察的放行流量”。它不参与拦截决策，
// 只决定是否采样进 allow_recent。
func adLikeHost(host string) bool {
	h := strings.ToLower(host)
	for _, k := range []string{"ad", "ads", "advert", "track", "tracker", "analytics", "collect", "monitor", "stat", "telemetry", "log"} {
		if strings.Contains(h, k) {
			return true
		}
	}
	return false
}

func (s *Server) recordHit(h Hit) {
	if h.Engine == "" {
		h.Engine = "go"
	}
	if h.TS == 0 {
		h.TS = time.Now().Unix()
	}
	if len(h.URL) > 160 {
		h.URL = h.URL[:160] + "…"
	}
	s.hitMu.Lock()
	s.recent = append(s.recent, h)
	if len(s.recent) > recentMax {
		s.recent = s.recent[len(s.recent)-recentMax:]
	}
	if h.Kind == "html" || h.Kind == "css" || h.Kind == "semantic" || h.Kind == "dom" {
		s.contentRecent = append(s.contentRecent, h)
		if len(s.contentRecent) > 12 {
			s.contentRecent = s.contentRecent[len(s.contentRecent)-12:]
		}
	}
	if h.Rule != "" {
		s.ruleCnt[h.Rule]++
	}
	if h.Host != "" {
		s.hostCnt[h.Host]++
	}
	s.hitMu.Unlock()

	// 跨重启的按日排行放在锁外写入，避免两把锁嵌套
	if s.store != nil {
		s.store.Hit(h.Host, h.Rule)
	}
	// DFI 学习需要把“现有引擎拦过哪些域名”带到独立进程。
	// 只记录网络规则命中，元素隐藏/语义清理不算 URL 阻断，避免污染标签。
	if s.cfg != nil && s.cfg.BlockEvents != "" && (h.Kind == "rule" || h.Kind == "domain" || h.Kind == "builtin" || h.Kind == "dfi" || h.Kind == "hls") {
		s.logBlockEvent(h)
	}
}

// RecordDNSHit 由 dnsstrip 回调：DNS 层 NXDOMAIN 命中记入最近拦截。
// 同一 host 30 秒内只记一次，避免 opt.doubao.com 这类高频查询把 HTTP 记录挤出列表。
func (s *Server) RecordDNSHit(host, rule, client string) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return
	}
	now := time.Now()
	s.dnsHitMu.Lock()
	if s.dnsHitLast == nil || len(s.dnsHitLast) > 512 {
		s.dnsHitLast = make(map[string]time.Time, 64)
	}
	if last, ok := s.dnsHitLast[host]; ok && now.Sub(last) < 30*time.Second {
		s.dnsHitMu.Unlock()
		return
	}
	s.dnsHitLast[host] = now
	s.dnsHitMu.Unlock()
	if client == "" {
		client = "dns"
	}
	s.cross.NoteDNS(host, rule)
	s.recordHit(Hit{
		Time:   now.Format("15:04:05"),
		Host:   host,
		Rule:   rule,
		Client: client,
		Kind:   "dns",
		Engine: "dns",
	})
}

func (s *Server) noteDFIContext(client, host string, r *http.Request, resp *http.Response, ctype string, cssN, semN, htmlN int, match rules.Result, yara bool, bodyN int) {
	log := ctxLogger.Load()
	if log == nil || host == "" || r == nil {
		return
	}
	length := resp.ContentLength
	if bodyN > 0 {
		length = int64(bodyN)
	}
	log.Note(dfi.ContextEntry{
		Client:      client,
		Host:        host,
		Method:      r.Method,
		Path:        r.URL.Path,
		Query:       r.URL.RawQuery,
		Status:      resp.StatusCode,
		ContentType: ctype,
		Length:      length,
		HTML:        htmlN,
		CSS:         cssN,
		Semantic:    semN,
		Rule:        match.Rule,
		Engine:      match.Engine,
		YARA:        yara,
	})
}

func (s *Server) logBlockEvent(h Hit) {
	b, err := json.Marshal(struct {
		Time   string `json:"time"`
		Host   string `json:"host"`
		URL    string `json:"url,omitempty"`
		Rule   string `json:"rule"`
		Kind   string `json:"kind"`
		Engine string `json:"engine"`
		Client string `json:"client"`
	}{h.Time, h.Host, h.URL, h.Rule, h.Kind, h.Engine, h.Client})
	if err != nil {
		return
	}
	s.blockLogMu.Lock()
	defer s.blockLogMu.Unlock()
	// 事件文件只服务 DFI 弱标签，不需要无限增长；每 256 条检查一次，超过 16MB 滚动。
	if s.blockLogN.Add(1)%256 == 0 {
		if fi, err := os.Stat(s.cfg.BlockEvents); err == nil && fi.Size() > 16*1024*1024 {
			_ = os.Rename(s.cfg.BlockEvents, s.cfg.BlockEvents+".1")
		}
	}
	f, err := os.OpenFile(s.cfg.BlockEvents, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()
}

// noteHTMLSemSkip 记录首屏语义没有生效的原因，按 host 5 分钟节流。
func (s *Server) noteHTMLSemSkip(host, why string) {
	s.cssMu.Lock()
	key := "semhtml:" + host
	if last, ok := s.cssHit[key]; ok && time.Since(last) < 5*time.Minute {
		s.cssMu.Unlock()
		return
	}
	s.cssHit[key] = time.Now()
	if len(s.cssHit) > 4096 {
		s.cssHit = map[string]time.Time{}
	}
	s.cssMu.Unlock()
	s.log.Printf("SEM-HTML-SKIP host=%s %s", host, why)
}

// noteCSS 记录一次元素隐藏注入：更新计数、写日志，并按 host 做 90 秒节流后进入“最近拦截”。
func (s *Server) noteCSS(client, host, url string, n int, engine string) {
	if n <= 0 {
		return
	}
	s.cssMu.Lock()
	last := s.cssHit[host]
	if time.Since(last) < 90*time.Second {
		s.cssMu.Unlock()
		return
	}
	s.cssHit[host] = time.Now()
	if len(s.cssHit) > 512 {
		s.cssHit = map[string]time.Time{}
	}
	s.cssMu.Unlock()

	s.stats.CSSPages.Add(1)
	s.stats.CSSRules.Add(uint64(n))
	if s.cfg.Verbose {
		s.log.Printf("HIDE %s selectors=%d", host, n)
	}
	rule := fmt.Sprintf("元素隐藏/删除 %d 条", n)
	s.logHit(client, host, rule, "HIDE")
	s.recordHit(Hit{
		Time:   time.Now().Format("15:04:05"),
		Host:   host,
		URL:    url,
		Rule:   rule,
		Client: client,
		Kind:   "css",
		Engine: engine,
	})
}

// noteHTML 记录 Rust HTML 物理净化。它和 CSS 注入使用独立节流表，
// 这样同一页面既删节点又注入样式时，两条命中都能保留各自的引擎。
func (s *Server) noteHTML(client, host, url string, n int) {
	if n <= 0 {
		return
	}
	s.htmlMu.Lock()
	last := s.htmlHit[host]
	if time.Since(last) < 90*time.Second {
		s.htmlMu.Unlock()
		return
	}
	s.htmlHit[host] = time.Now()
	if len(s.htmlHit) > 512 {
		s.htmlHit = map[string]time.Time{}
	}
	s.htmlMu.Unlock()

	// HTML 物理净化不计入 CSS 隐藏统计：CSS 只统计样式注入命中，
	// 节点删除数已由 html_rust_removed 单独记账，避免两个口径互相污染。
	s.log.Printf("HTML-CLEAN %s removed=%d client=%s engine=rust-html", host, n, client)
	s.recordHit(Hit{
		Time:   time.Now().Format("15:04:05"),
		Host:   host,
		URL:    url,
		Rule:   fmt.Sprintf("HTML 物理净化 %d 节点", n),
		Client: client,
		Kind:   "html",
		Engine: "rust-html",
	})
}

// noteSemantic 记录一次内容层广告清理（JSON 中删除的广告条目）。
func (s *Server) noteSemantic(client, host, url string, n int, engine string) {
	if n <= 0 {
		return
	}
	s.stats.SemDropped.Add(uint64(n))
	if s.cfg.Verbose {
		s.log.Printf("SEMANTIC %s dropped=%d", host, n)
	}
	rule := fmt.Sprintf("语义过滤 %d 条", n)
	s.logHit(client, host, rule, "SEMANTIC")
	s.recordHit(Hit{
		Time:   time.Now().Format("15:04:05"),
		Host:   host,
		URL:    url,
		Rule:   rule,
		Client: client,
		Kind:   "semantic",
		Engine: engine,
	})
}

func topN(m map[string]int, n int) []CountItem {
	items := make([]CountItem, 0, len(m))
	for k, v := range m {
		items = append(items, CountItem{Name: k, Count: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		return items[i].Name < items[j].Name
	})
	if len(items) > n {
		items = items[:n]
	}
	return items
}

// normalizeListenAddrs 把双栈 [::]:port 拆成独立 IPv4 + IPv6 两个监听地址。
//
// TPROXY 的 socket 匹配是地址族相关的：一个 [::] 双栈 socket 只能可靠接收
// IPv6 TPROXY，IPv4 重定向连接会因为没有独立 IPv4 transparent socket 而被
// 内核丢弃。因此默认的 [::]:18080 在 Linux 上实际展开为 0.0.0.0:18080 和
// [::]:18080 两个 listener，二者分别设置 IP_TRANSPARENT / IPV6_TRANSPARENT。
func normalizeListenAddrs(addrs []string) []string {
	out := make([]string, 0, len(addrs)*2)
	seen := make(map[string]struct{}, len(addrs)*2)
	add := func(addr string) {
		if addr == "" {
			return
		}
		if _, ok := seen[addr]; ok {
			return
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	for _, addr := range addrs {
		add(addr)
		host, port, err := net.SplitHostPort(addr)
		if err != nil || host != "::" {
			continue
		}
		add(net.JoinHostPort("0.0.0.0", port))
	}
	return out
}

// ListenAndServe 启动透明代理监听。Linux 下带 IP_TRANSPARENT。
func (s *Server) ListenAndServe(addr string) error {
	return s.ListenAndServeMulti([]string{addr}, false)
}

// ListenAndServeMulti 在同一个进程内监听多个地址；reusePort=true 时每个 socket
// 打开 SO_REUSEPORT。端口集合仍由 nft 的 ct mark 分流，单进程共享规则/证书/
// 上游连接池，避免多进程各自加载一份 20 万条规则。
func (s *Server) ListenAndServeMulti(addrs []string, reusePort bool) error {
	if len(addrs) == 0 {
		return fmt.Errorf("no listen address")
	}
	addrs = normalizeListenAddrs(addrs)
	if len(addrs) == 0 {
		return fmt.Errorf("no listen address after normalize")
	}
	lns := make([]net.Listener, 0, len(addrs))
	for _, addr := range addrs {
		ln, err := listenTransparentOpt(addr, reusePort)
		if err != nil {
			for _, old := range lns {
				_ = old.Close()
			}
			return fmt.Errorf("listen %s: %w", addr, err)
		}
		lns = append(lns, ln)
		s.log.Printf("listening on %s (mode=%s, reuseport=%v)", addr, s.cfg.Mode, reusePort)
	}

	errCh := make(chan error, len(lns))
	for _, ln := range lns {
		go func(l net.Listener) {
			for {
				c, err := l.Accept()
				if err != nil {
					errCh <- err
					return
				}
				select {
				case s.connSem <- struct{}{}:
					go func() {
						defer func() { <-s.connSem }()
						s.handle(c)
					}()
				default:
					s.stats.ConnLimited.Add(1)
					_ = c.Close()
				}
			}
		}(ln)
	}
	err := <-errCh
	for _, ln := range lns {
		_ = ln.Close()
	}
	return err
}

func (s *Server) handle(c net.Conn) {
	s.handleConn(c, false)
}

// handleDelegated 由 Rust 主边缘通过 SCM_RIGHTS 递来的 socket 走这里：
// 仍然复用完整的 ClientHello/策略/ECH/证书固定逻辑，但强制把 smart 的
// “未命中规则”直通改成解密尝试，否则委托没有意义。
func (s *Server) handleDelegated(c net.Conn) {
	s.handleConn(c, true)
}

func (s *Server) handleConn(c net.Conn, forceDecrypt bool) {
	defer c.Close()
	// 单个连接里的任何 panic 都不能带走整个 Go 进程；尤其是 Rust 通过
	// SCM_RIGHTS 委托过来的 socket，getpeername 可能拿不到地址。
	defer func() {
		if r := recover(); r != nil {
			s.stats.Errors.Add(1)
			s.log.Printf("panic in handleConn: %v\n%s", r, debug.Stack())
		}
	}()
	t0 := time.Now()

	clientIP := hostOnly(addrString(c.RemoteAddr()))
	if clientIP == "" {
		clientIP = "unknown"
	}
	port := 443
	if ta, ok := c.LocalAddr().(*net.TCPAddr); ok && ta != nil && ta.Port != 0 {
		port = ta.Port
	}

	br := bufio.NewReaderSize(c, 4096)
	// 服务端先发 banner 的协议（SSH/SMTP/FTP/MySQL…）客户端不会先说话，
	// 死等首字节会把连接锁死。非 80/443 端口先等 500ms，仍无客户端字节就
	// 按原目的直通；80/443 保持原语义（浏览器预连接会稍后才发 ClientHello）。
	if port != 443 && port != 80 {
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	}
	head, err := br.Peek(1)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			_ = c.SetReadDeadline(time.Time{})
			if dstIP, _, perr := net.SplitHostPort(addrString(c.LocalAddr())); perr == nil &&
				dstIP != "" && dstIP != "127.0.0.1" && dstIP != "::1" && dstIP != "::" {
				s.stats.Passthrough.Add(1)
				s.logHit(clientIP, "", "idle:passthrough", "PASS")
				s.passthrough(c, dstIP, port)
				return
			}
		}
		s.noteConnFailure(err)
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	conn0 := &readerConn{Conn: c, r: br}

	// 显式代理 CONNECT：应答 200 后按 TLS 连接处理（便于不接 iptables 联调）
	if head[0] == 'C' {
		if pre, perr := br.Peek(8); perr == nil && strings.HasPrefix(string(pre), "CONNECT ") {
			req, rerr := http.ReadRequest(br)
			if rerr != nil {
				s.noteConnFailure(rerr)
				return
			}
			host := hostOnly(req.Host)
			cport := 443
			if h, p, serr := net.SplitHostPort(req.Host); serr == nil {
				host = h
				if n, e := strconv.Atoi(p); e == nil {
					cport = n
				}
			}
			if _, werr := c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); werr != nil {
				return
			}
			s.handleTLS(conn0, clientIP, cport, host, t0, forceDecrypt)
			return
		}
	}

	// 非 TLS 记录（0x16）：先看是不是 HTTP 方法，否则按原目的地直通。
	// all 模式接管任意 TCP，SSH/SMTP/自定义协议的首字节不可能是 TLS 记录，
	// 早前无条件交给 http.Server 只会解析失败并把连接挂死；443 上出现非 TLS
	// 字节仍视为异常，保持断开，避免把可疑二进制喂给 HTTP 栈。
	if head[0] != 0x16 {
		pre, _ := br.Peek(4)
		httpLike := strings.HasPrefix(string(pre), "GET ") || strings.HasPrefix(string(pre), "POST") ||
			strings.HasPrefix(string(pre), "HEAD") || strings.HasPrefix(string(pre), "PRI ") ||
			strings.HasPrefix(string(pre), "PUT ") || strings.HasPrefix(string(pre), "DELE") ||
			strings.HasPrefix(string(pre), "PATC")
		if !httpLike {
			if port != 443 {
				if dstIP, _, perr := net.SplitHostPort(addrString(conn0.LocalAddr())); perr == nil &&
					dstIP != "" && dstIP != "127.0.0.1" && dstIP != "::1" && dstIP != "::" {
					s.stats.Passthrough.Add(1)
					s.logHit(clientIP, "", "plain:passthrough", "PASS")
					s.passthrough(conn0, dstIP, port)
					return
				}
			}
			s.log.Printf("non-TLS/non-HTTP bytes on %d from %s; closing", port, clientIP)
			return
		}
		s.stats.Decrypt.Add(1)
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				s.serveHTTP(w, r, requestHost(r, ""), clientIP, port, true)
			}),
			ReadHeaderTimeout: 10 * time.Second,
		}
		_ = srv.Serve(newSingleConn(conn0))
		return
	}

	s.handleTLS(conn0, clientIP, port, "", t0, forceDecrypt)
}

func (s *Server) handleTLS(conn0 net.Conn, clientIP string, port int, forcedHost string, waitStart time.Time, forceDecrypt bool) {
	info, conn, err := sni.Peek(conn0, 16*1024)
	if err != nil {
		s.noteConnFailure(err)
		return
	}
	// 从 TCP 建连到完整 ClientHello 的等待单独统计；这段常包含客户端预连接空闲，
	// 与真正的证书交换耗时混在一起会把 TLS p95 拉到秒级。
	s.lat.tlsWait.observe(time.Since(waitStart))

	// 无法取得 SNI 且是 443：无法安全终止，直接断开。
	host := info.SNI
	if host == "" {
		host = forcedHost
	}

	// 带 ECH 的连接：先按「可能是 GREASE」尝试解密，握手失败再回写为真 ECH 直通。
	// 判断依据优先看 DNS 观察（该域名是否发布过 ech），无观察记录时先试一次。
	if info.ECH && s.cfg.ECHMode != "block" {
		decryptECH := echGreaseHost(s.cfg.ECHGreaseSites, host)
		if !decryptECH && s.echLookup != nil && host != "" {
			if had, known := s.echLookup(host); known {
				decryptECH = !had
			} else {
				// 未知：先试解密；成功会回写「无 ech」缓存，失败会回写「有 ech」改直通。
				decryptECH = true
			}
		}
		if decryptECH && s.cfg.Verbose {
			s.log.Printf("ECH trial host=%s client=%s", host, clientIP)
		}
		if !decryptECH {
			if s.cfg.Verbose {
				s.log.Printf("ECH hello host=%s config_id=%d kdf=%d aead=%d enc=%d client=%s", host, info.ECHID, info.ECHKDF, info.ECHAEAD, info.ECHENC, clientIP)
			}
			target := host
			if target == "" {
				// 透明代理下 LocalAddr 即原始目的地址
				if dstIP, _, perr := net.SplitHostPort(addrString(conn0.LocalAddr())); perr == nil {
					target = dstIP
				}
			}
			if target == "" {
				s.stats.Errors.Add(1)
				return
			}
			s.stats.Passthrough.Add(1)
			s.logHit(clientIP, host, "ech:passthrough", "PASS")
			s.passthrough(conn, target, port)
			return
		}
	}

	if host == "" {
		// 没有 SNI（含部分 GREASE ECH 不带外层 SNI 的情况）：无法签证书，
		// 按目的 IP 直通，避免整条连接失败。
		if dstIP, _, perr := net.SplitHostPort(addrString(conn0.LocalAddr())); perr == nil && dstIP != "" &&
			dstIP != "127.0.0.1" && dstIP != "::1" && dstIP != "::" {
			s.stats.Passthrough.Add(1)
			s.logHit(clientIP, "", "no-sni:passthrough", "PASS")
			s.passthrough(conn, dstIP, port)
			return
		}
		s.stats.Errors.Add(1)
		s.log.Printf("no SNI from %s, closing", clientIP)
		return
	}

	dec := s.pol.Decide(clientIP, host)

	// Rust 主边缘已经判定自己无法兼容解密，把连接递给了 Go。此时 Go 的
	// smart 若仍按“未命中规则”直通，等于把问题原样丢回客户端；只在
	// default:smart-no-rule 这一种情况下强制解密，显式 passthrough、内置
	// 兼容列表、客户端证书固定等策略仍优先。
	if forceDecrypt && dec.Action == policy.Passthrough && dec.Reason == "default:smart-no-rule" {
		dec = policy.Decision{Action: policy.Decrypt, Reason: "delegate:force-decrypt"}
	}

	if info.ECH && s.cfg.ECHMode == "block" {
		dec = policy.Decision{Action: policy.Block, Reason: "ech:blocked"}
	}
	// 看门狗优先于普通策略：该 host 在窗口内已被判定“MITM 不兼容”，
	// 临时直通比继续解坏更安全；到期自动恢复，不写死。
	if reason, ok := s.sitePassthroughFor(host); ok && dec.Action != policy.Block {
		dec = policy.Decision{Action: policy.Passthrough, Reason: reason}
	}

	switch dec.Action {
	case policy.Block:
		s.stats.Block.Add(1)
		action := "POLICY-BLOCK"
		if strings.HasPrefix(dec.Reason, "sni:") {
			s.stats.SNIBlock.Add(1)
			action = "SNI-BLOCK"
		}
		s.stats.BlockedURLs.Add(1)
		s.logHit(clientIP, host, dec.Reason, action)
		s.recordHit(Hit{
			Time:   time.Now().Format("15:04:05"),
			Host:   host,
			URL:    "https://" + host + "/",
			Rule:   dec.Reason,
			Client: clientIP,
			Kind:   "policy",
			Engine: string(orchestrator.EnginePolicy),
		})
		return

	case policy.Passthrough:
		s.stats.Passthrough.Add(1)
		s.logHit(clientIP, host, dec.Reason, "PASS")
		s.passthrough(conn, host, port)
		return
	}

	// 非 HTTP 的 TLS/ALPN（DoT、私有二进制协议、STARTTLS 等）不能按 HTTP
	// 解，否则会把连接解坏。这里在终止 TLS 前直接 splice；h2/http1.1 或无
	// ALPN 的旧客户端仍按原逻辑解密。
	if s.cfg.UnknownALPNPassthrough && isNonHTTPALPN(info.ALPN) {
		s.stats.ALNPPassthrough.Add(1)
		s.logHit(clientIP, host, dec.Reason+"/alpn:"+joinALPN(info.ALPN), "PASS")
		s.passthrough(conn, host, port)
		return
	}

	// 解密路径
	s.stats.Decrypt.Add(1)
	// 站点看门狗按“HTTP 请求”计数，在 serveHTTP 每次请求入口调用。
	// 这里按 TLS 连接计数会让 H2 多路复用把失败率放大，不能放在此处。
	allowRewrite := dec.Action != policy.DecryptURL
	// 用计数连接包一层，记录握手阶段客户端实际发来的字节数。
	// 0 字节＝客户端只是预连接后直接关闭，属正常现象；≥ 100 字节说明它
	// 已发出完整 ClientHello（也就已经收到本地证书），此时中断几乎必然是
	// 证书固定/自签校验失败。旧实现把这两种情况都并进 client_aborts，
	// 于是后者既不学习直通也不触发看门狗，同一主机每次重试都要先失败一次
	// （registry.npmmirror.com、sf3-cn.feishucdn.com 反复刷 handshake-failed）。
	cc := &countingConn{Conn: conn}
	tlsConn := tls.Server(cc, s.tlsServer)
	hsStart := time.Now()
	if err := tlsConn.Handshake(); err != nil {
		// 失败握手分三类：预连接后直接关闭（0 字节，不计失败）、已发
		// ClientHello 后 RST（证书被拒的形态，计失败并走看门狗）、其它
		// 明确错误（证书固定/mTLS/协议不匹配）。
		// 只有明确的证书类错误才进入 pinning 学习，避免把普通站点误学成直通。
		// 规则命中（rule:ad-host 等）是“本来就要拦”的主机，握手失败是
		// 失败关闭，不能学成直通，否则广告反而被放行。
		keepFailClosed := strings.HasPrefix(dec.Reason, "rule:")
		spoke := cc.n >= 100 // 客户端已发出完整 ClientHello
		switch {
		case isClientAbort(err) && !spoke:
			s.stats.ClientAborts.Add(1)
			s.stats.countAbort("tls")
			// 预连接/客户端取消不是站点兼容性问题，不计入看门狗 abort 率。
		case isClientAbort(err) && spoke:
			// 发出 ClientHello 后在收证书阶段 RST：证书固定/自签校验失败的
			// 典型形态。走 hello-abort 通道（3 次触发、30 分钟直通）：比明示
			// 证书错误的门槛略高，避免浏览器取消导航导致的偶发中断被放大成
			// 直通；同时不再永久重试。
			s.stats.Errors.Add(1)
			s.stats.TLSFailures.Add(1)
			s.stats.countAbort("tls-cert")
			s.noteError(host, err, "tls")
			if !keepFailClosed {
				s.noteSiteFailure(host, "hello-abort")
			}
		default:
			s.stats.Errors.Add(1)
			s.stats.TLSFailures.Add(1)
			s.noteError(host, err, "tls")
			if !keepFailClosed {
				s.noteSiteFailure(host, "tls")
			}
			if isPinOrMTLSError(err) {
				s.pol.RecordFailure(host)
			} else if !keepFailClosed {
				// 非取消类的握手失败几乎都是客户端不接受本地证书（部分 App 对
				// CDN 域名同样做固定校验）。这类失败重试也不会成功，按失败计数
				// 学习成直通，避免同一主机反复 5 分钟一轮地解坏。
				s.pol.RecordFailure(host)
			}
		}
		if info.ECH && s.echMark != nil && host != "" && !isClientAbort(err) {
			// 带 ECH 的连接解密失败：说明该域名确实有可用的 ECHConfig
			// （可能来自 DoH 或客户端内置缓存），后续同类连接改为直通。
			s.echMark(host)
		}
		s.logHit(clientIP, host, dec.Reason+"/handshake-failed", "FAIL")
		return
	}
	s.lat.tls.observe(time.Since(hsStart))
	s.pol.RecordSuccess(host)
	if info.ECH && host != "" && s.echNoECH != nil {
		// 带 ECH 还能解密成功，说明没有真实配置（GREASE），缓存下来不再探测。
		s.echNoECH(host)
	}
	if s.cfg.Verbose {
		s.logHit(clientIP, host, dec.Reason, "DECRYPT")
	}

	alpn := tlsConn.ConnectionState().NegotiatedProtocol
	switch alpn {
	case "h2":
		s.serveH2(tlsConn, host, clientIP, port, allowRewrite)
	default:
		// Serve(newSingleConn) 不是 ServeTLS，Go 不会回填 r.TLS；这里显式
		// 注入连接状态，否则 serveHTTP 会把解密后的请求误判成明文 HTTP，
		// 按 http://host:443 回源（源站直接 400/EOF，全量解密时大面积白屏）。
		connState := tlsConn.ConnectionState()
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS == nil {
					r.TLS = &connState
				}
				s.serveHTTP(w, r, requestHost(r, host), clientIP, port, allowRewrite)
			}),
			ReadHeaderTimeout: 10 * time.Second,
		}
		_ = srv.Serve(newSingleConn(tlsConn))
	}
}

// h1Host 报告该站点是否已被标记为只走 HTTP/1.1。
func (s *Server) h1Host(host string) bool {
	s.h1Mu.Lock()
	defer s.h1Mu.Unlock()
	return s.h1Hosts[host]
}

func isNonHTTPALPN(alpn []string) bool {
	if len(alpn) == 0 {
		return false // 旧客户端不带 ALPN，按 HTTP/1.x 处理
	}
	for _, p := range alpn {
		switch strings.ToLower(strings.TrimSpace(p)) {
		case "h2", "http/1.1", "http/1.0":
			return false
		}
	}
	return true
}

func joinALPN(alpn []string) string {
	if len(alpn) == 0 {
		return "none"
	}
	if len(alpn) > 3 {
		alpn = alpn[:3]
	}
	return strings.Join(alpn, ",")
}

func (s *Server) markH1(host string) {
	s.h1Mu.Lock()
	defer s.h1Mu.Unlock()
	if len(s.h1Hosts) > 2048 {
		s.h1Hosts = map[string]bool{}
	}
	s.h1Hosts[host] = true
}

// markStd 记住“该站点拒绝 Chrome 指纹 ClientHello、必须用标准 TLS 回源”。
// 负缓存 30 分钟，到期自动重试 uTLS，避免一次偶发 alert 永久关掉指纹模拟。
func (s *Server) markStd(host string) {
	s.stdMu.Lock()
	defer s.stdMu.Unlock()
	if len(s.stdHosts) > 4096 {
		s.stdHosts = map[string]time.Time{}
	}
	s.stdHosts[host] = time.Now().Add(30 * time.Minute)
}

// stdHost 报告该站点是否处于“必须标准 TLS”窗口内。
func (s *Server) stdHost(host string) bool {
	s.stdMu.Lock()
	defer s.stdMu.Unlock()
	until, ok := s.stdHosts[host]
	if !ok {
		return false
	}
	if time.Now().After(until) {
		delete(s.stdHosts, host)
		return false
	}
	return true
}

// isTLSLocalAlert 判断上游错误是不是“客户端自己放弃握手”（tls: internal error /
// bad certificate 之类的 alert）。这类错误与站点指纹策略有关，换标准 TLS 常能通。
func isTLSLocalAlert(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	for _, pat := range []string{
		"tls: internal error",
		"tls: handshake failure",
		"tls: illegal parameter",
		"tls: unrecognized",
		"tls: no application protocol",
	} {
		if strings.Contains(msg, pat) {
			return true
		}
	}
	return false
}

// h3BadHost 报告该站点是否刚被判定为 H3 不可用。负缓存只影响回源选择，
// 不影响客户端侧 H3；客户端仍然可以走 H3，只是 NetSanitizer 用 TCP 回源。
func (s *Server) h3BadHost(host string) bool {
	s.h3BadMu.Lock()
	defer s.h3BadMu.Unlock()
	until, ok := s.h3Bad[host]
	if !ok {
		return false
	}
	if time.Now().After(until) {
		delete(s.h3Bad, host)
		return false
	}
	return true
}

func (s *Server) markH3Bad(host string) {
	s.h3BadMu.Lock()
	defer s.h3BadMu.Unlock()
	if len(s.h3Bad) > 2048 {
		s.h3Bad = map[string]time.Time{}
	}
	s.h3Bad[host] = time.Now().Add(10 * time.Minute)
}

func (s *Server) h3BadHostCount() int {
	s.h3BadMu.Lock()
	defer s.h3BadMu.Unlock()
	now := time.Now()
	for h, until := range s.h3Bad {
		if now.After(until) {
			delete(s.h3Bad, h)
		}
	}
	return len(s.h3Bad)
}

func (s *Server) passthrough(c net.Conn, host string, port int) {
	addr := net.JoinHostPort(host, fmt.Sprint(port))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// 直通必须复用与解密路径相同的路由：国内直连、国外走 upstream_proxy。
	// 之前这里直接 net.DialTimeout，绕过了 hostRouter / 代理解析，导致
	// 证书固定、ECH、无 SNI 等直通站点在境外网络下大量失败。
	upstream, err := dialUpstream(ctx, s.cfg, "tcp", addr, s.route)
	if err != nil {
		s.stats.Errors.Add(1)
		s.noteError(host, err, "passthrough")
		s.log.Printf("passthrough failed for %s: %v", addr, err)
		return
	}
	defer upstream.Close()

	// 裸 TCP 转发保留 io.Copy：Linux 下 TCPConn.ReadFrom 会走 splice 零拷贝，
	// 换成用户态 64KB 缓冲会多两次内存拷贝，反而更慢。
	go func() {
		_, _ = io.Copy(upstream, c)
		_ = upstream.Close()
	}()
	_, _ = io.Copy(c, upstream)
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request, host, clientIP string, port int, allowRewrite bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	targetHost := host
	if targetHost == "" {
		targetHost = hostOnly(r.Host)
	}
	if s.handleAssistant(w, r) {
		return
	}
	if s.handleSemanticFeedback(w, r) {
		return
	}
	if s.handlePageEvent(w, r) {
		return
	}
	if s.isDoHHost(targetHost) {
		s.dohHits.Add(1)
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	// 每个被代理的 HTTP 请求计一次站点尝试，和后面的 4xx/5xx 同分母。
	s.noteSiteAttempt(targetHost)

	scheme := "https"
	if r.URL.IsAbs() && r.URL.Scheme != "" {
		scheme = r.URL.Scheme
	} else if r.TLS == nil && r.ProtoMajor < 3 {
		// 明文 HTTP（含 all 模式下非 80 端口）没有 TLS 状态；HTTP/3 的请求
		// 也没有 r.TLS，但 ProtoMajor=3，仍按 https 回源。
		scheme = "http"
	}
	// 非默认端口必须带进回源 URL：all 模式会接管 8080 等端口的明文 HTTP，
	// 之前固定 80 会导致回源端口错、请求必然失败。
	targetHostPort := targetHost
	if (scheme == "http" && port != 80) || (scheme == "https" && port != 443) {
		targetHostPort = net.JoinHostPort(targetHost, strconv.Itoa(port))
	}
	fullURL := scheme + "://" + targetHostPort + r.URL.RequestURI()
	start := time.Now()
	trc := Trace{
		Time:    time.Now().Format("15:04:05"),
		FlowID:  strconv.FormatInt(s.started.Unix(), 36) + "-" + strconv.FormatUint(s.flowSeq.Add(1), 36),
		Proto:   r.Proto,
		Client:  clientIP,
		Host:    targetHost,
		URL:     fullURL,
		Ruleset: s.rulesetID,
		Build:   s.buildVer,
	}
	xt := s.cross.Begin(targetHost, fullURL, clientIP)
	defer xt.End()
	// DNS canary：测试客户端在 DNS 层已拿到真实解析，HTTP 层在此真正阻断，
	// 同时留下 EngineDNS + EngineURL 的同一请求对，供 DFI 学习正样本。
	if rule, ok := s.canaryHitFor(targetHost); ok {
		s.stats.DNSCanary.Add(1)
		s.stats.Block.Add(1)
		s.stats.BlockedURLs.Add(1)
		trc.Action = "block"
		trc.Rule = "dns-canary:" + rule
		xt.Note(crosspkg.EngineDNS, "block", rule, "dns-canary")
		xt.Note(crosspkg.EngineURL, "block", "dns-canary:"+rule, "url-block")
		s.recordHit(Hit{
			Time:   time.Now().Format("15:04:05"),
			Host:   targetHost,
			URL:    fullURL,
			Rule:   "dns-canary:" + rule,
			Client: clientIP,
			Kind:   "domain",
			Engine: "dns",
		})
		http.Error(w, "blocked by netsanitizer dns canary", http.StatusForbidden)
		return
	}
	defer func() {
		total := time.Since(start)
		trc.TotalMS = ms(total)
		s.lat.total.observe(total)
		if trc.Action == "" {
			trc.Action = "pass"
		}
		trc.Evidence = xt.Signals()
		s.recordTrace(trc)
	}()
	s.stats.TotalURLs.Add(1)
	rs := s.rules.Load()
	matchStart := time.Now()
	match, _ := s.matchRequest(rs, targetHost, fullURL, r.Header.Get("Sec-Fetch-Dest"), r.Header.Get("Referer"), r.Method)
	trc.Engine = match.Engine
	// 已晋级规则被显式例外/直通放行时记一次 allow。只有 match.Rule 非空
	// 才说明有更高优先级规则明确放行，普通未命中不会进入这里。
	if !match.Block && match.Rule != "" && s.policy != nil {
		s.policy.NoteAllowed(targetHost, r.URL.Path)
	}
	if s.shadow != nil {
		s.shadow.Match(targetHost, fullURL, r.Header.Get("Sec-Fetch-Dest"), r.Header.Get("Referer"), r.Method, match)
	}
	pageHost := targetHost
	if ref := r.Header.Get("Referer"); ref != "" {
		if ph := hostFromURL(ref); ph != "" {
			pageHost = ph
		}
	}
	// $mp4 请求阶段只标记候选，等上游响应头确认是视频后再返回空白 MP4；
	// 避免同 host 的 JSON/API 被误重定向。
	deferMP4 := false
	var pageFlags uint8
	if rs != nil {
		pageFlags = rs.PageFlags(pageHost)
	}
	matchDur := time.Since(matchStart)
	s.lat.match.observe(matchDur)
	trc.MatchMS = ms(matchDur)
	trc.CacheHit = match.Cached
	isDocument := r.Header.Get("Sec-Fetch-Dest") == "document" || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
	if _, kind := s.antiSurrogate(targetHost, fullURL, isDocument); kind != "" {
		trc.Action = "rewrite"
		trc.Rule = "anti-surrogate:" + kind
		xt.Note(crosspkg.EngineAnti, "confirm", trc.Rule, "surrogate")
		s.serveSurrogate(w, targetHost, fullURL, kind)
		return
	}
	if match.Block {
		trc.Action = "block"
		trc.Rule = match.Rule
		xt.Note(crosspkg.EngineURL, "block", match.Rule, match.Engine)
		s.stats.Block.Add(1)
		s.stats.BlockedURLs.Add(1)
		s.logHit(clientIP, targetHost, "rule:"+match.Rule, "ENGINE-BLOCK")
		s.recordHit(Hit{
			Time:   time.Now().Format("15:04:05"),
			Host:   targetHost,
			URL:    fullURL,
			Rule:   match.Rule,
			Client: clientIP,
			Kind:   "rule",
			Engine: match.Engine,
		})
		if match.Redirect != "" {
			// uBO $redirect / ABP $rewrite：返回等类型的空资源，页面不会出现破图或脚本报错。
			if strings.EqualFold(match.Redirect, "blank-mp4") {
				deferMP4 = true
			} else {
				writeRedirectStub(w, match.Redirect)
				return
			}
		}
		if !deferMP4 {
			if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "image") {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			http.Error(w, "blocked by netsanitizer", http.StatusForbidden)
			return
		}
	}
	// URL 规则放行也必须记账，否则交叉账本永远只有 block 一个引擎 verdict，
	// multi_engine 会被结构性压成 0。
	xt.Note(crosspkg.EngineURL, "allow", "", "url-pass")

	// URL 线性模型：只按 host+path 精确执行，不升级成整域阻断。默认 shadow
	// 只计数；模型 ready 且配置 enforce 时才真正返回 403。文档请求永远跳过，
	// 避免模型把页面主文档当成广告端点。
	if e, hit := s.urlModelHit(targetHost, r.URL.Path); hit {
		if _, _, _, loaded := s.urlModelStats(); !loaded.IsZero() {
			trc.Model = "url-linear@" + loaded.UTC().Format("20060102T150405Z")
		}
		s.urlModelHits.Add(1)
		s.orch.Observe(orchestrator.Evidence{
			Engine: orchestrator.EngineURL, Stage: "request", Scope: "url",
			Action: "url-model", Confidence: e.Probability, Reason: e.Reason,
		})
		if s.urlModelReady() && strings.EqualFold(strings.TrimSpace(s.cfg.URLModelMode), "enforce") && !isDocument {
			trc.Action = "block"
			trc.Rule = "url-model"
			xt.Note(crosspkg.EngineURL, "block", "url-model", "url-model")
			s.stats.Block.Add(1)
			s.stats.BlockedURLs.Add(1)
			s.logHit(clientIP, targetHost, "url-model", "ENGINE-BLOCK")
			s.recordHit(Hit{
				Time: time.Now().Format("15:04:05"), Host: targetHost, URL: fullURL,
				Rule: "url-model", Client: clientIP, Kind: "url", Engine: "url-model",
			})
			if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "image") {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			http.Error(w, "blocked by netsanitizer url model", http.StatusForbidden)
			return
		}
		s.urlModelWould.Add(1)
	}

	// DFI 门控放在网络规则之后：规则已经命中并阻断的请求不再进入 DFI，
	// 避免两个引擎对同一条 URL 重复做“拦截/放行”决策。DFI 只处理
	// 规则未阻断、准备上行的高置信度流，且 shadow 模式仍只观察不拦。
	// 文档导航/页面静态资源不参与 DFI host 封禁：DFI 判的是流量形状，
	// 一条 video-stream 误判不能连带把整站 HTML/JS 一起 403（v.qq.com 白屏）。
	// DFI 判的是流量形状，只允许对明确的媒体请求执行 host 级封禁；
	// 文档、脚本、XHR、App 直连一律放行（v.qq.com 白屏、deepseek 静态资源
	// 被 403 都是这一类误伤）。
	dfiDocBypass := dfiDocumentBypass(r.Header.Get("Sec-Fetch-Dest"), r.URL.Path, r.Header.Get("Accept")) ||
		!dfiMediaRequest(r.Method, r.URL.Path, r.Header.Get("Accept")) ||
		dfiContentHost(targetHost)
	if e, ok := s.dfiBlockHit(targetHost, port, "tcp"); ok && !dfiDocBypass {
		if _, _, _, loaded := s.dfiBlockSummary(); !loaded.IsZero() {
			trc.Model = "dfi@" + loaded.UTC().Format("20060102T150405Z")
		}
		s.dfiHits.Add(1)
		s.stats.Block.Add(1)
		s.stats.BlockedURLs.Add(1)
		trc.Action = "block"
		trc.Rule = "dfi:" + e.Class
		xt.Note(crosspkg.EngineDFI, "block", "dfi:"+e.Class, e.Reason)
		s.orch.Observe(orchestrator.Evidence{
			Engine: orchestrator.EngineDFI, Stage: "request", Scope: "host",
			Action: "block", Confidence: e.Probability, Reason: e.Reason,
		})
		s.recordHit(Hit{
			Time:   time.Now().Format("15:04:05"),
			Host:   targetHost,
			URL:    fullURL,
			Rule:   "dfi:" + e.Class,
			Client: clientIP,
			Kind:   "dfi",
			Engine: "dfi",
		})
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("netsanitizer-dfi blocked\n"))
		return
	}
	// DFI 候选影子：高置信但尚未确认的域名只记账、打日志，不阻断。
	if e, ok := s.dfiCandidateHit(targetHost, r.URL.Path); ok {
		s.dfiCandHits.Add(1)
		xt.Note(crosspkg.EngineDFI, "shadow", "dfi-candidate:"+e.Status, e.Reason)
		s.noteDFICandidateHit(e, r.URL.Path)
		if s.dfiShadowLogAllowed(targetHost) {
			s.log.Printf("DFI-SHADOW %s status=%s rule=%s path=%s score=%d flows=%d",
				targetHost, e.Status, e.Rule, r.URL.Path, e.Score, e.Flows)
		}
	}

	// 记录放行路径：区分“规则明确 allow”和“默认放行”。这是发现广告遗漏
	// 的流量侧证据，不能只靠规则反查。
	allowReason := "default"
	if match.Rule != "" {
		allowReason = "rule-allow"
	}
	allowEngine := match.Engine
	if allowEngine == "" {
		allowEngine = "go"
	}
	// watch.d 只观察、不阻断：必须在 allow 记账前记录，才能覆盖规则放行路径。
	s.noteWatch(r, targetHost, fullURL, clientIP)
	s.noteAllow(r, targetHost, fullURL, allowReason, allowEngine, clientIP)

	// URL 规则放行但看起来是媒体/清单的请求，交给 DFI 做流级复核。
	// 这是“规则→DFI”的反馈：只提高分析优先级，不在 URL 层直接拦截。
	if s.focusRequest(r, targetHost, match) {
		s.cross.Focus(targetHost, fullURL, "rule-pass-media", clientIP)
	}

	outURL := *r.URL
	outURL.Scheme = scheme
	outURL.Host = targetHostPort
	if outURL.Path == "" {
		outURL.Path = "/"
	}
	if match.URLTransform != nil {
		applyURLTransform(&outURL, match.URLTransform, targetHost)
	}
	if len(match.RemoveParams) > 0 {
		applyQueryFilter(&outURL, match.RemoveParams)
	}

	strip3P := false
	if s.cfg.Block3PCookies && !s.allow3PCookie(targetHost) &&
		isCrossSite(r, targetHost) && pageFlags&(rules.PageStealthOff|rules.PageStealth3P) == 0 {
		strip3P = true
	}
	req := r.Clone(r.Context())
	req.URL = &outURL
	req.RequestURI = ""
	req.Host = targetHostPort
	if strip3P {
		req.Header.Del("Cookie")
	}
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authenticate")
	req.Header.Del("Proxy-Authorization")
	// 隐私头（隐身模式）批 1：声明不接受追踪、去掉 Chrome 实验分组 ID。
	// 与 Rust 边缘 apply_privacy_headers 同口径，只动请求头，不依赖域名名单。
	req.Header.Set("DNT", "1")
	req.Header.Set("Sec-GPC", "1")
	req.Header.Del("X-Client-Data")
	if len(match.RemoveCookies) > 0 {
		filterCookieHeader(req.Header, match.RemoveCookies)
	}
	for _, h := range match.RemoveReqHdr {
		req.Header.Del(h)
	}
	if isSimpleReq(r.Method) {
		// 客户端给 GET/HEAD 带的空 Body 会让 Go 的 h2 传输层拒绝内部重试，
		// 统一换回 http.NoBody，既省内存也让上游可以自行重试失败的流。
		req.Body = http.NoBody
		req.GetBody = nil
		req.ContentLength = 0
		req.Header.Del("Content-Length")
	}

	// 编码归一化仅用于 lite 构建：它只能解 gzip/deflate，若客户端声明 br/zstd 而源站照办，
	// 响应体就无法解码改写（广告元素会漏过）。完整构建有 br/zstd 解码器，保留客户端偏好。
	if s.cfg.DecodeBr && liteBuild {
		req.Header.Set("Accept-Encoding", "gzip, deflate")
	}

	tr := s.transport
	if s.cfg.UpstreamUTLS && s.transportStd != nil && s.stdHost(targetHost) {
		// 已知拒绝 Chrome 指纹 ClientHello 的站点：直接走标准 TLS，别再吃一次 alert。
		tr = s.transportStd
	} else if s.h1Host(targetHost) || s.h2TrippedFor(targetHost) || scheme == "http" {
		tr = s.transportH1
	}
	// WebSocket 的 H1 Upgrade 必须用 H1 回源；h2 的扩展 CONNECT 标准库不实现。
	if s.cfg.WebSocketMode != "off" && isWebSocketUpgrade(r) {
		tr = s.transportH1
	}
	// 客户端本身走 H3 时，优先尝试源站 H3。配置了代理但没有启用 IP 路由时，
	// transportH3 为 nil，保持“全部走代理”的旧行为；启用 IP 路由后，只有国内
	// 直连 host 才走 H3，国外 host 直接用 H2 代理，避免 UDP 回源被代理阻断。
	h3Eligible := tr == s.transport && s.transportH3 != nil && r.ProtoMajor == 3 && scheme == "https" && !s.h3BadHost(targetHost)
	h3Direct := true
	if h3Eligible && s.cfg.ProxyURL() != "" {
		h3Direct = s.route != nil && s.route.isDirect(r.Context(), targetHost)
		if !h3Direct {
			s.stats.UpstreamH3Skipped.Add(1)
		}
	}
	useH3 := h3Eligible && h3Direct
	if useH3 {
		tr = s.transportH3
		s.stats.UpstreamH3Requests.Add(1)
	}

	isSimple := isSimpleReq(r.Method)
	// uTLS 的 H2 传输在源站没有 h2 ALPN 时需要重放到 H1。浏览器登录
	// 常带小型 POST 请求体，提前为已知长度且不超过 1MiB 的请求补
	// GetBody，避免第一次登录请求直接 502；大上传仍保持流式。
	if !isSimple && tr == s.transport && s.cfg.UpstreamUTLS && s.cfg.UpstreamH2 {
		if err := prepareUTLSReplay(req, 1<<20); err != nil {
			s.stats.Errors.Add(1)
			s.noteError(targetHost, err, "request-body")
			http.Error(w, "request body error", http.StatusBadRequest)
			return
		}
	}
	retryH1 := func() (*http.Response, error) {
		retry := req.Clone(r.Context())
		retry.Body = http.NoBody
		retry.GetBody = nil
		return roundTripUpstream(s.transportH1, retry)
	}
	cloneSimple := func() *http.Request {
		retry := req.Clone(r.Context())
		retry.Body = http.NoBody
		retry.GetBody = nil
		return retry
	}

	// 爱奇艺前贴/中插广告是独立的 /videos/other/*.f4v 整段素材（30s、23MB），
	// 且不带 qd_tvid；正片分片一定带数字 tvid。
	// 实测：把素材换 1 秒空白 MP4 没用——播放器的广告倒计时来自广告配置
	// （130s），素材播完仍要等配置时长，反而变成黑屏。因此默认走播放页脚本
	// 快速把广告媒体顶到结尾（见 iqiyiSkipJS），素材层只保留可选兜底：
	// block=直接 404（触发播放器广告失败回调，多数情况会立刻进正片），
	// blank=1 秒空白 MP4。
	if mode := s.cfg.IqiyiAdMode; mode != "" && mode != "off" && isIqiyiAdCreative(targetHost, r.URL.Path, r.URL.RawQuery) {
		trc.Action = "stub"
		trc.Rule = "iqiyi-ad-" + mode
		xt.Note(crosspkg.EngineHLS, "confirm", trc.Rule, "ad-creative")
		s.stats.AdStubMedia.Add(1)
		s.recordHit(Hit{
			Time:   time.Now().Format("15:04:05"),
			Host:   targetHost,
			URL:    fullURL,
			Rule:   trc.Rule,
			Client: clientIP,
			Kind:   "media",
			Engine: "hls",
		})
		if mode == "block" {
			http.Error(w, "ad blocked", http.StatusNotFound)
			return
		}
		writeRedirectStub(w, "blank-mp4")
		return
	}
	upStart := time.Now()
	resp, err := roundTripUpstream(tr, req)
	// 源站不支持 H3、QUIC 被中间设备阻断时，H3 失败先退回 H2，再按既有逻辑退回 H1。
	if err != nil && useH3 {
		s.stats.UpstreamH3Errors.Add(1)
		// 记住该 host 的 H3 失败，后续 10 分钟直接走 TCP，别让每个 H3
		// 请求都先等 QUIC 超时。失败可能是源站不支持 H3、QUIC 被阻断，
		// 也可能只是瞬时抖动；负缓存到期后会自动重试。
		s.markH3Bad(targetHost)
		if isSimple {
			if s.cfg.Verbose {
				s.log.Printf("upstream h3->h2 fallback for %s: %v", targetHost, err)
			}
			req2 := cloneSimple()
			if resp2, err2 := roundTripUpstream(s.transport, req2); err2 == nil {
				s.stats.UpstreamH3Fallbacks.Add(1)
				resp, err = resp2, nil
				tr = s.transport
			} else {
				if resp3, err3 := retryH1(); err3 == nil {
					s.stats.UpstreamH3Fallbacks.Add(1)
					s.markH1(targetHost)
					resp, err = resp3, nil
					tr = s.transportH1
				}
			}
		}
	}
	// 部分源站（如 quark 系服务）对 Go 的 h2 客户端返回 PROTOCOL_ERROR。
	// 对无请求体的 GET/HEAD 一次降级到 HTTP/1.1 重试，并记住该站点后续直接走 h1。
	// 建连阶段就失败的（DNS/超时/拒绝）不重试，否则最坏耗时翻倍到两个建连超时。
	if err != nil && tr == s.transport && isSimple && !isUpstreamDialFailure(err) {
		if resp2, err2 := retryH1(); err2 == nil {
			s.markH1(targetHost)
			if s.cfg.Verbose {
				s.log.Printf("h2->h1 fallback for %s: %v", targetHost, err)
			}
			resp, err = resp2, nil
			tr = s.transportH1
		}
	}
	// 源站对 uTLS 的 Chrome 指纹直接回 alert（“tls: internal error”）时，
	// 换标准 crypto/tls 握手重放一次，成功就把该站点黏到标准传输。
	// 旧逻辑只降级 H1（仍是 uTLS 指纹），这类站点会稳定 502。
	if err != nil && isSimple && s.cfg.UpstreamUTLS && s.transportStd != nil &&
		tr != s.transportStd && !s.stdHost(targetHost) && isTLSLocalAlert(err) {
		if resp2, err2 := roundTripUpstream(s.transportStd, cloneSimple()); err2 == nil {
			s.markStd(targetHost)
			s.stats.UpstreamTLSFallbacks.Add(1)
			if s.cfg.Verbose {
				s.log.Printf("utls->std tls fallback for %s: %v", targetHost, err)
			}
			resp, err = resp2, nil
			tr = s.transportStd
		}
	}
	upDur := time.Since(upStart)
	s.lat.upstream.observe(upDur)
	trc.UpstreamMS = ms(upDur)
	if err != nil {
		// 只有请求上下文真的被客户端取消才算 client_abort；上游 i/o timeout、
		// EOF、连接重置必须进入错误分类，否则 timeout/tls/tcp 永远被吞掉。
		clientAbort := r.Context().Err() != nil || errors.Is(err, context.Canceled)
		if clientAbort {
			s.stats.ClientAborts.Add(1)
			s.stats.countAbort(abortClass(outURL.String()))
		} else {
			s.stats.Errors.Add(1)
			s.noteError(targetHost, err, "upstream")
			// 证书不受信任时看不到 resp.TLS，补一次后台嗅探，避免
			// P0-2 只在“成功回源”场景生效。
			s.sniffUpstreamMITM(targetHost)
			// 回源失败要进站点看门狗：连续失败说明 MITM 这条路径对该站
			// 走不通（源站不回响应头/只放行特定出口），到期自动改为直通，
			// 否则用户每次访问都只会看到「上游连接失败」的诊断页。
			s.noteSiteFailure(targetHost, "upstream")
		}
		trc.Action = "error"
		// 客户端取消不是上游故障：单独成类并走 30s 聚合，避免上游代理抖动时
		// 每个被取消的请求都打一行 "upstream failed"，把真故障埋在噪声里。
		if clientAbort {
			s.logUpstreamEvent("UPSTREAM-ABORT", targetHost, upstreamErrClass(err))
		} else if s.cfg.FailMode == "open" {
			s.logUpstreamEvent("UPSTREAM-FAIL", targetHost, upstreamErrClass(err))
		}
		writeUpstreamErrorPage(w, targetHost, err, s.cfg.ProxyURL() != "")
		return
	}
	if s.cfg.WebSocketMode != "off" && resp.StatusCode == http.StatusSwitchingProtocols && isWebSocketUpgrade(r) {
		trc.Action = "websocket"
		if s.tunnelWebSocket(w, resp, targetHost, clientIP) {
			return
		}
	}
	defer resp.Body.Close()
	if resp.TLS != nil {
		s.noteUpstreamMITM(targetHost, resp.TLS)
	}
	if deferMP4 {
		// $mp4 最终以响应头为准：视频/音频才替换成空白 MP4；同 host 的
		// JSON/API 虽然 URL 看起来像媒体，也不能回一个假视频。
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if ct != "" && !isMediaContentType(ct) {
			trc.Action = "block"
			http.Error(w, "blocked by netsanitizer mp4 gate", http.StatusForbidden)
			return
		}
		trc.Action = "block"
		writeRedirectStub(w, "blank-mp4")
		return
	}
	switch {
	case resp.StatusCode >= 500:
		s.noteSiteFailure(targetHost, "5xx")
	case resp.StatusCode >= 400:
		s.noteSiteFailure(targetHost, "4xx")
	}

	// h2 的错误常出现在读完响应头之后：PROTOCOL_ERROR 会打断 Body 读取，直接转发就会给客户端半个响应。
	// 只对「接下来确实要改 body」的 HTML/JSON 预读；图片、视频、字体、JS 继续流式转发，
	// 否则每个大资源都要等完整下载完才开始写客户端，TTFB 会被明显拉长。
	preCT := strings.ToLower(resp.Header.Get("Content-Type"))
	if resp.StatusCode == http.StatusOK && r.Header.Get("X-NS-Media-Probe") == "" {
		s.noteMediaTap(outURL.String(), targetHost, preCT, clientIP, r.Header.Get("Referer"), r.Header.Get("Cookie"))
	}
	// JSON 探针：把白名单主机族的 JSON 响应原样落盘（只读不改写），
	// 用来确认广告字段名和结构，再决定对应的裁剪动作。
	if s.cfg.JSONProbe && (s.cfg.JSONProbeLogAll || jsonProbeMatch(s.cfg.JSONProbeHosts, targetHost)) &&
		(r.Method == http.MethodGet || r.Method == http.MethodPost) && semantic.IsJSON(preCT) &&
		resp.StatusCode == http.StatusOK && r.Header.Get("X-NS-Media-Probe") == "" {
		if plain, ok := s.captureJSONProbe(resp, outURL.String(), targetHost, preCT, jsonProbeMatch(s.cfg.JSONProbeHosts, targetHost)); ok {
			resp.Body = io.NopCloser(bytes.NewReader(plain))
			resp.ContentLength = int64(len(plain))
			resp.Header.Set("Content-Length", fmt.Sprint(len(plain)))
			resp.Header.Del("Content-Encoding")
		}
	}
	bodyWork := s.hasBodyWork(preCT, outURL.Path, targetHost, match, allowRewrite, resp.StatusCode)
	if bodyWork && resp.ContentLength > int64(s.cfg.MaxBodyKB)*1024 {
		bodyWork = false
	}
	if bodyWork && semantic.IsJSON(preCT) && resp.ContentLength > 512*1024 {
		bodyWork = false
	}
	bufLimit := int64(s.cfg.MaxBodyKB)*1024 + 1
	var buf []byte
	bodyStart := time.Now()
	if resp.ProtoMajor == 2 && tr == s.transport && r.Method == http.MethodGet && bodyWork {
		buf, err = readAllLimitHint(resp.Body, bufLimit, resp.ContentLength)
		if err != nil && len(buf) <= int(bufLimit) {
			resp.Body.Close()
			if resp2, err2 := retryH1(); err2 == nil {
				s.markH1(targetHost)
				if s.cfg.Verbose {
					s.log.Printf("h2->h1 fallback after body %s: %v", targetHost, err)
				}
				buf, err = readAllLimitHint(resp2.Body, bufLimit, resp2.ContentLength)
				resp2.Body.Close()
				resp = resp2
			}
			if err != nil {
				if isClientAbort(err) || r.Context().Err() != nil {
					s.stats.ClientAborts.Add(1)
					s.stats.countAbort(abortClass(outURL.String()))
				} else {
					s.stats.Errors.Add(1)
					s.noteError(targetHost, err, "h2_body")
					// 回源响应体读取失败同样归入回源故障：h2->h1 重试也没救回来，
					// 说明 MITM 这条路径对该站不可用，交给看门狗在连续失败后直通。
					s.noteSiteFailure(targetHost, "upstream")
				}
				if s.cfg.FailMode == "open" {
					s.log.Printf("upstream body failed for %s: %v", targetHost, err)
				}
				writeUpstreamErrorPage(w, targetHost, err, s.cfg.ProxyURL() != "")
				return
			}
		} else if err == nil && int64(len(buf)) >= bufLimit {
			// 超过可改写上限：把已读部分接回去继续流式转发，不能截断。
			resp.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(buf), resp.Body), resp.Body}
		} else {
			resp.Body = io.NopCloser(bytes.NewReader(buf))
			resp.ContentLength = int64(len(buf))
			if resp.Header.Get("Content-Length") != "" {
				resp.Header.Set("Content-Length", fmt.Sprint(len(buf)))
			}
		}
	}

	bodyDur := time.Since(bodyStart)
	s.lat.body.observe(bodyDur)
	trc.BodyMS = ms(bodyDur)

	if s.preflightVideoHeader(w, resp, preCT, targetHost) {
		return
	}

	for _, h := range match.RemoveRespHdr {
		resp.Header.Del(h)
	}
	for _, h := range match.SetRespHdr {
		if name, value, ok := strings.Cut(h, ":"); ok {
			name = strings.TrimSpace(name)
			if name != "" {
				resp.Header.Set(name, strings.TrimSpace(value))
			}
		}
	}
	if links := resp.Header.Values("Link"); len(links) > 0 {
		filtered := rules.FilterAdPreloadLinks(links)
		if strings.Join(filtered, "\n") != strings.Join(links, "\n") {
			resp.Header.Del("Link")
			for _, v := range filtered {
				resp.Header.Add("Link", v)
			}
		}
	}
	for k, vv := range resp.Header {
		if isHopByHop(k) {
			continue
		}
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	if match.StripSetCookie {
		filterSetCookie(w.Header(), match.SetCookieNames)
	}
	if strip3P {
		w.Header().Del("Set-Cookie")
	}
	csp := match.CSP
	if match.InlineScript {
		// 允许外链脚本与 eval，但不再放行内联脚本
		if csp != "" {
			csp += "; "
		}
		csp += "script-src 'self' 'unsafe-eval' https: http: data: blob:"
	}
	if match.InlineFont {
		if csp != "" {
			csp += "; "
		}
		csp += "font-src 'self' https: http:"
	}
	if csp != "" {
		w.Header().Add("Content-Security-Policy", csp)
	}
	if match.Permissions != "" {
		w.Header().Set("Permissions-Policy", match.Permissions)
	}
	if s.cfg.QUICMode == "mitm" && r.ProtoMajor != 3 {
		// TCP 侧主动广告 h3，让支持 QUIC 的浏览器切到被接管的 UDP/443。
		// 端口必须写 443，而不是本机 18443；nft 会负责重定向。
		w.Header().Set("Alt-Svc", `h3=":443"; ma=86400`)
	} else if s.cfg.StripAltSvc {
		w.Header().Del("Alt-Svc")
	}

	ctype := strings.ToLower(resp.Header.Get("Content-Type"))
	enc := resp.Header.Get("Content-Encoding")
	cssOKBefore := s.rustCSSOK.Load()
	semOKBefore := s.rustSemOK.Load()
	rwStart := time.Now()
	body, rewritten, cssN, semN, htmlN, yaraBlocked := s.maybeRewrite(resp, ctype, enc, allowRewrite, targetHost, match, pageFlags, xt)
	s.noteDFIContext(clientIP, targetHost, r, resp, ctype, cssN, semN, htmlN, match, yaraBlocked, len(body))
	rwDur := time.Since(rwStart)
	s.lat.rewrite.observe(rwDur)
	trc.RewriteMS = ms(rwDur)
	if yaraBlocked {
		trc.Action = "block"
		s.stats.Block.Add(1)
		s.stats.BlockedURLs.Add(1)
		w.Header().Del("Content-Length")
		w.Header().Del("Content-Encoding")
		w.Header().Del("Transfer-Encoding")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<!doctype html><title>Blocked by NetSanitizer YARA-X</title><p>该响应命中本地 YARA-X 规则，已被阻断。</p>"))
		return
	}
	if rewritten {
		trc.Action = "rewrite"
		w.Header().Del("Transfer-Encoding")
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		w.Header().Del("ETag")
		w.Header().Del("Content-MD5")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body)
		s.stats.Rewrites.Add(1)
		cssEngine, semEngine := "go", "go"
		if s.rustCSSOK.Load() != cssOKBefore {
			cssEngine = "rust"
		}
		if s.rustSemOK.Load() != semOKBefore {
			semEngine = "rust"
		}
		if cssN > 0 {
			s.noteCSS(clientIP, targetHost, fullURL, cssN, cssEngine)
		}
		if semN > 0 {
			s.noteSemantic(clientIP, targetHost, fullURL, semN, semEngine)
		}
		if htmlN > 0 {
			xt.Note(crosspkg.EngineHTML, "confirm", "", fmt.Sprintf("removed=%d", htmlN))
			s.noteHTML(clientIP, targetHost, fullURL, htmlN)
		}
		return
	}

	w.WriteHeader(resp.StatusCode)
	_, _ = copyStream(w, resp.Body)
}

// isMediaContentType 判断上游响应是否真的是视频/音频/播放清单。
// $mp4 的响应头二次判定用它，避免把 JSON 广告配置接口替换成空白视频。
func isMediaContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if strings.HasPrefix(ct, "video/") || strings.HasPrefix(ct, "audio/") {
		return true
	}
	for _, prefix := range []string{
		"application/vnd.apple.mpegurl",
		"application/x-mpegurl",
		"application/dash+xml",
		"application/mp4",
		"application/octet-stream",
	} {
		if strings.HasPrefix(ct, prefix) {
			return true
		}
	}
	return false
}

// isLatentContentType 只放行可以安全做文本特征提取的响应，明确排除视频、
// 图片、字体和二进制流，避免 latent 影子模型把大资源读进内存。
func isLatentContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if ct == "" {
		return false
	}
	if strings.Contains(ct, "text/html") ||
		strings.Contains(ct, "application/json") ||
		strings.Contains(ct, "text/json") ||
		strings.Contains(ct, "javascript") ||
		strings.Contains(ct, "ecmascript") ||
		strings.HasPrefix(ct, "text/plain") {
		return true
	}
	return false
}

// isYARAContentType 只把“有明确内容边界且可能是可执行/文档/脚本”的响应
// 送进 YARA-X。octet-stream 必须再靠扩展名确认，避免把视频/图片当样本。
func yaraConfidence(s string) float64 {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high":
		return 0.95
	case "medium":
		return 0.8
	case "low":
		return 0.6
	default:
		return 0.7
	}
}

func isYARAContentType(ct, p string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	p = strings.ToLower(p)
	// 只扫真正可能藏载荷的类型：HTML/JS/PDF。纯 text/plain 和 JSON API
	// 命中率极低（实测 203 次扫描 0 命中），却会因为 API 流量把 YARA 队列打满。
	for _, s := range []string{"text/html", "javascript", "ecmascript", "application/pdf", "application/x-pdf"} {
		if strings.Contains(ct, s) {
			return true
		}
	}
	for _, s := range []string{"application/x-msdownload", "application/x-elf", "application/x-executable", "application/zip", "application/x-7z-compressed", "application/vnd.ms-cab-compressed",
		"application/vnd.openxmlformats-officedocument", "application/vnd.ms-office", "application/msword", "application/vnd.ms-excel", "application/vnd.ms-powerpoint", "application/vnd.android.package-archive", "application/x-apk"} {
		if strings.Contains(ct, s) {
			return true
		}
	}
	if strings.Contains(ct, "application/octet-stream") {
		for _, ext := range []string{".exe", ".dll", ".sys", ".scr", ".elf", ".so", ".bin", ".zip", ".7z", ".rar", ".pdf", ".js", ".html", ".htm", ".json",
			".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".doc", ".xls", ".ppt", ".apk"} {
			if strings.HasSuffix(p, ext) {
				return true
			}
		}
	}
	return false
}

// isIqiyiAdCreative 识别爱奇艺前贴/中插广告素材。
// 实测（2026-12-22 生产采捕）：广告是 /videos/other/<日期>/<xx>/<xx>/<hash>.f4v
// 的整段素材，时长 30s（23MB、6.1Mbps），查询串里 qd_tvid= 为空；正片分片
// 一律带 qd_tvid=<数字>。只按「路径 + 空 tvid」判定，不动整域。
func isIqiyiAdCreative(host, pth, rawQuery string) bool {
	lh := strings.ToLower(host)
	// 广告素材落在爱奇艺自有 CDN：既有 *.inter.71edge.com，也有
	// pcw-data.video.iqiyi.com / data.video.iqiyi.com（与正片同域）。
	if !(strings.HasSuffix(lh, ".inter.71edge.com") || strings.HasSuffix(lh, ".video.iqiyi.com")) {
		return false
	}
	lp := strings.ToLower(pth)
	// 正片分片走 /videos/v0/… 与 /dash，只有广告素材在 /videos/other/ 下，
	// 因此按路径判定，不再依赖 qd_tvid 参数（实测素材只带 pv / cross-domain）。
	if !strings.Contains(lp, "/videos/other/") {
		return false
	}
	_ = rawQuery
	for _, ext := range []string{".f4v", ".mp4", ".m4s", ".ts", ".flv"} {
		if strings.HasSuffix(lp, ext) {
			return true
		}
	}
	return false
}

// isIqiyiHost 判断是否为爱奇艺播放页所在站点（注入跳过脚本用）。
func isIqiyiHost(host string) bool {
	h := strings.ToLower(host)
	return h == "iqiyi.com" || strings.HasSuffix(h, ".iqiyi.com") || h == "71edge.com" || strings.HasSuffix(h, ".71edge.com")
}

// iqiyiSkipJS 在播放页里盯住广告 <video>（素材来自 /videos/other/，主机可能是
// *.inter.71edge.com，也可能是 pcw-data.video.iqiyi.com / data.video.iqiyi.com），
// 一旦发现它的总时长大于 1 秒，就把播放进度直接推到结尾，让播放器收到 ended
// 回调继续放正片。素材顶替或 404 都改不了广告配置里的倒计时，只有这条路径能
// 真正缩短等待。脚本幂等、失败静默，不影响正常播放。
const iqiyiSkipJS = `<script id="netsanitizer-iqiyi-skip">(function(){if(window.__akIQSkip)return;window.__akIQSkip=1;var AD='/videos/other/';var n=0,adUI=0;function isAd(s){try{if(!s||s.indexOf(AD)<0)return false;return s.indexOf('iqiyi.com')>=0||s.indexOf('71edge.com')>=0}catch(e){return false}}function byURL(v){try{return isAd(v.currentSrc||v.src||'')}catch(e){return false}}function byUI(v){try{var d=v.duration;return adUI&&/^blob:/.test(v.currentSrc||v.src||'')&&d>4&&d<200}catch(e){return false}}function seek(v){try{var d=v.duration;if(!d||!isFinite(d)||d<2)return;if(v.currentTime<d-1.2){v.currentTime=d-0.8;try{v.play()}catch(e){}}}catch(e){}}function tick(){try{if((n++%4)===0){try{var t=document.body?document.body.textContent:'';adUI=t&&t.indexOf('秒后可跳过广告')>=0?1:0}catch(e){}}var vs=document.querySelectorAll('video');for(var i=0;i<vs.length;i++){var v=vs[i];if(!(byURL(v)||byUI(v)))continue;seek(v)}}catch(e){}}setInterval(tick,400);document.addEventListener('DOMContentLoaded',tick,true);if(document.body)tick();else document.addEventListener('DOMContentLoaded',tick,false)})();</script>`

func writeRedirectStub(w http.ResponseWriter, redir string) {
	var body []byte
	switch strings.ToLower(redir) {
	case "blank-js":
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case "blank-css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case "blank-html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		body = []byte("<!doctype html><title></title>")
	case "1x1.gif":
		w.Header().Set("Content-Type", "image/gif")
		body = transparentGIF
	case "blank-mp4":
		w.Header().Set("Content-Type", "video/mp4")
		w.Header().Set("Accept-Ranges", "bytes")
		body = blankMP4
	case "empty":
		// $empty：不设 Content-Type，直接空响应，交给调用方按 Accept 处理
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	w.Header().Set("Cache-Control", "max-age=31536000")
	w.WriteHeader(http.StatusOK)
	if len(body) > 0 {
		_, _ = w.Write(body)
	}
}

// isUpstreamDialFailure 判断回源失败是否发生在建连阶段（DNS 解析失败、连接
// 超时、拒绝、网络不可达）。这类失败与 HTTP 版本无关，换 H1 重试只会让客户端
// 多等一个建连超时，因此不再降级重试。
func isUpstreamDialFailure(err error) bool {
	if err == nil {
		return false
	}
	// 等响应头超时不是拨号失败：这类错误来自被限速的复用连接，
	// 换一条新连接（h2→h1 降级）通常能立刻拿到响应头，不能跳过重试。
	if errors.Is(err, errUpstreamHeaderTimeout) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	s := strings.ToLower(err.Error())
	for _, k := range []string{
		"i/o timeout", "connection refused", "no route to host",
		"network is unreachable", "dial tcp", "dial udp", "lookup ",
	} {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

// writeUpstreamErrorPage 回源失败时的诊断页。此前直接回裸文本 "upstream error"，
// 用户会误以为是规则拦截；这里明确区分“回源链路不通”与“被规则拦截”，并给出
// 主机名、失败原因和可执行的排查方向。
func writeUpstreamErrorPage(w http.ResponseWriter, host string, err error, proxyOn bool) {
	host = escapeHTMLText(host)
	reason := escapeHTMLText(errTextOf(err))
	tried := "仅直连（上游代理未启用或未配置）"
	if proxyOn {
		tried = "直连 + 上游代理"
	}
	body := `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<title>NetSanitizer · 回源失败</title><style>` +
		`body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;` +
		`background:#0f1115;color:#e6e8ee;font:15px/1.7 -apple-system,"Segoe UI",system-ui,sans-serif}` +
		`.box{max-width:620px;padding:32px 34px;background:#171a21;border:1px solid #262b36;border-radius:14px}` +
		`h1{margin:0 0 6px;font-size:20px;color:#ffb454}p{margin:10px 0}` +
		`code{background:#0b0d11;padding:2px 6px;border-radius:5px;color:#8ab4f8;word-break:break-all}` +
		`.tip{color:#9aa4b2;font-size:13px}button{margin-top:16px;padding:9px 18px;border-radius:8px;` +
		`border:1px solid #3a4256;background:#232936;color:#e6e8ee;cursor:pointer;font-size:14px}` +
		`</style></head><body><div class="box">` +
		`<h1>上游连接失败（不是规则拦截）</h1>` +
		`<p>目标主机：<code>` + host + `</code></p>` +
		`<p>已尝试路径：<code>` + tried + `</code></p>` +
		`<p>失败原因：<code>` + reason + `</code></p>` +
		`<p class="tip">回源链路（DNS 解析 / 出口线路 / 源站可达性 / 上游代理）不通，` +
		`该请求没有经过任何广告或安全规则判定。若出口 IPv4 整体不可用，` +
		`同一时间会有多个不同站点同时出现这一页。</p>` +
		`<p class="tip">可先在本机终端执行 <code>curl -sv -o /dev/null https://` + host + `</code> 复核；` +
		`若同样失败，请检查出口线路或稍后重试。</p>` +
		`<p class="tip">同一域名在 10 分钟内累计 3 次回源失败后，NetSanitizer 会自动把该域名` +
		`改为直连（不解密、也不过滤该站点的广告），15 分钟后自动恢复再试；` +
		`改动通常 15 秒内对新建连接生效。如果本页反复出现，等十几秒再刷新一次通常就能打开。</p>` +
		`<button onclick="location.reload()">重新加载</button></div></body></html>`
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	w.WriteHeader(http.StatusBadGateway)
	_, _ = io.WriteString(w, body)
}

func errTextOf(err error) string {
	if err == nil {
		return "unknown"
	}
	s := err.Error()
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

func escapeHTMLText(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	return r.Replace(s)
}

// nowebrtcJS 是 $webrtc 规则的页面包装：把 RTCPeerConnection 换成直接抛错的构造器。
const nowebrtcJS = `(function(){try{var n=window.RTCPeerConnection||window.webkitRTCPeerConnection;if(!n)return;var b=function(){throw new Error("netsanitizer: webrtc disabled")};window.RTCPeerConnection=b;window.webkitRTCPeerConnection=b;}catch(e){}})();`

var transparentGIF = []byte{0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x21, 0xf9, 0x04, 0x01,
	0x0a, 0x00, 0x01, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00,
	0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b}

// hasBodyWork 判断响应体是否可能被第二引擎或 HTML 注入改写。
// 只有这类响应需要在 h2 上预读；其余资源流式转发，避免无谓的 TTFB 延迟。
func (s *Server) hasBodyWork(ctype, path, host string, match rules.Result, allowRewrite bool, status int) bool {
	if !allowRewrite || status != http.StatusOK {
		return false
	}
	// HLS/DASH 清单本身很小，但生产 r81 的 hls_manifests 长期为 0。
	// 这里把“看到清单”和“有规则可改”分开计数，先判断是流量没命中，
	// 还是规则没命中，再决定要不要扩规则/扩协议覆盖。
	manifest := isMediaManifest(ctype, path)
	if s.cfg.HLSFilter && manifest {
		s.stats.HLSSeen.Add(1)
		if len(match.HLS) == 0 {
			s.stats.HLSNoRule.Add(1)
		}
	}
	if s.cfg.Semantic {
		if sem := s.sem.Load(); sem != nil && semantic.IsJSON(ctype) && sem.Enabled(host) {
			return true
		}
	}
	// 只开语义 HTML、没有 CSS/JS/DOM 改写需求的站点，也必须进 body 处理，
	// 否则 RewriteHTML 永远不会被调用，semantic_html 等于死配置。
	if s.cfg.Semantic && s.cfg.SemanticHTML && strings.Contains(strings.ToLower(ctype), "text/html") {
		if sem := s.sem.Load(); sem != nil && sem.Enabled(host) {
			return true
		}
	}
	if len(match.JSONPrune) > 0 && semantic.IsJSON(ctype) {
		return true
	}
	if s.cfg.HLSFilter && manifest {
		// DASH 即使没有 @hls 规则也要进 Rust Dash 做默认节点清理；
		// HLS 需要至少一条规则才值得预读/改写。
		if isDASHManifest(ctype, path) || len(match.HLS) > 0 {
			return true
		}
	}
	// 前置清单预检独立于 HLSFilter：即使没有 @hls 规则、或 HLSFilter 关闭，
	// 也需要读清单产出 CUE-OUT/DATERANGE/广告 URI 证据，供 DFI 仲裁。
	if s.cfg.MediaPreflight && manifest {
		return true
	}
	if s.cfg.LatentEnabled && isLatentContentType(ctype) {
		return true
	}
	if s.cfg.YARAEnabled && s.yara != nil && isYARAContentType(ctype, path) {
		return true
	}
	if !strings.Contains(ctype, "text/html") {
		return false
	}
	if match.Replace != nil || s.cfg.InjectCSS || s.cfg.Scriptlets || s.cfg.RawScriptlets || s.cfg.Assistant ||
		s.cfg.AntiAdblock || s.cfg.BehaviorGuard || s.cfg.DOMClean || s.cfg.HTMLCleanCSS {
		return true
	}
	if rs := s.rules.Load(); rs != nil && rs.WebRTCFor(host) {
		return true
	}
	return false
}

// isReplaceableContent 判断响应是否可按文本做 $replace。二进制响应绝不能
// 进入正则替换，否则会破坏图片/字体/压缩流。
func isReplaceableContent(ctype, path string) bool {
	c := strings.ToLower(ctype)
	if strings.HasPrefix(c, "text/") || strings.Contains(c, "json") ||
		strings.Contains(c, "javascript") || strings.Contains(c, "ecmascript") ||
		strings.Contains(c, "xml") || strings.Contains(c, "xhtml") {
		return true
	}
	p := strings.ToLower(path)
	for _, ext := range []string{".html", ".htm", ".js", ".css", ".json", ".xml", ".txt", ".svg"} {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

// isMediaManifest 同时看 Content-Type 和路径：部分 CDN 把 m3u8 标成
// application/octet-stream，只看类型会漏掉整个 HLS 分支。
func isMediaManifest(ctype, path string) bool {
	ctype = strings.ToLower(ctype)
	path = strings.ToLower(path)
	return strings.Contains(ctype, "mpegurl") || strings.Contains(ctype, "m3u8") ||
		strings.Contains(ctype, "dash+xml") || strings.HasSuffix(path, ".m3u8") ||
		strings.HasSuffix(path, ".mpd")
}

func isDASHManifest(ctype, path string) bool {
	ctype = strings.ToLower(ctype)
	path = strings.ToLower(path)
	return strings.Contains(ctype, "dash+xml") || strings.HasSuffix(path, ".mpd")
}

// semanticPathExcluded 判断响应路径是否在语义排除列表；支持前缀和 path.Match 通配。
func semanticPathExcluded(spec, p string) bool {
	if p == "" || spec == "" {
		return false
	}
	for _, raw := range strings.Split(spec, ",") {
		pat := strings.TrimSpace(raw)
		if pat == "" {
			continue
		}
		if strings.Contains(pat, "*") {
			if ok, _ := pathpkg.Match(pat, p); ok {
				return true
			}
			continue
		}
		if strings.HasPrefix(p, pat) {
			return true
		}
	}
	return false
}

// 元素隐藏引擎（HTML 注入）。体积或类型不匹配时把已读字节接回去流式转发。
// scheduleYARAScan 在侧车忙时把样本放进后台单飞队列。响应已经放行，
// 后台结果只用于证据和规则候选，不再改响应。队列满时丢弃最差的一条，
// 但 worker 内部会重试 busy，而不是像旧实现那样“入队后立即 TryScan”再丢弃。
func (s *Server) scheduleYARAScan(host, full, ctype string, body []byte) {
	if s == nil || s.yara == nil || len(body) == 0 {
		return
	}
	if s.orch != nil && !s.orch.AdmitDeferred(orchestrator.EngineYARA) {
		s.stats.YARASkipped.Add(1)
		s.orch.Record(orchestrator.EngineYARA, orchestrator.OutcomeSkip, 0, "cost-pressure")
		return
	}
	s.yaraDeferOnce.Do(func() {
		s.yaraJobs = make(chan yaraJob, 8)
		go s.yaraScanWorker()
	})
	job := yaraJob{host: host, full: full, ctype: ctype, body: append([]byte(nil), body...)}
	select {
	case s.yaraJobs <- job:
	default:
		s.stats.YARASkipped.Add(1)
		s.orch.Record(orchestrator.EngineYARA, orchestrator.OutcomeSkip, 0, "defer-full")
	}
}

func (s *Server) yaraScanWorker() {
	for job := range s.yaraJobs {
		s.scanYARADeferred(job)
	}
}

func (s *Server) scanYARADeferred(job yaraJob) {
	// 侧车是共享单连接，主请求路径可能正在扫描。这里最多等 1.5 秒，
	// 每 150ms 重试一次；仍 busy 才记 skip，避免把可用的后台容量丢掉。
	var res yaraengine.Result
	var acquired bool
	var err error
	for attempt := 0; attempt < 10; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		res, acquired, err = s.yara.TryScan(ctx, job.host, job.full, job.ctype, job.body, false)
		cancel()
		if acquired || err != nil {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !acquired {
		s.stats.YARASkipped.Add(1)
		s.orch.Record(orchestrator.EngineYARA, orchestrator.OutcomeSkip, 0, "defer-busy")
		return
	}
	if err != nil {
		s.stats.Errors.Add(1)
		s.orch.Record(orchestrator.EngineYARA, orchestrator.OutcomeError, 0, err.Error())
		return
	}
	elapsed := time.Duration(res.ElapsedMS) * time.Millisecond
	// 后台补扫成功也要计入 YARAScans，否则主状态会比侧车 scans 少，
	// 概览页和侧车 status.json 的口径永远对不上。
	s.stats.YARAScans.Add(1)
	if res.Timeout {
		s.stats.YARATimeouts.Add(1)
		s.orch.Record(orchestrator.EngineYARA, orchestrator.OutcomeTimeout, elapsed, "timeout")
		return
	}
	if res.Skipped {
		s.stats.YARASkipped.Add(1)
		s.orch.Record(orchestrator.EngineYARA, orchestrator.OutcomeSkip, elapsed, res.Reason)
		return
	}
	s.orch.Record(orchestrator.EngineYARA, orchestrator.OutcomeOK, elapsed, "")
	if res.Hit {
		s.stats.YARAHits.Add(1)
		s.orch.Observe(orchestrator.Evidence{
			Engine: orchestrator.EngineYARA, Stage: "body", Scope: "content",
			Action: "block", Confidence: yaraConfidence(res.Confidence), Reason: res.Rule,
		})
		s.observePolicy("yara", "host", job.host, job.full, res.Rule, "verified", int(res.Score), yaraConfidence(res.Confidence), "yara:"+res.Category)
		s.log.Printf("yara deferred hit for %s: %s", job.host, res.Rule)
	}
}

func (s *Server) maybeRewrite(resp *http.Response, ctype, enc string, allowRewrite bool, host string, match rules.Result, pageFlags uint8, xt *crosspkg.Tx) ([]byte, bool, int, int, int, bool) {
	// url-only（policy.DecryptURL）原本整段跳过内容层，导致「Rust 解密」与
	// 「Go 解密」两条路径上同一站表现不一致：Go 侧连 HTML 都不注入，用户看到
	// 「净化时有时无」。HTML 文档的注入与静态删除是净化引擎主战场，不再受
	// url-only 限制；JSON/HLS/DASH/replace/YARA/语义等重处理仍按 allowRewrite 关掉。
	urlOnly := !allowRewrite
	if urlOnly {
		if resp.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(ctype), "text/html") {
			return nil, false, 0, 0, 0, false
		}
		allowRewrite = true
	}
	if !allowRewrite || resp.StatusCode != http.StatusOK {
		return nil, false, 0, 0, 0, false
	}
	// 响应体总预算只包住引擎处理阶段，不把读 body/解压的墙钟时间算进去；
	// 否则大页面读完可能已经耗掉预算，后面的 YARA/语义拿到过期 context。
	if resp.ContentLength > int64(s.cfg.MaxBodyKB)*1024 {
		return nil, false, 0, 0, 0, false
	}

	rs := s.rules.Load()
	sem := s.sem.Load()
	semPath := ""
	if resp.Request != nil && resp.Request.URL != nil {
		semPath = resp.Request.URL.Path
	}
	semHostOK := sem != nil && s.cfg.Semantic && sem.Enabled(host)
	pathOK := !semanticPathExcluded(s.cfg.SemanticExcludePaths, semPath)
	// semantic_exclude_paths 默认值是播放/清单/心跳这类接口前缀（/x/player/、
	// /playurl、/manifest…），对 JSON/API 语义必须排除；但同一份清单套到
	// HTML 上会把 /video/BVxxx 整页的 __INITIAL_STATE__ 一并挡掉，B 站视频页
	// 首屏语义因此彻底失效。这里拆成两条闸门：API 语义看 pathOK，首屏 HTML
	// 语义只看 host 级开关 + 独立的 semantic_html_exclude_paths（默认空）。
	semBase := semHostOK && pathOK
	semOn := semBase
	htmlPathOK := !semanticPathExcluded(s.cfg.SemanticHTMLExcludePaths, semPath)
	// 页面体积上限和 JSON 不同：首屏 HTML 常常 600KB+，
	// 这里不做 semMax 门控，交给 RewriteHTML 自己的页面上限。
	semHTMLOn := semHostOK && s.cfg.SemanticHTML && htmlPathOK
	semMax := 512 * 1024
	if sem != nil {
		semMax = sem.MaxBodyBytes()
	}
	// 超过语义引擎处理上限的 JSON 不再进入内容层；若还有规则级 JSONPrune，
	// 仍交给下面的 JSON 分支处理，避免影响既有规则。
	if semOn && resp.ContentLength > int64(semMax) {
		s.stats.SemSkipped.Add(1)
		semOn = false
	}
	contentOff := pageFlags&rules.PageContentOff != 0
	jsOff := pageFlags&rules.PageJSInjectOff != 0
	jsonLike := semantic.IsJSON(ctype)
	isJSON := jsonLike && (semOn || len(match.JSONPrune) > 0)
	htmlCT := strings.Contains(ctype, "text/html")
	isHLS := len(match.HLS) > 0 && s.cfg.HLSFilter && pageFlags&rules.PageHLSOff == 0 &&
		isMediaManifest(ctype, semPath) && !isDASHManifest(ctype, semPath)
	isDASH := s.cfg.HLSFilter && pageFlags&rules.PageHLSOff == 0 && isDASHManifest(ctype, semPath)
	preflightOnly := s.cfg.MediaPreflight && pageFlags&rules.PageHLSOff == 0 &&
		isMediaManifest(ctype, semPath) && !isHLS && !isDASH
	isReplace := match.Replace != nil && !contentOff && isReplaceableContent(ctype, semPath)
	js := ""
	if htmlCT && !jsOff {
		if s.cfg.Scriptlets {
			js = rs.ScriptletJS(host, 64)
		}
		if s.cfg.RawScriptlets {
			js += rs.RawScriptJS(host, 4096)
		}
		if s.cfg.Assistant {
			js += s.assistantScript()
		}
		if pjs := s.pageScript(host); pjs != "" {
			js += pjs
		}
		if s.cfg.IqiyiAdSkip && isIqiyiHost(host) {
			js += iqiyiSkipJS
			s.stats.AdSkipInject.Add(1)
		}
	}
	if htmlCT && rs.WebRTCFor(host) {
		js += nowebrtcJS
	}
	extN := 0
	if htmlCT && s.cfg.InjectCSS {
		var ext string
		extCtx := context.Background()
		if resp.Request != nil {
			extCtx = resp.Request.Context()
		}
		extCtx, extCancel := context.WithTimeout(extCtx, 200*time.Millisecond)
		ext, extN = s.extendedFor(extCtx, host, 256*1024)
		extCancel()
		js += ext
	}
	isHTML := htmlCT && (s.cfg.InjectCSS || s.cfg.DOMClean || s.cfg.HTMLCleanCSS || js != "" || urlOnly)
	latentText := s.cfg.LatentEnabled && isLatentContentType(ctype)
	yaraOn := s.cfg.YARAEnabled && s.yara != nil && s.orch.Allow(orchestrator.EngineYARA) &&
		isYARAContentType(ctype, semPath) && !isHLS && !isDASH && !preflightOnly
	yaraOnly := yaraOn && !isJSON && !isHTML && !isHLS && !isDASH && !latentText && !preflightOnly
	latentOnly := latentText && !isJSON && !isHTML && !isHLS && !isDASH
	if !isJSON && !isHTML && !isReplace && !isHLS && !isDASH && !latentText && !preflightOnly && !yaraOn {
		return nil, false, 0, 0, 0, false
	}
	if urlOnly {
		// url-only 通道只做 HTML 注入与静态删除；语义/JSON/HLS/DASH/replace/YARA
		// 等重处理全部关闭，避免把「只解 URL」的轻量通道拖成整页重算。
		isJSON = false
		isHLS = false
		isDASH = false
		preflightOnly = false
		isReplace = false
		latentText = false
		yaraOn = false
		semOn = false
		semHTMLOn = false
	}

	limit := int64(s.cfg.MaxBodyKB)*1024 + 1
	raw, err := readAllLimitHint(resp.Body, limit, resp.ContentLength)
	if err != nil {
		return nil, false, 0, 0, 0, false
	}
	if isHTML {
		// 主文档已成功解密并拿到明文 HTML：登记为「可解密站点」，
		// 之后该 host 的握手失败不再被学成整站直通（与 Rust 边缘共用名单）。
		s.pol.MarkDocVerified(host)
	}

	fail := func() ([]byte, bool, int, int, int, bool) {
		resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(raw), resp.Body))
		return nil, false, 0, 0, 0, false
	}
	if int64(len(raw)) > limit-1 {
		return fail()
	}
	plain, used, err := decode.Decode(enc, raw, s.cfg.DecodeBr, s.cfg.DecodeZstd)
	if err != nil {
		return fail()
	}

	bodyCtx := context.Background()
	if resp.Request != nil {
		bodyCtx = resp.Request.Context()
	}
	bodyCtx, bodyCancel := context.WithTimeout(bodyCtx, s.orch.BodyBudget())
	defer bodyCancel()
	// HLS/DASH 共用媒体引擎预算，避免一次清单解析吃满整页预算。
	hlsCtx, hlsCancel := s.orch.Context(orchestrator.EngineHLS, bodyCtx)
	defer hlsCancel()

	// YARA-X 只在响应体已完整缓冲、且类型/大小都在界内时运行。
	// 命中只作用于当前响应；超时、断连和队列满一律按放行处理。
	if yaraOn {
		full := ""
		if resp.Request != nil {
			if resp.Request.URL != nil {
				full = resp.Request.URL.String()
			}
		}
		yaraCtx, yaraCancel := s.orch.Context(orchestrator.EngineYARA, bodyCtx)
		res, acquired, yerr := s.yara.TryScan(yaraCtx, host, full, ctype, plain, false)
		yaraCancel()
		if !acquired {
			// 侧车一次只处理一个扫描；第二个并发请求不排队等锁，直接跳过，
			// 避免一个慢样本把整页响应拖到 YARA timeout 之后。
			s.stats.YARASkipped.Add(1)
			s.orch.Record(orchestrator.EngineYARA, orchestrator.OutcomeSkip, 0, "busy")
			xt.Note(crosspkg.EngineYARA, "defer", "", "busy")
			s.scheduleYARAScan(host, full, ctype, plain)
			s.log.Printf("yara busy for %s: deferred", host)
		} else if yerr != nil {
			s.stats.Errors.Add(1)
			s.orch.Record(orchestrator.EngineYARA, orchestrator.OutcomeError, 0, yerr.Error())
			s.noteError(host, yerr, "yara")
			s.log.Printf("yara unavailable for %s: %v", host, yerr)
			xt.Note(crosspkg.EngineYARA, "defer", "", "sidecar-error")
		} else {
			s.stats.YARAScans.Add(1)
			elapsed := time.Duration(res.ElapsedMS) * time.Millisecond
			if res.Timeout {
				s.stats.YARATimeouts.Add(1)
				s.orch.Record(orchestrator.EngineYARA, orchestrator.OutcomeTimeout, elapsed, "timeout")
				xt.Note(crosspkg.EngineYARA, "defer", "", "timeout")
			} else if res.Skipped {
				s.stats.YARASkipped.Add(1)
				s.orch.Record(orchestrator.EngineYARA, orchestrator.OutcomeSkip, elapsed, res.Reason)
			} else {
				s.orch.Record(orchestrator.EngineYARA, orchestrator.OutcomeOK, elapsed, "")
			}
			if res.Hit {
				s.stats.YARAHits.Add(1)
				s.orch.Observe(orchestrator.Evidence{
					Engine: orchestrator.EngineYARA, Stage: "body", Scope: "content",
					Action: "block", Confidence: yaraConfidence(res.Confidence), Reason: res.Rule,
				})
				s.recordHit(Hit{
					Time: time.Now().Format("15:04:05"), Host: host, URL: full,
					Rule: "yara:" + res.Rule, Client: "", Kind: "yara", Engine: "yara",
				})
				xt.Note(crosspkg.EngineYARA, "confirm", res.Rule, fmt.Sprintf("hit score=%d cat=%s conf=%s", res.Score, res.Category, res.Confidence))
				s.observePolicy("yara", "host", host, full, res.Rule, "confirmed", int(res.Score), yaraConfidence(res.Confidence), "yara:"+res.Category)
				s.log.Printf("yara hit host=%s rule=%s severity=%s action=%s score=%d cat=%s conf=%s elapsed=%dms",
					host, res.Rule, res.Severity, res.Action, res.Score, res.Category, res.Confidence, res.ElapsedMS)
				if s.cfg.YARAMode == "enforce" && res.Action == "block" {
					s.stats.YARABlocks.Add(1)
					xt.Note(crosspkg.EngineYARA, "confirm", res.Rule, "block")
					return nil, false, 0, 0, 0, true
				}
			}
		}
	}
	if yaraOnly {
		return fail()
	}

	// HLS/DASH 有规则时规则层是主判决；媒体预检只处理“没有 HLS/DASH 规则、
	// 但看起来是清单/视频”的灰区，避免同一清单被预检和规则重复处理。
	if preflightOnly {
		start := time.Now()
		s.inspectManifestEvidence(resp, ctype, plain)
		s.orch.Record(orchestrator.EngineHLS, orchestrator.OutcomeOK, time.Since(start), "")
	}
	if preflightOnly {
		// 只为产出清单级证据而预读，不当改写；把已读字节接回响应体。
		return fail()
	}

	if isHLS && s.cfg.HLSFilter && len(match.HLS) > 0 {
		manifestStart := time.Now()
		s.stats.HLSManifests.Add(1)
		xt.Note(crosspkg.EngineHLS, "predict", match.HLS[0].Spec, "manifest-rule")
		if s.cfg.HLSSkipLive && rules.IsLiveHLS(plain) {
			// 直播清单删除分片会导致播放卡住/重试，原样透传。
			s.stats.HLSLiveSkipped.Add(1)
			s.orch.Record(orchestrator.EngineHLS, orchestrator.OutcomeSkip, time.Since(manifestStart), "live")
			xt.Note(crosspkg.EngineHLS, "predict", match.HLS[0].Spec, "live-skip")
		} else if out, rep := rules.FilterHLSReport(plain, match.HLS); rep.Changed {
			s.stats.HLSSegments.Add(uint64(rep.Count))
			s.orch.Record(orchestrator.EngineHLS, orchestrator.OutcomeOK, time.Since(manifestStart), "")
			xt.Note(crosspkg.EngineHLS, "confirm", match.HLS[0].Spec, fmt.Sprintf("removed=%d", rep.Count))
			s.observePolicy("hls", "host", host, semPath, match.HLS[0].Spec, "confirmed", 85, 0.85, fmt.Sprintf("hls-segments=%d", rep.Count))
			// HLS 只在“绝对地址且与清单不同 host”时回灌 DFI：
			// 相对分片通常和正片同 CDN，按 host 打正样本会误伤内容。
			for _, seg := range rep.Removed {
				if segHost := absoluteMediaHost(seg); segHost != "" && segHost != host {
					s.recordHit(Hit{
						Time:   time.Now().Format("15:04:05"),
						Host:   segHost,
						URL:    seg,
						Rule:   "hls:segment",
						Client: "",
						Kind:   "hls",
						Engine: "hls",
					})
				}
			}
			if used != "identity" {
				out, err = decode.Encode(used, out)
				if err != nil {
					return fail()
				}
			}
			return out, true, 0, rep.Count, 0, false
		}
		s.orch.Record(orchestrator.EngineHLS, orchestrator.OutcomeOK, time.Since(manifestStart), "")
	}
	if isDASH {
		dashStart := time.Now()
		s.stats.HLSManifests.Add(1)
		specs := make([]string, 0, len(match.HLS))
		for _, h := range match.HLS {
			specs = append(specs, h.Spec)
		}
		rule := "mpd-default"
		if len(match.HLS) > 0 {
			rule = match.HLS[0].Spec
		}
		xt.Note(crosspkg.EngineHLS, "predict", rule, "mpd-rule")
		if s.rustUsable() {
			ctx, cancel := s.rustTimeoutFrom(hlsCtx, 12)
			dr, err := s.rust.Dash(ctx, string(plain), specs)
			cancel()
			if err != nil {
				s.rustBad("dash", err)
				s.orch.Record(orchestrator.EngineHLS, orchestrator.OutcomeError, time.Since(dashStart), err.Error())
				xt.Note(crosspkg.EngineHLS, "defer", rule, "mpd-rust-error")
			} else if dr.Changed {
				s.stats.HLSDashNodes.Add(uint64(dr.Removed))
				s.orch.Record(orchestrator.EngineHLS, orchestrator.OutcomeOK, time.Since(dashStart), "")
				s.orch.Observe(orchestrator.Evidence{Engine: orchestrator.EngineHLS, Stage: "body", Scope: "content", Action: "modify", Confidence: 0.9, Reason: "dash-remove"})
				xt.Note(crosspkg.EngineHLS, "confirm", rule,
					fmt.Sprintf("mpd-removed=%d", dr.Removed))
				out := []byte(dr.Body)
				if used != "identity" {
					out, err = decode.Encode(used, out)
					if err != nil {
						return fail()
					}
				}
				return out, true, 0, dr.Removed, 0, false
			}
			s.orch.Record(orchestrator.EngineHLS, orchestrator.OutcomeOK, time.Since(dashStart), "")
		} else {
			// Rust 不可用时用 Go 兜底，否则 DASH 广告会完全没人管。
			goOut, goRep := rules.FilterMPDReport(plain, match.HLS)
			if goRep.Changed {
				s.stats.HLSDashNodes.Add(uint64(goRep.Removed))
				s.orch.Record(orchestrator.EngineHLS, orchestrator.OutcomeOK, time.Since(dashStart), "go-fallback")
				s.orch.Observe(orchestrator.Evidence{Engine: orchestrator.EngineHLS, Stage: "body", Scope: "content", Action: "modify", Confidence: 0.85, Reason: "dash-remove-go"})
				xt.Note(crosspkg.EngineHLS, "confirm", rule, fmt.Sprintf("mpd-removed=%d engine=go", goRep.Removed))
				out := goOut
				if used != "identity" {
					enc2, err2 := decode.Encode(used, out)
					if err2 != nil {
						return fail()
					}
					out = enc2
				}
				s.observePolicy("hls", "host", host, semPath, rule, "confirmed", 88, 0.88, "dash-remove-go")
				return out, true, 0, goRep.Removed, 0, false
			}
			s.stats.HLSDashSkipped.Add(1)
			s.orch.Record(orchestrator.EngineHLS, orchestrator.OutcomeSkip, time.Since(dashStart), "rust-unavailable")
			xt.Note(crosspkg.EngineHLS, "defer", rule, "mpd-rust-unavailable")
		}
	}
	if isJSON {
		if len(plain) > semMax {
			if semOn {
				s.stats.SemSkipped.Add(1)
				semOn = false
			}
			if len(match.JSONPrune) == 0 {
				return fail()
			}
		}
		if semOn {
			s.stats.SemJSON.Add(1)
			s.stats.SemPages.Add(1)
		}
		res := semantic.Result{Body: plain, Engine: "go"}
		if semOn {
			semStart := time.Now()
			res, _ = s.rewriteSemanticCtx(bodyCtx, host, plain, sem)
			s.orch.Record(orchestrator.EngineSemantic, orchestrator.OutcomeOK, time.Since(semStart), "")
			s.logSemantic(host, res)
			if res.Dropped > 0 {
				s.orch.Observe(orchestrator.Evidence{Engine: orchestrator.EngineSemantic, Stage: "body", Scope: "content", Action: "modify", Confidence: 0.8, Reason: fmt.Sprintf("dropped=%d", res.Dropped)})
				xt.Note(crosspkg.EngineSemantic, "confirm", "", fmt.Sprintf("dropped=%d engine=%s", res.Dropped, res.Engine))
				// semantic 是逐响应内容动作，不能生成安全的全域网络规则；
				// 只保留 orchestrator/日志计数，不写入 policy 候选库，避免
				// 制造永远 ready=false 的人工复核噪声。
			} else if res.Changed {
				xt.Note(crosspkg.EngineSemantic, "match", "", "changed-without-drop")
			}
		}
		if s.shadow != nil {
			s.shadow.Rewrite(host, plain, res)
		}
		// 潜在引擎原来只吃 JS/text，JSON 页在 isJSON 分支就 return 了，
		// 导致影子样本几乎为 0（毕业门 200 样本永远到不了）。这里给 JSON
		// 补入口：有语义证据的页面全采，普通页面每 32 页抽一页做负样本。
		// 仍然只入队、不占响应路径，队列满由 enqueueLatent 丢弃计数。
		if s.cfg.LatentEnabled && s.latentCh != nil {
			tick := s.latentTick.Add(1)
			if res.Dropped > 0 || len(res.Candidates) > 0 || tick%32 == 0 {
				full := ""
				if resp.Request != nil && resp.Request.URL != nil {
					full = resp.Request.URL.String()
				}
				s.enqueueLatent(host, full, semPath, plain)
			}
		}
		out := res.Body
		dropped := res.Dropped
		changed := res.Changed
		// 开关型改写（set）：不删内容，只把广告开关字段改成关闭。
		// 放在剪枝之后统一执行，Rust 主引擎和 Go 兜底都能叠加到同一份 body，
		// 不依赖是哪一侧做的语义剪枝。
		if sem != nil {
			if nb, setN, ok := sem.ApplySets(host, out); ok {
				out = nb
				changed = true
				s.log.Printf("SEM-SET host=%s fields=%d", host, setN)
				xt.Note(crosspkg.EngineSemantic, "confirm", "", fmt.Sprintf("set=%d", setN))
			}
		}
		if len(match.JSONPrune) > 0 {
			if p, n, ok := rules.PruneJSON(out, match.JSONPrune); ok {
				out = p
				dropped += n
				changed = true
			}
		}
		if !changed {
			return fail()
		}
		if used != "identity" {
			out, err = decode.Encode(used, out)
			if err != nil {
				return fail()
			}
		}
		return out, true, 0, dropped, 0, false
	}

	if latentText {
		full := ""
		if resp.Request != nil && resp.Request.URL != nil {
			full = resp.Request.URL.String()
		}
		// 只入队，不在响应路径上做 lower/模型打分；队列满时由 enqueueLatent
		// 丢弃并计入 latent_dropped，不影响本次响应。
		s.enqueueLatent(host, full, semPath, plain)
	}
	if latentOnly {
		return fail()
	}

	out := plain
	dirty := false
	cssN := 0
	htmlN := 0
	cssRemove := s.cfg.HTMLCleanCSS
	// hydration 判定从“域名名单”改成“页面内容标记”，所以这里不再按 host 前置拦截：
	// 侧车与 Go 兜底都会对真正带水合标记的页面返回 aborted="hydration"。
	if htmlCT && !contentOff && s.rhtml != nil && s.cfg.RustHTMLClean {
		s.stats.HTMLCleanCandidates.Add(1)
		if s.htmlCircuitUntil.Load() > time.Now().UnixNano() {
			// sidecar 已判定不可用，本页直接走 Go 兜底，不再白等 80ms。
			s.stats.HTMLRustSkip.Add(1)
		} else {
			// 不再要求该站点有 CSS 选择器：选择器为空时侧车走通用模式
			// （广告词根 + 结构证据），否则没有站点规则的页面永远不参与净化。
			selectors := rs.CSSRemoveSelectors(host)
			if len(selectors) == 0 {
				s.stats.HTMLRustGeneric.Add(1)
			}
			s.stats.HTMLRustAttempt.Add(1)
			ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
			cleanStart := time.Now()
			rb, n, changed, aborted, err := s.rhtml.Clean(ctx, host, out, selectors)
			cancel()
			if s.orch != nil {
				switch {
				case err != nil:
					s.orch.Record(orchestrator.EngineHTML, orchestrator.OutcomeError, time.Since(cleanStart), err.Error())
				case aborted != "":
					s.orch.Record(orchestrator.EngineHTML, orchestrator.OutcomeSkip, time.Since(cleanStart), aborted)
				default:
					s.orch.Record(orchestrator.EngineHTML, orchestrator.OutcomeOK, time.Since(cleanStart), "")
				}
			}
			switch {
			case err != nil:
				s.stats.HTMLRustFail.Add(1)
				s.stats.HTMLRustFB.Add(1)
				s.noteError(host, err, "html-clean")
				if s.htmlFailStreak.Add(1) >= 3 {
					s.htmlCircuitUntil.Store(time.Now().Add(30 * time.Second).UnixNano())
					s.htmlFailStreak.Store(0)
					s.log.Printf("HTML-CLEAN circuit open host=%s err=%v", host, err)
				}
			case aborted != "":
				s.stats.HTMLRustFB.Add(1)
				if aborted == "hydration" {
					// 侧车按内容判定出 SSR 水合页，归到“跳过保护页”一栏，
					// 界面上的分类口径保持不变。
					s.stats.HTMLRulesSkipHydration.Add(1)
				}
				if s.cfg.Verbose {
					s.log.Printf("HTML-CLEAN abort host=%s reason=%s removed=%d", host, aborted, n)
				}
			case changed:
				s.htmlFailStreak.Store(0)
				s.stats.HTMLRustOK.Add(1)
				s.stats.HTMLRustRemoved.Add(uint64(n))
				if s.cfg.HTMLCleanShadow {
					s.stats.HTMLRustShadow.Add(1)
				} else {
					out = rb
					htmlN += n
					dirty = true
					cssRemove = false
				}
			default:
				// 侧车正常返回但没有命中节点，同样算一次成功调用；否则
				// “尝试/成功/回退”三列会出现成功数为 0 的假象。
				s.htmlFailStreak.Store(0)
				s.stats.HTMLRustOK.Add(1)
				if s.cfg.HTMLCleanShadow {
					s.stats.HTMLRustShadow.Add(1)
				}
			}
		}
	}
	// 排障开关：/tmp/netsanitizer-html-dump.on 存在时把 bilibili 页面落盘，
	// 用于核对内联数据、广告容器与 CSS 选择器命中情况（默认关闭）。
	if htmlCT && !contentOff && strings.Contains(host, "bilibili") {
		if _, err := os.Stat("/tmp/netsanitizer-html-dump.on"); err == nil {
			// 首页/推荐流/子页面会并发覆盖同一个文件名，按 path + 序号落盘，
			// 否则只能抓到最后一个响应（实测抓到的是 token-iframe 空页）。
			safeHost := strings.NewReplacer("/", "_", ":", "_", "?", "_", "&", "_").Replace(host)
			safePath := strings.NewReplacer("/", "_", "?", "_", "&", "_", "=", "_").Replace(resp.Request.URL.Path)
			if len(safePath) > 60 {
				safePath = safePath[:60]
			}
			name := fmt.Sprintf("/tmp/netsanitizer-html-dump-%s%s-%d.html", safeHost, safePath, time.Now().UnixNano())
			_ = os.WriteFile(name, out, 0o600)
			cleanDumps("/tmp/netsanitizer-html-dump-", 30)
		}
	}
	if htmlCT && !contentOff {
		// HTMLFilter 与 DOMClean 合并成一次 Parse/Render；两者原本各解析
		// 一遍整页，开启 dom_clean 的站点会做两次。
		cleanStart := time.Now()
		v, selN, domN, ok, cleanSkip := rs.HTMLCleanEx(host, string(out), s.cfg.DOMClean, cssRemove)
		// seen 只统计“真的解析过正文”的页面，空体/保护站/非 UTF-8/超宽都在
		// HTMLCleanEx 内部提前返回；把它们计入 seen 会让“净化 N 页”虚高、
		// 删除数恒 0 时看着像引擎失效。
		scanned := cleanSkip == ""
		switch cleanSkip {
		case "hydration":
			s.stats.HTMLRulesSkipHydration.Add(1)
		case "non-utf8":
			s.stats.HTMLRulesSkipEncoding.Add(1)
		case "empty":
			s.stats.HTMLRulesSkipEmpty.Add(1)
		case "overwide":
			s.stats.HTMLRulesSkipOverwide.Add(1)
		}
		if ok {
			out = []byte(v)
			// 这里不能用赋值：Rust 侧车已经删过节点时 dirty 已经是 true，
			// 若本页没有 $$/DOM 规则命中就把它重置成 false，整页修改会被
			// 当成“无变化”丢弃，广告删了但浏览器拿到的仍是原页。
			if selN+domN > 0 {
				dirty = true
			}
			cssN += selN + domN
		}
		// 计入净化引擎自己的指标：侧车下线后 html_rust_* 恒 0，
		// 概览必须看这一组才知道规则引擎真的在删节点。
		if scanned {
			s.stats.HTMLRulesSeen.Add(1)
		}
		if selN+domN > 0 {
			s.stats.HTMLRulesPages.Add(1)
			s.stats.HTMLRulesRemoved.Add(uint64(selN + domN))
		}
		if s.orch != nil {
			s.orch.Record(orchestrator.EngineHTML, orchestrator.OutcomeOK, time.Since(cleanStart), "")
		}
	}
	if isReplace {
		prev := string(out)
		out = match.Replace.Apply(out)
		if string(out) != prev {
			dirty = true
		}
	}
	// 首屏内联 JSON（__NEXT_DATA__ / __INITIAL_STATE__ 等）：规则引擎只看 URL，
	// CSS 只能遮渲染后的节点，数据层的广告对象必须在这里剪掉。
	if htmlCT && sem != nil && (!semHTMLOn || contentOff) {
		// 排障用：说明这一页为什么没进首屏语义（按 host 5 分钟节流）。
		// 必须带上 semBase / urlOnly / path：只打三个配置开关时，
		// “开关全 true 却跳过”的现场无法区分是路径排除还是 url-only 通道。
		s.noteHTMLSemSkip(host, fmt.Sprintf("semantic=%v hostOK=%v html=%v contentOff=%v semBase=%v htmlPathOK=%v urlOnly=%v path=%s",
			s.cfg.Semantic, sem.Enabled(host), s.cfg.SemanticHTML, contentOff, semBase, htmlPathOK, urlOnly, semPath))
	}
	if htmlCT && semHTMLOn && sem != nil && !contentOff {
		semStart := time.Now()
		hres := sem.RewriteHTML(host, out)
		s.orch.Record(orchestrator.EngineSemantic, orchestrator.OutcomeOK, time.Since(semStart), "")
		if hres.Regions > 0 {
			// 找到内联数据块就算“扫过一页”：即使没命中，也能区分
			// “这个站没有内联数据”和“有数据但没广告”。
			s.stats.SemHTMLSeen.Add(1)
		} else {
			// 页面没有任何内联数据块（SPA 走接口取数），也记录一次便于核对。
			s.noteHTMLSemSkip(host, fmt.Sprintf("no-regions bytes=%d", len(out)))
		}
		if hres.Scanned > 0 || len(hres.Candidates) > 0 || hres.Dropped > 0 {
			s.stats.SemHTMLPages.Add(1)
			s.logSemantic(host, hres)
		}
		if hres.Changed {
			out = hres.Body
			dirty = true
			s.stats.SemHTMLDropped.Add(uint64(hres.Dropped))
			s.orch.Observe(orchestrator.Evidence{Engine: orchestrator.EngineSemantic, Stage: "html", Scope: "content", Action: "modify", Confidence: 0.8, Reason: fmt.Sprintf("ssr-dropped=%d", hres.Dropped)})
			xt.Note(crosspkg.EngineSemantic, "confirm", "", fmt.Sprintf("ssr-dropped=%d", hres.Dropped))
			// 同上：HTML 内联 JSON 删除属于内容层动作，不进入网络规则候选。
			// 需要页面级拦截时由 CSS/DOM 规则或显式 URL 规则处理。
		} else if len(hres.Candidates) > 0 {
			xt.Note(crosspkg.EngineSemantic, "match", "", fmt.Sprintf("ssr-candidates=%d", len(hres.Candidates)))
		}
	}
	// 块级候选观测（shadow）：按与 DOMClean 同口径的广告词根 + 结构证据给页面
	// 容器块打分，只累计“如果按内容删块会命中多少块 / 多少字节”，不删任何节点。
	if htmlCT && sem != nil && s.cfg.SemanticBlockShadow && !contentOff && len(out) <= 1024*1024 {
		rep := sem.ScoreBlocks(host, out, 3)
		if rep.Scanned > 0 {
			s.stats.SemBlockPages.Add(1)
			if rep.Above > 0 {
				s.stats.SemBlockAbove.Add(1)
				s.stats.SemBlockCands.Add(uint64(rep.Above))
				s.stats.SemBlockBytes.Add(uint64(rep.Bytes))
			}
			if rep.Max > 0 {
				bits := math.Float64bits(rep.Max)
				for {
					cur := s.stats.SemBlockMax.Load()
					if math.Float64frombits(cur) >= rep.Max || s.stats.SemBlockMax.CompareAndSwap(cur, bits) {
						break
					}
				}
			}
			if s.cfg.Verbose && rep.Above > 0 && len(rep.Top) > 0 {
				s.log.Printf("SEM-BLOCK host=%s scanned=%d cand=%d bytes=%d max=%.2f top=%s",
					host, rep.Scanned, rep.Above, rep.Bytes, rep.Max, rep.Top[0].Path)
			}
		}
	}
	if s.cfg.InjectCSS && indexFold(out, "</head>") >= 0 {
		css, n, _ := s.cssFor(bodyCtx, rs, host, s.cfg.MaxGenericCSSKB*1024)
		if s.shadow != nil {
			s.shadow.CSS(host, css, n, s.cfg.MaxGenericCSSKB*1024)
		}
		out = injectCSS(out, css)
		cssN += n + extN
		dirty = true
	}
	if js != "" && indexFold(out, "</head>") >= 0 {
		out = injectScript(out, js)
		dirty = true
	}
	// 主动 DOM 防护：Go 解密的页面也必须注入，否则同一个站在「Rust 解密 / Go 解密」
	// 两条路径上表现不一致（表现为净化时有时无）。判据只看结构与样式，不含域名名单。
	if dg := pageguard.DomGuardJS(defaultPageToken); dg != "" && indexFold(out, "</head>") >= 0 {
		out = injectScriptID(out, dg, "netsanitizer-domguard")
		dirty = true
	}
	if !dirty {
		return fail()
	}
	if used != "identity" {
		out, err = decode.Encode(used, out)
		if err != nil {
			return fail()
		}
	}
	return out, true, cssN, 0, htmlN, false
}

// absoluteMediaHost 只解析绝对 http(s) 分片地址；相对分片返回空，
// 避免把与正片同 CDN 的 host 当成广告 host 写进 DFI 标签。
func absoluteMediaHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(raw), "http://") && !strings.HasPrefix(strings.ToLower(raw), "https://") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Host, "."))
}

// focusRequest 判断“URL 规则已放行，但值得让 DFI 做流级复核”的媒体请求。
// 只写 focus 队列，不改变当前请求的放行/拦截结果。
func (s *Server) focusRequest(r *http.Request, host string, match rules.Result) bool {
	if s == nil || s.cfg == nil || !s.cfg.CrossCheck || host == "" {
		return false
	}
	if len(match.HLS) > 0 {
		return true
	}
	p := strings.ToLower(r.URL.Path)
	for _, ext := range []string{".m3u8", ".mpd", ".mp4", ".m4s", ".ts"} {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	if dest := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest"))); dest == "video" || dest == "audio" {
		return true
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "mpegurl")
}

const injectBase = `ins.adsbygoogle,.adsbygoogle,[id^="google_ads_"],[class^="ad-slot"],[class*=" ad-slot"]{display:none!important}`

// echGreaseHost 判断该主机是否属于「ECH GREASE」：浏览器没有拿到 ECHConfig 时
// 仍会在 ClientHello 里塞一个假 ECH 扩展，结构看起来完全合法，但内层并没有加密 SNI。
// 这类连接可以正常 MITM，否则会被误判为真 ECH 直通，导致整站过滤失效。
// 列表里的域名必须是没有真实 ech 记录的站点（B 站及其 CDN 已验证）。
func echGreaseHost(list, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, s := range strings.Split(list, ",") {
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.TrimPrefix(s, "*.")
		if s == "" {
			continue
		}
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

// echLooksGrease 用 ECHClientHello 的密码套件与 enc 长度做二次判断：
// 真 ECH 只会用 HKDF-SHA256 + AES-128-GCM，X25519 的 enc 固定 32 字节；
// GREASE 的这些字段是随机填充的，长度和套件都对不上。
func echLooksGrease(info *sni.Info) bool {
	if info.ECHKDF != 0x0001 || info.ECHAEAD != 0x0001 {
		return true
	}
	return info.ECHENC != 32 && info.ECHENC != 48
}

// injectCSS 把样式插到真正的 </head> 之前；若文档没有 head（或 head 在脚本里出现假匹配），
// 就退到 <body> 开标签之后。必须跳过 script/style/textarea/注释里的伪标签，
// 否则会把 <style> 插进脚本字符串，整段 CSS 会被当成页面文本显示出来。
func injectCSS(body []byte, css string) []byte {
	idx := injectPos(body)
	if idx < 0 {
		return body
	}
	if pageNeedsASCII(body) {
		css = escapeCSSSnippet(css)
	}
	block := `<style id="netsanitizer-inject">` + injectBase + css + `</style>`
	out := make([]byte, 0, len(body)+len(block))
	out = append(out, body[:idx]...)
	out = append(out, block...)
	out = append(out, body[idx:]...)
	return out
}

func injectScript(body []byte, js string) []byte {
	return injectScriptID(body, js, "netsanitizer-scriptlet")
}

// injectScriptID 与 injectScript 同口径，但允许指定 id：
// 主动 DOM 防护用 #netsanitizer-domguard，与 scriptlet 分开，避免被 Rust 侧的
// 「已注入过 netsanitizer-scriptlet」判断挡掉。
func injectScriptID(body []byte, js, id string) []byte {
	idx := injectPos(body)
	if idx < 0 {
		return body
	}
	if pageNeedsASCII(body) {
		js = escapeJSSnippet(js)
	}
	block := `<script id="` + id + `">` + js + `</script>`
	out := make([]byte, 0, len(body)+len(block))
	out = append(out, body[:idx]...)
	out = append(out, block...)
	out = append(out, body[idx:]...)
	return out
}

// pageNeedsASCII：页面不是合法 UTF-8（GBK/Shift-JIS/Big5 等）时，注入片段必须先降级成纯 ASCII。
// ASCII 在这些编码里的字节完全一致，既不会把页面搞乱码，也不用为每种编码带一张转码表。
// 与 Rust 侧 edge_proxy 的 needs_ascii_snippet 同口径。
func pageNeedsASCII(body []byte) bool { return !utf8.Valid(body) }

// escapeJSSnippet 把非 ASCII 字符转成 \uXXXX（BMP 之外拆代理对），语义不变、字节全 ASCII。
func escapeJSSnippet(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 16)
	for _, r := range s {
		if r < 0x80 {
			b.WriteRune(r)
			continue
		}
		if r > 0xFFFF {
			r -= 0x10000
			fmt.Fprintf(&b, "\\u%04x\\u%04x", 0xD800+(r>>10), 0xDC00+(r&0x3FF))
			continue
		}
		fmt.Fprintf(&b, "\\u%04x", r)
	}
	return b.String()
}

// escapeCSSSnippet 把非 ASCII 字符转成 CSS 十六进制转义（\XXXX + 终止空格）。
func escapeCSSSnippet(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 16)
	for _, r := range s {
		if r < 0x80 {
			b.WriteRune(r)
			continue
		}
		fmt.Fprintf(&b, "\\%x ", r)
	}
	return b.String()
}

func injectPos(body []byte) int {
	headPos := -1
	i := 0
	for i < len(body) {
		j := bytes.IndexByte(body[i:], '<')
		if j < 0 {
			break
		}
		p := i + j

		// 注释整体跳过
		if hasPrefixFold(body, p, "<!--") {
			end := bytes.Index(body[p+4:], []byte("-->"))
			if end < 0 {
				return headPos
			}
			i = p + 4 + end + 3
			continue
		}

		// 原始文本元素（script/style/textarea/template）内部不参与标签扫描
		if name, ok := rawTextOpen(body, p); ok {
			end := tagEnd(body, p)
			if end < 0 {
				return headPos
			}
			k := indexFold(body[end:], "</"+name)
			if k < 0 {
				return headPos
			}
			i = end + k + len(name) + 2
			continue
		}

		// 注入点必须在 body 子节点之前，但不能插进 body 里。
		// 以前返回 body 开标签之后，会让 <script id="netsanitizer-scriptlet"> 成为
		// body 的第一个子节点；B站这类 SSR + hydration 的站点会因此
		// nextSibling 错位、组件重复挂载，表现为导航栏和播放器渲染失败。
		if hasPrefixFold(body, p, "<body") && tagBoundary(body, p+5) {
			if headPos >= 0 {
				return headPos
			}
			// 没有 </head> 时插在 <body> 之前，浏览器会把它归入 head，
			// body 的子节点顺序保持不变。
			return p
		}
		if headPos < 0 && hasPrefixFold(body, p, "</head") {
			headPos = p
		}

		// 按引号感知的方式跳到当前标签结束，避免属性里的 > 提前截断
		if end := tagEnd(body, p); end > 0 {
			i = end
			continue
		}
		break
	}
	return headPos
}

// hasPrefixFold 做 ASCII 大小写不敏感的字节前缀比较。
// 不能用 bytes.ToLower 预处理整个文档：GBK 页面的字节会被当成非法 UTF-8 重编码，
// 偏移量随之错位，注入就会落进属性字符串里。
func hasPrefixFold(b []byte, p int, s string) bool {
	if p < 0 || p+len(s) > len(b) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := b[p+i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != s[i] {
			return false
		}
	}
	return true
}

// indexFold 在 b 中查找 ASCII 大小写不敏感的 needle。
func indexFold(b []byte, needle string) int {
	for i := 0; i+len(needle) <= len(b); i++ {
		if hasPrefixFold(b, i, needle) {
			return i
		}
	}
	return -1
}

// tagEnd 返回标签结束 '>' 之后的位置；引号内的 > 不算结束。
func tagEnd(low []byte, p int) int {
	quote := byte(0)
	for i := p; i < len(low); i++ {
		c := low[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '>':
			return i + 1
		}
	}
	return -1
}

func tagBoundary(low []byte, p int) bool {
	if p >= len(low) {
		return true
	}
	switch low[p] {
	case ' ', '\t', '\r', '\n', '>', '/':
		return true
	}
	return false
}

// rawTextOpen 判断当前位置是否是原始文本元素的开始标签。
func rawTextOpen(low []byte, p int) (string, bool) {
	for _, name := range []string{"script", "style", "textarea", "template", "title"} {
		if hasPrefixFold(low, p, "<"+name) && tagBoundary(low, p+1+len(name)) {
			return name, true
		}
	}
	return "", false
}

func isHopByHop(k string) bool {
	switch strings.ToLower(k) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"te", "trailer", "transfer-encoding", "upgrade":
		return true
	}
	return false
}

func isSimpleReq(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}

func hostOnly(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(addr, "[]")
}

// requestHost 优先用每个请求自己的 :authority/Host，握手 SNI 只做兜底。
// HTTP/2 连接可以被浏览器按证书 SAN 复用到同证书的其它域名；若整条连接
// 都用握手 SNI 选上游，后到的 www.bilibili.com stream 会被错误地发往
// 先前建立的 cm.bilibili.com 上游。
func requestHost(r *http.Request, handshakeHost string) string {
	if r != nil {
		if h := hostOnly(r.Host); h != "" {
			return h
		}
	}
	return handshakeHost
}

// addrString 安全地把 net.Addr 转成字符串。FileConn 在部分委托 socket 上
// 会返回 typed-nil 的 *net.TCPAddr，直接调用 String() 会触发 nil deref。
func addrString(a net.Addr) string {
	switch v := a.(type) {
	case nil:
		return ""
	case *net.TCPAddr:
		if v == nil {
			return ""
		}
		return v.String()
	case *net.IPAddr:
		if v == nil {
			return ""
		}
		return v.String()
	case *net.UnixAddr:
		if v == nil {
			return ""
		}
		return v.String()
	default:
		return a.String()
	}
}

// noteConnFailure 把客户端在读到完整请求前主动断开的情况单独计入 client_aborts，
// 避免把浏览器的预连接/取消算成引擎错误。真正的读错误仍计入 errors。
func (s *Server) noteConnFailure(err error) {
	if isClientAbort(err) {
		s.stats.ClientAborts.Add(1)
		s.stats.countAbort("pre_request")
		return
	}
	s.stats.Errors.Add(1)
}

func isClientAbort(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, part := range []string{
		"context canceled", "context deadline exceeded", "connection reset by peer",
		"broken pipe", "client closed", "use of closed network connection", "i/o timeout",
	} {
		if strings.Contains(msg, part) {
			return true
		}
	}
	return false
}

// countingConn 记录客户端在 TLS 握手阶段实际发送的字节数。
// 用来区分“预连接后直接关闭”（0 字节）和“收到本地证书后主动 RST”
// （≥ 一个 ClientHello）：前者是正常现象，后者说明该主机做了证书
// 固定，必须计入兼容性失败并学习直通。
type countingConn struct {
	net.Conn
	n int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.n += int64(n)
	return n, err
}

// isPinOrMTLSError 只匹配证书固定/mTLS 这类明确的证书错误。
// 普通 TLS 版本不匹配、客户端取消、EOF 都不能触发 pinning 学习。
func isPinOrMTLSError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, part := range []string{
		"bad certificate", "certificate required", "unknown authority",
		"failed to verify certificate", "certificate signed by unknown authority",
	} {
		if strings.Contains(msg, part) {
			return true
		}
	}
	return false
}

const logAggWindow = 30 * time.Second

// logHit 把同一 (action,host,reason,client) 的重复命中合并成一条 xN，
// 避免热门站点上 SNI/ENGINE-BLOCK 每秒刷屏。PASS 在 verbose 下保持即时输出。
func (s *Server) logHit(client, host, reason, action string) {
	if !s.cfg.Verbose && action == "PASS" {
		return
	}
	if s.cfg.Verbose && action == "PASS" {
		s.log.Printf("%s %s %s client=%s reason=%s", action, host, "-", client, reason)
		return
	}
	now := time.Now()
	key := action + "\x00" + host + "\x00" + reason + "\x00" + client
	s.logAggMu.Lock()
	e := s.logAgg[key]
	if e == nil {
		e = &logAggEntry{action: action, host: host, reason: reason, client: client, first: now}
		s.logAgg[key] = e
	}
	e.last = now
	e.count++
	size := len(s.logAgg)
	s.logAggMu.Unlock()
	if size > 8192 {
		s.flushLogAgg(true)
	}
}

func (s *Server) logAggLoop() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.flushLogAgg(false)
		case <-s.logAggStop:
			s.flushLogAgg(true)
			return
		}
	}
}

func (s *Server) flushLogAgg(force bool) {
	now := time.Now()
	var out []*logAggEntry
	s.logAggMu.Lock()
	for k, e := range s.logAgg {
		if force || now.Sub(e.first) >= logAggWindow {
			out = append(out, e)
			delete(s.logAgg, k)
		}
	}
	s.logAggMu.Unlock()
	for _, e := range out {
		// client 为空的条目来自 upstream 失败/取消等非绑定客户端的场景，不输出空 client=。
		client := ""
		if e.client != "" {
			client = " client=" + e.client
		}
		if e.count > 1 {
			s.log.Printf("%s %s -%s reason=%s x%d window=%s",
				e.action, e.host, client, e.reason, e.count, logAggWindow)
			continue
		}
		s.log.Printf("%s %s -%s reason=%s", e.action, e.host, client, e.reason)
	}
}

// logUpstreamEvent 记录上游侧事件（真实失败 / 客户端主动断开），走与命中日志同一套
// 30s 聚合窗口。上游代理抖动时每个被取消的请求都会返回一次错误，逐条打印会把
// 日志刷成几 MB，真正的故障反而被淹没。
func (s *Server) logUpstreamEvent(kind, host, reason string) {
	if host == "" {
		host = "-"
	}
	if s.cfg.Verbose {
		s.log.Printf("%s %s reason=%s", kind, host, reason)
		return
	}
	now := time.Now()
	key := kind + "\x00" + host + "\x00" + reason
	s.logAggMu.Lock()
	e := s.logAgg[key]
	if e == nil {
		e = &logAggEntry{action: kind, host: host, reason: reason, first: now}
		s.logAgg[key] = e
	}
	e.last = now
	e.count++
	size := len(s.logAgg)
	s.logAggMu.Unlock()
	if size > 8192 {
		s.flushLogAgg(true)
	}
}

// upstreamErrClass 把错误归一化成有限几类，避免 host:port、随机 ID 把聚合键打散。
func upstreamErrClass(err error) string {
	if err == nil {
		return "none"
	}
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "connection refused"):
		return "refused"
	case strings.Contains(msg, "connection reset"):
		return "reset"
	case strings.Contains(msg, "EOF"):
		return "eof"
	case strings.Contains(msg, "no such host"):
		return "dns"
	case strings.Contains(msg, "tls:"):
		return "tls"
	}
	return "error"
}

// logSemantic 输出评分候选。影子模式只记录，enforce 模式记录实际删除。
// 每个响应最多 6 条，避免大数组刷屏；候选同时进入状态页的短环。
func (s *Server) logSemantic(host string, res semantic.Result) {
	s.noteSemanticCandidates(host, res)
	s.stats.SemScanned.Add(uint64(res.Scanned))
	switch res.Skip {
	case "prescreen":
		s.stats.SemPrescreen.Add(1)
	case "decode":
		s.stats.SemSkipDecode.Add(1)
	case "disabled", "empty", "oversize":
		s.stats.SemSkipOther.Add(1)
	}
	if res.MaxScore > 0 {
		logNear := false
		now := time.Now()
		s.semMu.Lock()
		if s.semSeen == nil {
			s.semSeen = map[string]time.Time{}
		}
		if res.MaxScore > s.semTopScore {
			s.semTopScore = res.MaxScore
			s.semTopHost = host
			s.semTopPath = res.TopPath
			s.semTopReasons = append([]string(nil), res.TopReasons...)
		}
		// 只记录“差一点过阈值”的最高分，按 host 每分钟限流，避免大站点刷屏。
		if len(res.Candidates) == 0 && res.Threshold > 0 && res.MaxScore >= res.Threshold*0.7 {
			key := "near|" + host
			if last, ok := s.semSeen[key]; !ok || now.Sub(last) >= time.Minute {
				s.semSeen[key] = now
				logNear = true
			}
		}
		s.semMu.Unlock()
		if logNear {
			s.log.Printf("SEM-NEAR host=%s score=%.2f threshold=%.2f path=%s reasons=%s",
				host, res.MaxScore, res.Threshold, res.TopPath, strings.Join(res.TopReasons, ","))
		}
	}
	for i, c := range res.Candidates {
		if i >= 6 {
			return
		}
		s.log.Printf("SEM-%s host=%s path=%s score=%.2f engine=%s reasons=%s",
			strings.ToUpper(c.Action), host, c.Path, c.Score, res.Engine, strings.Join(c.Reasons, ","))
	}
	if len(res.Candidates) == 0 && res.Dropped > 0 {
		s.stats.SemStrong.Add(1)
		engine := res.Engine
		if engine == "" {
			engine = "go"
		}
		// 强规则直接命中时不产生评分候选；补一条汇总日志，避免日志页看起来“没有语义”。
		s.log.Printf("SEM-STRONG host=%s dropped=%d engine=%s", host, res.Dropped, engine)
	}
}

func (s *Server) noteSemanticCandidates(host string, res semantic.Result) {
	if len(res.Candidates) == 0 {
		return
	}
	engine := res.Engine
	if engine == "" {
		engine = "go"
	}
	s.stats.SemCandidates.Add(uint64(len(res.Candidates)))
	now := time.Now()
	s.semMu.Lock()
	defer s.semMu.Unlock()
	if s.semSeen == nil {
		s.semSeen = map[string]time.Time{}
	}
	for _, c := range res.Candidates {
		if strings.EqualFold(c.Action, "shadow") {
			s.stats.SemShadow.Add(1)
		}
		key := host + "|" + c.Path + "|" + c.Action
		if last, ok := s.semSeen[key]; ok && now.Sub(last) < 30*time.Second {
			continue
		}
		s.semSeen[key] = now
		s.semRecent = append(s.semRecent, SemanticHit{
			Time: now.Format("15:04:05"), Host: host, Path: c.Path,
			Score: c.Score, Action: c.Action, Engine: engine, Reasons: c.Reasons,
		})
	}
	if len(s.semRecent) > 30 {
		s.semRecent = append([]SemanticHit(nil), s.semRecent[len(s.semRecent)-30:]...)
	}
	if len(s.semSeen) > 256 {
		for k, t := range s.semSeen {
			if now.Sub(t) > 10*time.Minute {
				delete(s.semSeen, k)
			}
		}
	}
}

type singleConnListener struct {
	conn net.Conn
	used bool
	done chan struct{}
}

func newSingleConn(c net.Conn) *singleConnListener {
	return &singleConnListener{conn: c, done: make(chan struct{})}
}

type closeNotifyConn struct {
	net.Conn
	l    *singleConnListener
	once sync.Once
}

type readerConn struct {
	net.Conn
	r io.Reader
}

func (c *closeNotifyConn) Close() error {
	c.once.Do(func() { close(c.l.done) })
	return c.Conn.Close()
}

func (c *readerConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// ReadFrom 让 io.Copy 目标继续认底层 *net.TCPConn 的 ReaderFrom，
// 避免 replayConn/readerConn 包装层把 splice 零拷贝挡掉。
func (c *readerConn) ReadFrom(src io.Reader) (int64, error) {
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		return rf.ReadFrom(src)
	}
	return io.Copy(c.Conn, src)
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if l.used {
		// 阻塞到该连接真正结束，避免 http.Server 提前返回并关闭仍在处理中的连接
		<-l.done
		return nil, io.EOF
	}
	l.used = true
	return &closeNotifyConn{Conn: l.conn, l: l}, nil
}

func (l *singleConnListener) Close() error   { return nil }
func (l *singleConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

func runtimeVersion() string {
	b, err := os.ReadFile("/etc/netsanitizer/version")
	if err != nil {
		return "unknown"
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "unknown"
	}
	return v
}

type Status struct {
	Version             string            `json:"version"`
	BuildVersion        string            `json:"build_version,omitempty"`
	BuildCommit         string            `json:"build_commit,omitempty"`
	BuildTime           string            `json:"build_time,omitempty"`
	RulesetID           string            `json:"ruleset_id,omitempty"`
	RulesRejected       int               `json:"rules_rejected,omitempty"`
	RuleRejectSamples   []string          `json:"rule_reject_samples,omitempty"`
	StartedAt           time.Time         `json:"started_at"`
	Uptime              string            `json:"uptime"`
	Decrypt             uint64            `json:"decrypt"`
	Passthrough         uint64            `json:"passthrough"`
	Block               uint64            `json:"block"`
	SNIBlock            uint64            `json:"sni_block"`
	Errors              uint64            `json:"errors"`
	ConnLimited         uint64            `json:"conn_limited"`
	ClientAborts        uint64            `json:"client_aborts"`
	Rewrites            uint64            `json:"rewrites"`
	TLSFailures         uint64            `json:"tls_failures"`
	TotalURLs           uint64            `json:"total_urls"`
	BlockedURLs         uint64            `json:"blocked_urls"`
	DNSBlock            uint64            `json:"dns_block"`
	DNSCanary           uint64            `json:"dns_canary"`
	ErrorClasses        map[string]uint64 `json:"error_classes,omitempty"`
	TopErrorHosts       []hostCount       `json:"top_error_hosts,omitempty"`
	H2TrippedHosts      []string          `json:"h2_tripped_hosts,omitempty"`
	Recent              []Hit             `json:"recent"`
	TopRules            []CountItem       `json:"top_rules"`
	TopHosts            []CountItem       `json:"top_hosts"`
	CAFingerprint       string            `json:"ca_fingerprint"`
	Rules               int               `json:"rules"`
	CSSRules            int               `json:"css_rules"`
	CSSPages            uint64            `json:"css_pages"`
	CSSInjected         uint64            `json:"css_injected"`
	NetRules            int               `json:"net_rules"`
	Learned             int               `json:"learned"`
	SemPages            uint64            `json:"semantic_pages"`
	SemDropped          uint64            `json:"semantic_dropped"`
	SemJSON             uint64            `json:"semantic_json"`
	SemScanned          uint64            `json:"semantic_scanned"`
	SemTopScore         float64           `json:"semantic_top_score"`
	SemTopHost          string            `json:"semantic_top_host,omitempty"`
	SemTopPath          string            `json:"semantic_top_path,omitempty"`
	SemCandidates       uint64            `json:"semantic_candidates"`
	SemShadow           uint64            `json:"semantic_shadow"`
	SemSkipped          uint64            `json:"semantic_skipped"`
	SemPrescreen        uint64            `json:"semantic_prescreened"`
	SemSkipDecode       uint64            `json:"semantic_skip_decode"`
	SemSkipOther        uint64            `json:"semantic_skip_other"`
	SemStrong           uint64            `json:"semantic_strong"`
	SemHTMLPages        uint64            `json:"semantic_html_pages"`
	SemHTMLSeen         uint64            `json:"semantic_html_seen"`
	SemHTMLDropped      uint64            `json:"semantic_html_dropped"`
	SemBlockPages       uint64            `json:"semantic_block_pages"`
	SemBlockAbove       uint64            `json:"semantic_block_above"`
	SemBlockCands       uint64            `json:"semantic_block_candidates"`
	SemBlockBytes       uint64            `json:"semantic_block_candidate_kb"`
	SemBlockMax         float64           `json:"semantic_block_max"`
	SemHoldout          *SemanticHoldout  `json:"semantic_holdout,omitempty"`
	SemRecent           []SemanticHit     `json:"semantic_recent,omitempty"`
	PageGuard           pageguard.Stats   `json:"page_guard"`
	LatentEnabled       bool              `json:"latent_enabled"`
	LatentMode          string            `json:"latent_mode"`
	LatentModel         string            `json:"latent_model"`
	LatentThreshold     float64           `json:"latent_threshold"`
	LatentModelReady    bool              `json:"latent_model_ready"`
	LatentModelVersion  string            `json:"latent_model_version,omitempty"`
	LatentModelDim      int               `json:"latent_model_dim,omitempty"`
	LatentModelError    string            `json:"latent_model_error,omitempty"`
	LatentGateState     string            `json:"latent_gate_state,omitempty"`
	LatentGateReason    string            `json:"latent_gate_reason,omitempty"`
	LatentGateRate      float64           `json:"latent_gate_rate"`
	LatentPages         uint64            `json:"latent_pages"`
	LatentCandidates    uint64            `json:"latent_candidates"`
	LatentDiffs         uint64            `json:"latent_diffs"`
	LatentDropped       uint64            `json:"latent_dropped"`
	LatentRecent        []LatentHit       `json:"latent_recent,omitempty"`
	StatsDays           int               `json:"stats_days"`
	Window              stats.Window      `json:"window"`
	DNSQueries          uint64            `json:"dns_queries"`
	DNSStripped         uint64            `json:"dns_ech_stripped"`
	DNSAltSvc           uint64            `json:"dns_alt_svc_stripped"`
	DNSCacheHits        uint64            `json:"dns_cache_hits"`
	DNSStaticHits       uint64            `json:"dns_static_hits"`
	DNSCacheMiss        uint64            `json:"dns_cache_misses"`
	DNSCacheCoalesced   uint64            `json:"dns_cache_coalesced"`
	DNSCacheRate        float64           `json:"dns_cache_hit_rate"`
	DNSCacheOn          bool              `json:"dns_cache_enabled"`
	DNSCacheCount       int               `json:"dns_cache_entries"`
	DNSMode             string            `json:"dns_mode"`
	DNSListen           string            `json:"dns_listen"`
	DNSPrefilter        bool              `json:"dns_prefilter"`
	DNSAggressive       bool              `json:"dns_prefilter_aggressive"`
	DNSIndexNodes       int               `json:"dns_index_nodes"`
	DNSIndexBlock       int               `json:"dns_index_block"`
	DNSIndexAllow       int               `json:"dns_index_allow"`
	DNSIndexBuilt       bool              `json:"dns_index_built"`
	DoHBlocked          uint64            `json:"doh_blocked"`
	DoHIntercepts       uint64            `json:"doh_intercepts"`
	Latency             LatencyStatus     `json:"latency"`
	Traces              []Trace           `json:"traces"`
	CacheHits           uint64            `json:"cache_hits"`
	CacheMisses         uint64            `json:"cache_misses"`
	CacheSize           uint64            `json:"cache_size"`
	H3Conns             uint64            `json:"h3_conns"`
	H3Admitted          uint64            `json:"h3_admitted"`
	H3Requests          uint64            `json:"h3_requests"`
	H3RequestStarted    uint64            `json:"h3_request_started"`
	H3RequestsDone      uint64            `json:"h3_request_done"`
	H3Errors            uint64            `json:"h3_errors"`
	H3Passthrough       uint64            `json:"h3_passthrough"`
	H3HandshakeFail     uint64            `json:"h3_handshake_failed"`
	UpstreamH3Reqs      uint64            `json:"upstream_h3_requests"`
	UpstreamH3Errors    uint64            `json:"upstream_h3_errors"`
	UpstreamH3Fall      uint64            `json:"upstream_h3_fallbacks"`
	UpstreamH3Skipped   uint64            `json:"upstream_h3_skipped"`
	UpstreamTLSFallback uint64            `json:"upstream_tls_fallback"`
	RouteCN             uint64            `json:"route_cn"`
	RouteProxy          uint64            `json:"route_proxy"`
	RouteCacheHits      uint64            `json:"route_cache_hits"`
	RouteLookupFails    uint64            `json:"route_lookup_fails"`
	UpstreamFbToProxy   uint64            `json:"upstream_fb_direct_to_proxy"`
	UpstreamFbToDirect  uint64            `json:"upstream_fb_proxy_to_direct"`
	UpstreamDirectFail  uint64            `json:"upstream_direct_fail"`
	UpstreamProxyFail   uint64            `json:"upstream_proxy_fail"`
	UpstreamProxyOK     uint64            `json:"upstream_proxy_ok"`
	UpstreamProxyReady  bool              `json:"upstream_proxy_ready"`
	CertSniffHits       uint64            `json:"cert_sniff_hits"`
	CertSniffMisses     uint64            `json:"cert_sniff_misses"`
	CertSniffFails      uint64            `json:"cert_sniff_fails"`
	WatchdogEvents      uint64            `json:"watchdog_events"`
	WatchdogActive      []string          `json:"watchdog_active,omitempty"`
	UpstreamMITMEvents  uint64            `json:"upstream_mitm_events"`
	UpstreamMITMHosts   []string          `json:"upstream_mitm_hosts,omitempty"`
	WebSocketTunnels    uint64            `json:"websocket_tunnels"`
	WebSocketFails      uint64            `json:"websocket_fails"`
	ALNPPassthrough     uint64            `json:"alpn_passthrough"`
	H3LastSNI           string            `json:"h3_last_sni,omitempty"`
	H3LastReason        string            `json:"h3_last_reason,omitempty"`
	H3LastReqHost       string            `json:"h3_last_request_host,omitempty"`
	H3LastReqReason     string            `json:"h3_last_request_reason,omitempty"`
	H3LastReqAt         string            `json:"h3_last_request_at,omitempty"`
	H3BadHosts          int               `json:"h3_bad_hosts,omitempty"`
	Allow               uint64            `json:"allow"`
	AllowSamples        uint64            `json:"allow_samples"`
	AllowRecent         []AllowHit        `json:"allow_recent,omitempty"`
	WatchEnabled        bool              `json:"watch_enabled"`
	WatchRules          int               `json:"watch_rules"`
	WatchRuleErrors     int               `json:"watch_rule_errors"`
	WatchHits           uint64            `json:"watch_hits"`
	WatchLast           string            `json:"watch_last,omitempty"`
	WatchRecent         []WatchHit        `json:"watch_recent,omitempty"`
	// Edge 标明当前写这份状态的是哪个网络边缘。Go 边缘即使 engine_mode=rust
	// 也仍然是 TLS/HTTP 的生产入口，LuCI 不能再用“Rust 主”去推断边缘归属。
	Edge               string             `json:"edge"`
	Instance           int                `json:"instance"`
	Instances          int                `json:"instances"`
	ABInstances        []ABInstance       `json:"ab_instances,omitempty"`
	ABNewSlot          string             `json:"ab_new_slot,omitempty"`
	ABRollback         string             `json:"ab_rollback,omitempty"`
	EngineMode         string             `json:"engine_mode"`
	GoEngine           *goActionReply     `json:"go_engine,omitempty"`
	RustShadow         *shadowStatus      `json:"rust_shadow,omitempty"`
	RustEngine         *rustengine.Status `json:"rust_engine,omitempty"`
	DFIEnabled         bool               `json:"dfi_enabled"`
	DFIMode            string             `json:"dfi_mode"`
	DFIBlockHits       uint64             `json:"dfi_block_hits"`
	DFIBlockCount      int                `json:"dfi_block_entries"`
	DFIBlockReady      bool               `json:"dfi_block_ready"`
	DFIBlockStalled    bool               `json:"dfi_block_stalled"`
	DFIStallSec        int                `json:"dfi_stall_sec"`
	DFICandidateHits   uint64             `json:"dfi_candidate_hits"`
	DFICandidateCount  int                `json:"dfi_candidate_entries"`
	URLModelEnabled    bool               `json:"url_model_enabled"`
	URLModelMode       string             `json:"url_model_mode"`
	URLModelEntries    int                `json:"url_model_entries"`
	URLModelReady      bool               `json:"url_model_ready"`
	URLModelHits       uint64             `json:"url_model_hits"`
	URLModelWouldBlock uint64             `json:"url_model_would_block"`
	URLModelLoadedAt   time.Time          `json:"url_model_loaded_at,omitempty"`
	DFI                *dfi.Status        `json:"dfi,omitempty"`

	RuleSource               string                  `json:"rule_source"`
	EngineBin                string                  `json:"engine_bin"`
	EngineRulesDir           string                  `json:"engine_rules_dir"`
	EngineTimeoutMS          int                     `json:"engine_timeout_ms"`
	RustPrimary              bool                    `json:"rust_primary"`
	RustPrimaryTimeoutMS     int                     `json:"rust_primary_timeout_ms"`
	RustMatchOK              uint64                  `json:"rust_match_ok"`
	RustMatchFB              uint64                  `json:"rust_match_fallback"`
	RustMatchQuick           uint64                  `json:"rust_match_quick"`
	RustCacheHits            uint64                  `json:"rust_cache_hits"`
	RustCacheMisses          uint64                  `json:"rust_cache_misses"`
	RustCacheEntries         uint64                  `json:"rust_cache_entries"`
	RustFallbackCand         uint64                  `json:"rust_fallback_candidates"`
	RustRegexCompiled        uint64                  `json:"rust_regex_compiled"`
	RustQueueDepth           uint64                  `json:"rust_queue_depth"`
	RustCacheBaseHits        uint64                  `json:"rust_cache_base_hits"`
	RustCacheEvictions       uint64                  `json:"rust_cache_evictions"`
	RustCacheHitAvgNS        uint64                  `json:"rust_cache_hit_avg_ns"`
	RustMatchOps             uint64                  `json:"rust_match_ops"`
	RustMatchAvgNS           uint64                  `json:"rust_match_avg_ns"`
	RustMatchP50NS           uint64                  `json:"rust_match_p50_ns"`
	RustMatchP95NS           uint64                  `json:"rust_match_p95_ns"`
	RustMatchP99NS           uint64                  `json:"rust_match_p99_ns"`
	RustCandidatesTotal      uint64                  `json:"rust_candidates_total"`
	RustRulesEvaluated       uint64                  `json:"rust_rules_evaluated"`
	RustFallbackUnindexed    uint64                  `json:"rust_fallback_unindexed"`
	RustCSSOK                uint64                  `json:"rust_css_ok"`
	RustCSSFB                uint64                  `json:"rust_css_fallback"`
	RustSemOK                uint64                  `json:"rust_semantic_ok"`
	RustSemFB                uint64                  `json:"rust_semantic_fallback"`
	RustErrors               uint64                  `json:"rust_errors"`
	RustCircuitOpen          bool                    `json:"rust_circuit_open"`
	SemanticEnabled          bool                    `json:"semantic_enabled"`
	SemanticMode             string                  `json:"semantic_mode"`
	SemanticLevel            string                  `json:"semantic_level"`
	SemanticThreshold        float64                 `json:"semantic_threshold"`
	SemanticSites            string                  `json:"semantic_sites"`
	SemanticSiteCount        int                     `json:"semantic_site_count"`
	SemanticAll              bool                    `json:"semantic_all"`
	SemanticExcludeSites     string                  `json:"semantic_exclude_sites,omitempty"`
	SemanticExcludePaths     string                  `json:"semantic_exclude_paths,omitempty"`
	SemanticHTMLExcludePaths string                  `json:"semantic_html_exclude_paths,omitempty"`
	SemanticMaxKB            int                     `json:"semantic_max_kb"`
	SemanticCustom           int                     `json:"semantic_custom"`
	SemanticModel            string                  `json:"semantic_model"`
	SemanticHTML             bool                    `json:"semantic_html"`
	SemanticAction           string                  `json:"semantic_action"`
	SemanticCollapse         bool                    `json:"semantic_collapse"`
	HLSFilter                bool                    `json:"hls_filter"`
	HLSSkipLive              bool                    `json:"hls_skip_live"`
	AdStub                   string                  `json:"ad_stub"`
	AdSkip                   bool                    `json:"ad_skip"`
	AdSkipInject             uint64                  `json:"ad_skip_inject"`
	AdStubMedia              uint64                  `json:"ad_stub_media"`
	HLSManifests             uint64                  `json:"hls_manifests"`
	HLSSeen                  uint64                  `json:"hls_seen"`
	HLSNoRule                uint64                  `json:"hls_no_rule"`
	HLSLiveSkipped           uint64                  `json:"hls_live_skipped"`
	HLSSegmentsRemoved       uint64                  `json:"hls_segments_removed"`
	HLSDashNodesRemoved      uint64                  `json:"hls_dash_nodes_removed"`
	HLSDashSkipped           uint64                  `json:"hls_dash_skipped"`
	MediaPreflight           bool                    `json:"media_preflight"`
	MediaPreflightRuns       uint64                  `json:"media_preflight_runs"`
	MediaPreflightAd         uint64                  `json:"media_preflight_ad"`
	MediaPreflightSuspect    uint64                  `json:"media_preflight_suspect"`
	MediaPreflightSkipped    uint64                  `json:"media_preflight_skipped"`
	MediaPreflightHint       uint64                  `json:"media_preflight_hint"`
	MediaPreflightSkipWhy    map[string]uint64       `json:"media_preflight_skip_reasons,omitempty"`
	ClientAbortClasses       map[string]uint64       `json:"client_abort_classes,omitempty"`
	MediaHeaderBlocks        uint64                  `json:"media_header_blocks"`
	YARAEnabled              bool                    `json:"yara_enabled"`
	YARAMode                 string                  `json:"yara_mode"`
	YARAScans                uint64                  `json:"yara_scans"`
	YARAHits                 uint64                  `json:"yara_hits"`
	YARABlocks               uint64                  `json:"yara_blocks"`
	YARATimeouts             uint64                  `json:"yara_timeouts"`
	YARASkipped              uint64                  `json:"yara_skipped"`
	YARACacheHits            uint64                  `json:"yara_cache_hits"`
	YARACacheMisses          uint64                  `json:"yara_cache_misses"`
	YARAMaxKB                int                     `json:"yara_max_kb"`
	BodyBudgetMS             int                     `json:"body_budget_ms"`
	HTMLEnabled              bool                    `json:"html_clean_enabled"`
	HTMLSidecarAbsent        bool                    `json:"html_sidecar_absent"`
	HTMLCleanRunning         bool                    `json:"html_clean_running"`
	HTMLCleanPID             int                     `json:"html_clean_pid"`
	HTMLShadow               bool                    `json:"html_clean_shadow"`
	HTMLRustAttempt          uint64                  `json:"html_rust_attempt"`
	HTMLRustOK               uint64                  `json:"html_rust_ok"`
	HTMLRustFB               uint64                  `json:"html_rust_fallback"`
	HTMLRustShadow           uint64                  `json:"html_rust_shadow"`
	HTMLRustRemoved          uint64                  `json:"html_rust_removed"`
	HTMLRustHide             uint64                  `json:"html_rust_hide"`
	HTMLRustHideCSS          uint64                  `json:"html_rust_hide_css"`
	HTMLRustSkip             uint64                  `json:"html_rust_skipped"`
	HTMLRulesPages           uint64                  `json:"html_rules_pages"`
	HTMLRulesRemoved         uint64                  `json:"html_rules_removed"`
	HTMLRulesSeen            uint64                  `json:"html_rules_seen"`
	HTMLRulesSkipHydration   uint64                  `json:"html_rules_skip_hydration"`
	HTMLRulesSkipEncoding    uint64                  `json:"html_rules_skip_encoding"`
	HTMLRulesSkipEmpty       uint64                  `json:"html_rules_skip_empty"`
	HTMLRulesSkipOverwide    uint64                  `json:"html_rules_skip_overwide"`
	HTMLCleanCandidates      uint64                  `json:"html_clean_candidates"`
	HTMLRustGeneric          uint64                  `json:"html_rust_generic"`
	HTMLRulesRollback        uint64                  `json:"html_rules_overwide_rollback"`
	HTMLRulesRollbackTop     map[string]string       `json:"html_rules_overwide_top,omitempty"`
	HTMLRustCircuit          bool                    `json:"html_rust_circuit_open"`
	EngineHealth             []orchestrator.Health   `json:"engine_health"`
	EngineEvidence           uint64                  `json:"engine_evidence"`
	EngineEvidenceBy         map[string]uint64       `json:"engine_evidence_by_engine,omitempty"`
	EngineEvidenceRecent     []orchestrator.Evidence `json:"engine_evidence_recent,omitempty"`
	PolicyStore              *enginepolicy.Snapshot  `json:"policy_store,omitempty"`
	Traffic                  *trafficpkg.Snapshot    `json:"traffic,omitempty"`
	Cross                    crosspkg.Stats          `json:"cross"`
	GoMem                    *goMemStats             `json:"go_mem,omitempty"`
}

// Counters 导出当前内存计数，供按日统计同步。
func (s *Server) Counters() stats.Counters {
	dnsBlocked := s.dnsBlockCount()
	return stats.Counters{
		Block:         s.stats.Block.Load() + dnsBlocked,
		SNIBlock:      s.stats.SNIBlock.Load(),
		BlockedURLs:   s.stats.BlockedURLs.Load() + dnsBlocked,
		TotalURLs:     s.stats.TotalURLs.Load(),
		DNSBlock:      dnsBlocked,
		Rewrites:      s.stats.Rewrites.Load(),
		CSSPages:      s.stats.CSSPages.Load(),
		CSSRules:      s.stats.CSSRules.Load(),
		SemPages:      s.stats.SemPages.Load(),
		SemDropped:    s.stats.SemDropped.Load(),
		SemJSON:       s.stats.SemJSON.Load(),
		SemCandidates: s.stats.SemCandidates.Load(),
		SemShadow:     s.stats.SemShadow.Load(),
		SemSkipped:    s.stats.SemSkipped.Load(),
		SemPrescreen:  s.stats.SemPrescreen.Load(),
		SemStrong:     s.stats.SemStrong.Load(),
	}
}

// FlushStats 把增量写进按日统计并落盘；由 main 的定时器与退出流程调用。
func (s *Server) FlushStats() error {
	if s.store == nil {
		return nil
	}
	return s.store.Sync(s.Counters())
}

// htmlCleanerProcess 通过 /proc/*/cmdline 的 argv0 确认 Rust HTML sidecar 是否真的在运行。
// 只看配置或 socket 会把“崩溃后残留的 socket”误报成就绪，概览页需要真实 PID。
// 不能用 /proc/<pid>/comm 直接比对：内核 TASK_COMM_LEN 是 16 字节，
// “netsanitizer-html”（17 字符）读出来会被截成 "netsanitizer-ht"，
// 改名后这里恒为 false，概览就把正在跑的侧车显示成“内联运行 · 无独立进程 · PID 0”。
func htmlCleanerProcess() (int, bool) {
	matches, err := filepath.Glob("/proc/[0-9]*/cmdline")
	if err != nil {
		return 0, false
	}
	for _, path := range matches {
		b, err := os.ReadFile(path)
		if err != nil || len(b) == 0 {
			continue
		}
		argv0, _, _ := strings.Cut(string(b), "\x00")
		if filepath.Base(argv0) != "netsanitizer-html" {
			continue
		}
		pidStr := strings.TrimPrefix(filepath.Dir(path), "/proc/")
		pid, err := strconv.Atoi(pidStr)
		if err == nil && pid > 0 {
			return pid, true
		}
	}
	return 0, false
}

// engineHealthWithHTML 返回编排器快照，并保证“html”引擎一定有一行。
// netsanitizer-html 侧车下线后，DOM 净化实际由规则引擎（HTMLFilter/DOMClean）承担，
// 所以这一行要看 dom_clean/html_clean_css，样本看 html_rules_seen。
// 以前这里写的是 RustHTMLClean && rhtml != nil 与 html_rust_attempt，
// 侧车不存在时必然 enabled=false、samples=0，概览上就显示“净化引擎失效”。
func (s *Server) engineHealthWithHTML() []orchestrator.Health {
	snap := s.orch.Snapshot()
	for _, h := range snap {
		if h.Name == string(orchestrator.EngineHTML) {
			return snap
		}
	}
	return append(snap, orchestrator.Health{
		Name:        string(orchestrator.EngineHTML),
		Enabled:     s.cfg.DOMClean || s.cfg.HTMLCleanCSS,
		CircuitOpen: s.htmlCircuitUntil.Load() > time.Now().UnixNano(),
		Fails:       s.stats.HTMLRustFail.Load(),
		Skips:       s.stats.HTMLRustSkip.Load(),
		Samples:     int(s.stats.HTMLRulesSeen.Load()),
	})
}

func (s *Server) Status() Status {
	sum := sha256.Sum256(s.ca.CACert().Raw)
	dnsBlocked := s.dnsBlockCount()
	errClasses, topErrHosts := s.errorSnapshot(5)
	_, h2Active := s.h2FailureSnapshot()
	h3SNI, h3Reason := s.h3Last()
	h3ReqHost, h3ReqReason, h3ReqAt := s.h3LastReq()
	rs := s.rules.Load()
	dnsNodes, dnsBlock, dnsAllow, dnsBuilt := rs.DNSIndexStats()
	htmlPID, htmlRunning := htmlCleanerProcess()

	s.hitMu.Lock()
	recent := make([]Hit, len(s.recent))
	copy(recent, s.recent)
	// 最新的排前面
	for i, j := 0, len(recent)-1; i < j; i, j = i+1, j-1 {
		recent[i], recent[j] = recent[j], recent[i]
	}
	if len(recent) > 15 {
		recent = recent[:15]
	}
	// 内容层命中单独留环，避免被 SNI/URL 洪峰挤出“最近拦截”。
	content := append([]Hit(nil), s.contentRecent...)
	if len(content) > 0 {
		seen := map[string]bool{}
		merged := make([]Hit, 0, len(recent)+len(content))
		for _, h := range recent {
			key := h.Time + "|" + h.Host + "|" + h.Rule + "|" + h.Kind
			if seen[key] {
				continue
			}
			seen[key] = true
			merged = append(merged, h)
		}
		for _, h := range content {
			key := h.Time + "|" + h.Host + "|" + h.Rule + "|" + h.Kind
			if seen[key] {
				continue
			}
			seen[key] = true
			merged = append(merged, h)
		}
		sort.SliceStable(merged, func(i, j int) bool { return merged[i].TS > merged[j].TS })
		if len(merged) > 18 {
			merged = merged[:18]
		}
		recent = merged
	}
	topRules := topN(s.ruleCnt, 6)
	topHosts := topN(s.hostCnt, 6)
	s.hitMu.Unlock()

	s.semMu.Lock()
	semRecent := make([]SemanticHit, len(s.semRecent))
	copy(semRecent, s.semRecent)
	for i, j := 0, len(semRecent)-1; i < j; i, j = i+1, j-1 {
		semRecent[i], semRecent[j] = semRecent[j], semRecent[i]
	}
	if len(semRecent) > 15 {
		semRecent = semRecent[:15]
	}
	semTopScore, semTopHost, semTopPath := s.semTopScore, s.semTopHost, s.semTopPath
	s.semMu.Unlock()

	// 过宽回滚：单页删除超阈值时按来源回滚，这里把累计次数与最近站点带出去，
	// 让“净化 N 页但删除 0”能区分是没命中还是被过宽闸回滚。
	overwideN, overwideTop := uint64(0), map[string]string(nil)
	if rs := s.rules.Load(); rs != nil {
		overwideN, overwideTop = rs.OverwideRollbacks()
	}

	s.latentMu.Lock()
	latentRecent := append([]LatentHit(nil), s.latentRecent...)
	for i, j := 0, len(latentRecent)-1; i < j; i, j = i+1, j-1 {
		latentRecent[i], latentRecent[j] = latentRecent[j], latentRecent[i]
	}
	if len(latentRecent) > 12 {
		latentRecent = latentRecent[:12]
	}
	s.latentMu.Unlock()
	pageStats := s.page.Snapshot()

	s.allowMu.Lock()
	allowRecent := make([]AllowHit, len(s.allowRecent))
	copy(allowRecent, s.allowRecent)
	for i, j := 0, len(allowRecent)-1; i < j; i, j = i+1, j-1 {
		allowRecent[i], allowRecent[j] = allowRecent[j], allowRecent[i]
	}
	if len(allowRecent) > 15 {
		allowRecent = allowRecent[:15]
	}
	s.allowMu.Unlock()

	watchRules, watchErrs, watchRecent, watchLast := s.watchSnapshot()
	if len(watchRecent) > 15 {
		watchRecent = watchRecent[len(watchRecent)-15:]
	}
	for i, j := 0, len(watchRecent)-1; i < j; i, j = i+1, j-1 {
		watchRecent[i], watchRecent[j] = watchRecent[j], watchRecent[i]
	}

	var cacheHits, cacheMisses, cacheSize uint64
	if rs != nil {
		cacheHits, cacheMisses, cacheSize = rs.CacheStats()
	}
	traces := s.traceBox.snapshot()
	if len(traces) > 30 {
		traces = traces[:30]
	}
	lat := s.lat.snapshot()

	// 跨重启的“近 N 天”统计；store 为空时退回本次启动的内存值
	var win stats.Window
	days := 0
	if s.store != nil {
		days = s.store.Retain()
		win = s.store.Window(days)
		// 叠加尚未落盘的增量，让概览数字与实时计数一致
		p := s.store.Pending(s.Counters())
		win.Block += p.Block
		win.BlockedURLs += p.BlockedURLs
		win.TotalURLs += p.TotalURLs
		win.DNSBlock += p.DNSBlock
		win.Rewrites += p.Rewrites
		win.CSSPages += p.CSSPages
		win.CSSRules += p.CSSRules
		win.SemPages += p.SemPages
		win.SemDropped += p.SemDropped
		win.SemJSON += p.SemJSON
		win.SemCandidates += p.SemCandidates
		win.SemShadow += p.SemShadow
		win.SemSkipped += p.SemSkipped
		win.SemPrescreen += p.SemPrescreen
		win.SemStrong += p.SemStrong
	}

	sem := s.sem.Load()
	var semSites, semCustom int
	var semAll bool
	semMaxKB := 512
	if sem != nil {
		semSites, semCustom, semAll = sem.Stats()
		semMaxKB = sem.MaxBodyBytes() / 1024
	}
	ruleSource := "snapshot"
	if s.cfg.RuleSnapshot == "" {
		ruleSource = "dir"
	}
	var rustStatus *rustengine.Status
	var rustLive rustengine.Status
	if s.rust != nil {
		st := s.rust.Status()
		rustStatus = &st
		rustLive = st
	}

	var dfiStatus *dfi.Status
	if s.cfg.DFIEnabled && s.cfg.DFIStatusPath != "" {
		if b, err := os.ReadFile(s.cfg.DFIStatusPath); err == nil {
			var st dfi.Status
			if json.Unmarshal(b, &st) == nil {
				dfiStatus = &st
			}
		}
	}
	dfiBlockCount, dfiBlockReady, dfiMode := 0, false, s.cfg.DFIMode
	if s.dfiBlocks != nil {
		dfiBlockCount, dfiBlockReady, dfiMode, _ = s.dfiBlocks.stats()
	}
	dfiCandidateCount := 0
	if s.dfiCands != nil {
		dfiCandidateCount, _ = s.dfiCands.stats()
	}
	urlModelCount, urlModelReady, _, urlModelLoaded := s.urlModelStats()
	latentGateState, _, _, latentGateRate, latentGateReason, _ := s.latentGateSnapshot()

	// Go 动作 socket 由当前 Go 边缘进程自己提供；把它的实时状态并入
	// /tmp/netsanitizer-18080.status，LuCI 就不必再去读已停止的 Rust 边缘状态。
	var goEngine *goActionReply
	if s.goActionStarted.Load() > 0 && s.goActionSocket != "" {
		ge := s.goActionStatus("status")
		goEngine = &ge
	}
	// IPS 是独立 Rust 侧车；把它的封禁/命中计数并入 cross 快照，但不伪装成
	// 同请求信号，避免污染 URL/DFI 的交叉一致率。
	if s.cfg.IPSEnabled && s.cfg.IPSStatusPath != "" {
		ipsStart := time.Now()
		if b, err := os.ReadFile(s.cfg.IPSStatusPath); err == nil {
			var st struct {
				Bans        uint64   `json:"bans"`
				BlockedHits uint64   `json:"blocked_hits"`
				Triggers    uint64   `json:"triggers"`
				Banned      []string `json:"banned"`
			}
			if json.Unmarshal(b, &st) == nil {
				s.orch.Record(orchestrator.EngineIPS, orchestrator.OutcomeOK, time.Since(ipsStart), "")
				// IPS 封禁是裸 IP，候选库里用 scope=ip 记录，便于页面与
				// YARA/语义的 host 候区分开，也避免被当成可导出 host 规则。
				for _, ip := range st.Banned {
					s.observePolicy("ips", "ip", ip, "", "ips-feed", "confirmed", 90, 0.9, "conntrack-ban")
				}
				s.ipsMu.Lock()
				var banDelta, trigDelta uint64
				if !s.ipsBaselineSet {
					// 首次读取只建立基线。IPS 侧车是独立进程，重启本进程时
					// 它的 bans/triggers 可能已经累计了历史值；把这些历史值
					// 当成新证据会污染调度器统计。
					s.ipsBaselineSet = true
				} else {
					if st.Bans >= s.ipsLastBans {
						banDelta = st.Bans - s.ipsLastBans
					}
					if st.Triggers >= s.ipsLastTrig {
						trigDelta = st.Triggers - s.ipsLastTrig
					}
				}
				s.ipsLastBans, s.ipsLastTrig = st.Bans, st.Triggers
				s.ipsMu.Unlock()
				if banDelta > 0 || trigDelta > 0 {
					for i := uint64(0); i < banDelta && i < 8; i++ {
						s.orch.Observe(orchestrator.Evidence{Engine: orchestrator.EngineIPS, Stage: "network", Action: "ban", Confidence: 1, Reason: "ips:ban"})
					}
					for i := uint64(0); i < trigDelta && i < 8; i++ {
						s.orch.Observe(orchestrator.Evidence{Engine: orchestrator.EngineIPS, Stage: "network", Action: "trigger", Confidence: 0.8, Reason: "ips:trigger"})
					}
				}
				s.cross.SetIPS(st.Bans, st.BlockedHits, st.Triggers)
			} else {
				s.orch.Record(orchestrator.EngineIPS, orchestrator.OutcomeError, time.Since(ipsStart), "status parse")
			}
		}
	}
	crossStats := s.cross.Stats()
	if sh := s.shadow.status(); sh != nil {
		crossStats.ShadowDiffs = sh.MatchDiff + sh.CSSDiff + sh.RewDiff
	}
	wdEvents, wdActive, mitmHosts := s.watchdogSnapshot()
	var routeCN, routeProxy, routeCacheHits, routeLookupFails uint64
	var fbDirectProxy, fbProxyDirect, directFails, proxyFails, proxyOks uint64
	proxyReady := true
	if s.route != nil {
		routeCN = s.route.cnHits.Load()
		routeProxy = s.route.proxyHits.Load()
		routeCacheHits = s.route.cacheHits.Load()
		routeLookupFails = s.route.lookupFails.Load()
		fbDirectProxy = s.route.fbDirectToProxy.Load()
		fbProxyDirect = s.route.fbProxyToDirect.Load()
		directFails = s.route.directFails.Load()
		proxyFails = s.route.proxyFails.Load()
		proxyOks = s.route.proxyOks.Load()
		proxyReady = s.route.proxyAllowed(time.Now())
	}
	latentReady, latentVersion, latentDim, latentErr := false, "", 0, ""
	if s.lmodel != nil {
		s.lmodel.Refresh()
		latentReady = s.lmodel.Ready()
		latentVersion = s.lmodel.Version()
		latentDim = s.lmodel.Dim()
		latentErr = s.lmodel.Error()
	}
	evidenceBy, evidenceRecent := s.orch.EvidenceStats()
	var policySnap *enginepolicy.Snapshot
	if s.policy != nil {
		p := s.policy.Snapshot(40)
		policySnap = &p
	}
	var trafficSnap trafficpkg.Snapshot
	if s.traffic != nil {
		trafficSnap = s.traffic.Snapshot()
	}
	rulesRejected := 0
	var ruleRejectSamples []string
	if rs := s.rules.Load(); rs != nil {
		rulesRejected = rs.CountRejected()
		ruleRejectSamples = rs.RejectSamples()
	}
	var yaraCacheHits, yaraCacheMisses uint64
	if s.yara != nil {
		yaraCacheHits, yaraCacheMisses = s.yara.CacheStats()
	}

	return Status{
		Version:                  runtimeVersion(),
		BuildVersion:             s.buildVer,
		BuildCommit:              s.buildSHA,
		BuildTime:                s.buildTime,
		RulesetID:                s.rulesetID,
		RulesRejected:            rulesRejected,
		RuleRejectSamples:        ruleRejectSamples,
		StartedAt:                s.started,
		Uptime:                   time.Since(s.started).Round(time.Second).String(),
		Decrypt:                  s.stats.Decrypt.Load(),
		Passthrough:              s.stats.Passthrough.Load(),
		Block:                    s.stats.Block.Load() + dnsBlocked,
		SNIBlock:                 s.stats.SNIBlock.Load(),
		Errors:                   s.stats.Errors.Load(),
		ConnLimited:              s.stats.ConnLimited.Load(),
		ClientAborts:             s.stats.ClientAborts.Load(),
		Rewrites:                 s.stats.Rewrites.Load(),
		TLSFailures:              s.stats.TLSFailures.Load(),
		TotalURLs:                s.stats.TotalURLs.Load(),
		BlockedURLs:              s.stats.BlockedURLs.Load() + dnsBlocked,
		DNSBlock:                 dnsBlocked,
		DNSCanary:                s.stats.DNSCanary.Load(),
		ErrorClasses:             errClasses,
		TopErrorHosts:            topErrHosts,
		H2TrippedHosts:           h2Active,
		Recent:                   recent,
		TopRules:                 topRules,
		TopHosts:                 topHosts,
		CAFingerprint:            hex.EncodeToString(sum[:]),
		Rules:                    rs.Count(),
		CSSRules:                 rs.CountCSS(),
		CSSPages:                 s.stats.CSSPages.Load(),
		CSSInjected:              s.stats.CSSRules.Load(),
		NetRules:                 rs.CountNet(),
		Learned:                  len(s.pol.Learned()),
		SemPages:                 semPick(s.stats.SemPages.Load(), win.SemPages),
		SemDropped:               semPick(s.stats.SemDropped.Load(), win.SemDropped),
		StatsDays:                days,
		Window:                   win,
		DNSQueries:               s.dnsQueries(),
		DNSStripped:              s.dnsStripped(),
		DNSAltSvc:                s.dnsAltSvcStripped(),
		DNSCacheHits:             s.dnsCacheHits(),
		DNSStaticHits:            s.dnsStaticHits(),
		DNSCacheMiss:             s.dnsCacheMisses(),
		DNSCacheCoalesced:        s.dnsCacheCoalesced(),
		DNSCacheRate:             s.dnsCacheRate(),
		DNSCacheOn:               s.dns != nil && s.dns.CacheEnabled.Load(),
		DNSCacheCount:            s.dnsCacheEntries(),
		DNSMode:                  s.cfg.DNSMode,
		DNSListen:                s.cfg.DNSListen,
		DNSPrefilter:             s.cfg.DNSPrefilter,
		DNSAggressive:            s.cfg.DNSPrefilterAggressive,
		DNSIndexNodes:            dnsNodes,
		DNSIndexBlock:            dnsBlock,
		DNSIndexAllow:            dnsAllow,
		DNSIndexBuilt:            dnsBuilt,
		DoHBlocked:               s.dohBlocked(),
		DoHIntercepts:            s.dohHits.Load(),
		Latency:                  lat,
		Traces:                   traces,
		CacheHits:                cacheHits,
		CacheMisses:              cacheMisses,
		CacheSize:                cacheSize,
		H3Conns:                  s.stats.H3Conns.Load(),
		H3Admitted:               s.stats.H3Admitted.Load(),
		H3Requests:               s.stats.H3Requests.Load(),
		H3RequestStarted:         s.stats.H3RequestStarted.Load(),
		H3RequestsDone:           s.stats.H3RequestsDone.Load(),
		H3Errors:                 s.stats.H3Errors.Load(),
		H3Passthrough:            s.stats.H3Passthrough.Load(),
		H3HandshakeFail:          s.stats.H3HandshakeFail.Load(),
		UpstreamH3Reqs:           s.stats.UpstreamH3Requests.Load(),
		UpstreamH3Errors:         s.stats.UpstreamH3Errors.Load(),
		UpstreamH3Fall:           s.stats.UpstreamH3Fallbacks.Load(),
		UpstreamH3Skipped:        s.stats.UpstreamH3Skipped.Load(),
		UpstreamTLSFallback:      s.stats.UpstreamTLSFallbacks.Load(),
		RouteCN:                  routeCN,
		RouteProxy:               routeProxy,
		RouteCacheHits:           routeCacheHits,
		RouteLookupFails:         routeLookupFails,
		UpstreamFbToProxy:        fbDirectProxy,
		UpstreamFbToDirect:       fbProxyDirect,
		UpstreamDirectFail:       directFails,
		UpstreamProxyFail:        proxyFails,
		UpstreamProxyOK:          proxyOks,
		UpstreamProxyReady:       proxyReady,
		CertSniffHits:            s.stats.CertSniffHits.Load(),
		CertSniffMisses:          s.stats.CertSniffMisses.Load(),
		CertSniffFails:           s.stats.CertSniffFails.Load(),
		WatchdogEvents:           wdEvents,
		WatchdogActive:           wdActive,
		UpstreamMITMEvents:       s.mitmEvents.Load(),
		UpstreamMITMHosts:        mitmHosts,
		WebSocketTunnels:         s.stats.WebSocketTunnels.Load(),
		WebSocketFails:           s.stats.WebSocketFails.Load(),
		ALNPPassthrough:          s.stats.ALNPPassthrough.Load(),
		H3LastSNI:                h3SNI,
		H3LastReason:             h3Reason,
		H3LastReqHost:            h3ReqHost,
		H3LastReqReason:          h3ReqReason,
		H3LastReqAt:              h3ReqAt,
		H3BadHosts:               s.h3BadHostCount(),
		Allow:                    s.stats.Allow.Load(),
		AllowSamples:             s.stats.AllowSamples.Load(),
		AllowRecent:              allowRecent,
		WatchEnabled:             s.watch != nil,
		WatchRules:               watchRules,
		WatchRuleErrors:          watchErrs,
		WatchHits:                s.watchHits.Load(),
		WatchLast:                watchLast,
		WatchRecent:              watchRecent,
		Edge:                     "go",
		Instance:                 s.cfg.EngineInstance,
		Instances:                s.cfg.Instances,
		EngineMode:               s.cfg.EngineMode,
		GoEngine:                 goEngine,
		RustShadow:               s.shadow.status(),
		RustEngine:               rustStatus,
		DFIEnabled:               s.cfg.DFIEnabled,
		DFIMode:                  dfiMode,
		DFIBlockHits:             s.dfiHits.Load(),
		DFIBlockCount:            dfiBlockCount,
		DFIBlockReady:            dfiBlockReady,
		DFIBlockStalled:          s.dfiStalled.Load(),
		DFIStallSec:              s.dfiStallSeconds(),
		DFICandidateHits:         s.dfiCandHits.Load(),
		DFICandidateCount:        dfiCandidateCount,
		URLModelEnabled:          s.cfg.URLModelEnabled,
		URLModelMode:             s.cfg.URLModelMode,
		URLModelEntries:          urlModelCount,
		URLModelReady:            urlModelReady,
		URLModelHits:             s.urlModelHits.Load(),
		URLModelWouldBlock:       s.urlModelWould.Load(),
		URLModelLoadedAt:         urlModelLoaded,
		DFI:                      dfiStatus,
		RuleSource:               ruleSource,
		EngineBin:                s.cfg.EngineBin,
		EngineRulesDir:           s.cfg.EngineRulesDir,
		EngineTimeoutMS:          s.cfg.EngineTimeoutMS,
		RustPrimary:              s.rustMode(),
		RustPrimaryTimeoutMS:     s.cfg.EnginePrimaryTimeoutMS,
		RustMatchOK:              s.rustMatchOK.Load(),
		RustMatchFB:              s.rustMatchFB.Load(),
		RustMatchQuick:           s.quickBlocks.Load(),
		RustCacheHits:            rustLive.CacheHits,
		RustCacheMisses:          rustLive.CacheMisses,
		RustCacheEntries:         rustLive.CacheEntries,
		RustFallbackCand:         rustLive.FallbackCand,
		RustRegexCompiled:        rustLive.RegexCompiled,
		RustQueueDepth:           rustLive.QueueDepth,
		RustCacheBaseHits:        rustLive.CacheBaseHits,
		RustCacheEvictions:       rustLive.CacheEvictions,
		RustCacheHitAvgNS:        rustLive.CacheHitAvgNS,
		RustMatchOps:             rustLive.MatchOps,
		RustMatchAvgNS:           rustLive.MatchAvgNS,
		RustMatchP50NS:           rustLive.MatchP50NS,
		RustMatchP95NS:           rustLive.MatchP95NS,
		RustMatchP99NS:           rustLive.MatchP99NS,
		RustCandidatesTotal:      rustLive.CandidatesTotal,
		RustRulesEvaluated:       rustLive.RulesEvaluated,
		RustFallbackUnindexed:    rustLive.FallbackUnindexed,
		RustCSSOK:                s.rustCSSOK.Load(),
		RustCSSFB:                s.rustCSSFB.Load(),
		RustSemOK:                s.rustSemOK.Load(),
		RustSemFB:                s.rustSemFB.Load(),
		RustErrors:               s.rustErrors.Load(),
		RustCircuitOpen:          s.rustCircuitUntil.Load() > time.Now().UnixNano(),
		SemanticEnabled:          sem != nil,
		SemanticMode:             semMode(sem),
		SemanticLevel:            semLevel(sem),
		SemanticThreshold:        semThreshold(sem),
		SemanticSites:            s.cfg.SemanticSites,
		SemanticSiteCount:        semSites,
		SemanticAll:              semAll,
		SemanticExcludeSites:     s.cfg.SemanticExcludeSites,
		SemanticExcludePaths:     s.cfg.SemanticExcludePaths,
		SemanticHTMLExcludePaths: s.cfg.SemanticHTMLExcludePaths,
		SemanticMaxKB:            semMaxKB,
		SemanticCustom:           semCustom,
		SemanticModel:            s.cfg.SemanticModel,
		SemanticHTML:             s.cfg.SemanticHTML,
		SemanticAction:           semAction(sem),
		SemanticCollapse:         semCollapse(sem),
		// 语义计数取“本次启动内存值”和“跨重启累计（win）”的较大值：
		// Rust 侧执行的语义删除只进 win 的日账，内存计数器拿不到，
		// 直接用内存值会让概览在重启后一直显示 0（看起来引擎没动作）。
		SemJSON:        semPick(s.stats.SemJSON.Load(), win.SemJSON),
		SemScanned:     s.stats.SemScanned.Load(),
		SemTopScore:    semTopScore,
		SemTopHost:     semTopHost,
		SemTopPath:     semTopPath,
		SemCandidates:  semPick(s.stats.SemCandidates.Load(), win.SemCandidates),
		SemShadow:      semPick(s.stats.SemShadow.Load(), win.SemShadow),
		SemSkipped:     semPick(s.stats.SemSkipped.Load(), win.SemSkipped),
		SemPrescreen:   semPick(s.stats.SemPrescreen.Load(), win.SemPrescreen),
		SemSkipDecode:  s.stats.SemSkipDecode.Load(),
		SemSkipOther:   s.stats.SemSkipOther.Load(),
		SemStrong:      semPick(s.stats.SemStrong.Load(), win.SemStrong),
		SemHTMLPages:   s.stats.SemHTMLPages.Load(),
		SemHTMLSeen:    s.stats.SemHTMLSeen.Load(),
		SemHTMLDropped: s.stats.SemHTMLDropped.Load(),
		SemBlockPages:  s.stats.SemBlockPages.Load(),
		SemBlockAbove:  s.stats.SemBlockAbove.Load(),
		SemBlockCands:  s.stats.SemBlockCands.Load(),
		SemBlockBytes:  s.stats.SemBlockBytes.Load() / 1024,
		SemBlockMax:    math.Float64frombits(s.stats.SemBlockMax.Load()),
		SemHoldout:     s.semEval.Load(),
		SemRecent:      semRecent,
		PageGuard:      pageStats, LatentEnabled: s.cfg.LatentEnabled,
		LatentMode:             normalizeLatentMode(s.cfg.LatentMode),
		LatentModel:            s.cfg.LatentModel,
		LatentThreshold:        s.cfg.LatentThreshold,
		LatentModelReady:       latentReady,
		LatentModelVersion:     latentVersion,
		LatentModelDim:         latentDim,
		LatentModelError:       latentErr,
		LatentGateState:        latentGateState,
		LatentGateReason:       latentGateReason,
		LatentGateRate:         latentGateRate,
		LatentPages:            s.stats.LatentPages.Load(),
		LatentCandidates:       s.stats.LatentCandidates.Load(),
		LatentDiffs:            s.stats.LatentDiffs.Load(),
		LatentDropped:          s.stats.LatentDropped.Load(),
		LatentRecent:           latentRecent,
		HLSFilter:              s.cfg.HLSFilter,
		HLSSkipLive:            s.cfg.HLSSkipLive,
		AdStub:                 s.cfg.IqiyiAdMode,
		AdSkip:                 s.cfg.IqiyiAdSkip,
		AdSkipInject:           s.stats.AdSkipInject.Load(),
		AdStubMedia:            s.stats.AdStubMedia.Load(),
		HLSManifests:           s.stats.HLSManifests.Load(),
		HLSSeen:                s.stats.HLSSeen.Load(),
		HLSNoRule:              s.stats.HLSNoRule.Load(),
		HLSLiveSkipped:         s.stats.HLSLiveSkipped.Load(),
		HLSSegmentsRemoved:     s.stats.HLSSegments.Load(),
		HLSDashNodesRemoved:    s.stats.HLSDashNodes.Load(),
		HLSDashSkipped:         s.stats.HLSDashSkipped.Load(),
		MediaPreflight:         s.cfg.MediaPreflight,
		MediaPreflightRuns:     s.stats.MediaPreflightRuns.Load(),
		MediaPreflightAd:       s.stats.MediaPreflightAd.Load(),
		MediaPreflightSuspect:  s.stats.MediaPreflightSuspect.Load(),
		MediaPreflightSkipped:  s.stats.MediaPreflightSkipped.Load(),
		MediaPreflightHint:     s.stats.MediaPreflightHint.Load(),
		MediaPreflightSkipWhy:  s.stats.preflightSkipSnapshot(),
		ClientAbortClasses:     s.stats.abortSnapshot(),
		MediaHeaderBlocks:      s.stats.MediaHeaderBlocks.Load(),
		YARAEnabled:            s.cfg.YARAEnabled,
		YARAMode:               s.cfg.YARAMode,
		YARAScans:              s.stats.YARAScans.Load(),
		YARAHits:               s.stats.YARAHits.Load(),
		YARABlocks:             s.stats.YARABlocks.Load(),
		YARATimeouts:           s.stats.YARATimeouts.Load(),
		YARASkipped:            s.stats.YARASkipped.Load(),
		YARACacheHits:          yaraCacheHits,
		YARACacheMisses:        yaraCacheMisses,
		YARAMaxKB:              s.cfg.YARAMaxKB,
		BodyBudgetMS:           int(s.orch.BodyBudget() / time.Millisecond),
		HTMLEnabled:            s.cfg.RustHTMLClean,
		HTMLSidecarAbsent:      s.cfg.RustHTMLClean && s.rhtml == nil,
		HTMLCleanRunning:       htmlRunning,
		HTMLCleanPID:           htmlPID,
		HTMLShadow:             s.cfg.HTMLCleanShadow,
		HTMLRustAttempt:        s.stats.HTMLRustAttempt.Load(),
		HTMLRustOK:             s.stats.HTMLRustOK.Load(),
		HTMLRustFB:             s.stats.HTMLRustFB.Load(),
		HTMLRustShadow:         s.stats.HTMLRustShadow.Load(),
		HTMLRustRemoved:        s.stats.HTMLRustRemoved.Load(),
		HTMLRustHide:           s.stats.HTMLRustHide.Load(),
		HTMLRustHideCSS:        s.stats.HTMLRustHideCSS.Load(),
		HTMLRustSkip:           s.stats.HTMLRustSkip.Load(),
		HTMLRustCircuit:        s.htmlCircuitUntil.Load() > time.Now().UnixNano(),
		HTMLRulesPages:         s.stats.HTMLRulesPages.Load(),
		HTMLRulesRemoved:       s.stats.HTMLRulesRemoved.Load(),
		HTMLRulesSeen:          s.stats.HTMLRulesSeen.Load(),
		HTMLRulesSkipHydration: s.stats.HTMLRulesSkipHydration.Load(),
		HTMLRulesSkipEncoding:  s.stats.HTMLRulesSkipEncoding.Load(),
		HTMLRulesSkipEmpty:     s.stats.HTMLRulesSkipEmpty.Load(),
		HTMLRulesSkipOverwide:  s.stats.HTMLRulesSkipOverwide.Load(),
		HTMLCleanCandidates:    s.stats.HTMLCleanCandidates.Load(),
		HTMLRustGeneric:        s.stats.HTMLRustGeneric.Load(),
		HTMLRulesRollback:      overwideN,
		HTMLRulesRollbackTop:   overwideTop,
		EngineHealth:           s.engineHealthWithHTML(),
		EngineEvidence:         s.orch.EvidenceCount(),
		EngineEvidenceBy:       evidenceBy,
		EngineEvidenceRecent:   evidenceRecent,
		PolicyStore:            policySnap,
		Traffic:                &trafficSnap,
		Cross:                  crossStats,
		GoMem:                  readGoMem(),
	}
}

// semPick 取内存计数与跨重启累计的较大值。两者都是单调累计口径，
// 取大值既不会重复累加（不是相加），又能让 Rust 侧执行、只记在日账里的
// 语义动作在概览上如实显示。
func semPick(mem, win uint64) uint64 {
	if win > mem {
		return win
	}
	return mem
}

func semMode(e *semantic.Engine) string {
	if e == nil {
		return ""
	}
	return e.ScoreMode()
}

func semLevel(e *semantic.Engine) string {
	if e == nil {
		return ""
	}
	return e.ScoreLevel()
}

func semThreshold(e *semantic.Engine) float64 {
	if e == nil {
		return 0
	}
	return e.ScoreThreshold()
}

func semAction(e *semantic.Engine) string {
	if e == nil {
		return ""
	}
	return e.PruneAction()
}

func semCollapse(e *semantic.Engine) bool {
	if e == nil {
		return false
	}
	return e.Collapse()
}

func (s *Server) dnsCacheHits() uint64 {
	if s.dns == nil {
		return 0
	}
	return s.dns.CacheHits.Load()
}

// dnsStaticHits 统计设置页 hosts 列表直接应答的次数。
func (s *Server) dnsStaticHits() uint64 {
	if s.dns == nil {
		return 0
	}
	return s.dns.StaticHits.Load()
}

// dnsBlockCount 统计 DNS 前置阻断总数（纯域名规则 + DoH 端点）。
// DNS 阻断发生在 TLS 之前，之前不进入顶层 Block；这里统一并入概览的阻断口径。
func (s *Server) dnsBlockCount() uint64 {
	if s.dns == nil {
		return 0
	}
	return s.dns.DomainBlocked.Load() + s.dns.DoHBlocked.Load()
}

func (s *Server) dnsCacheMisses() uint64 {
	if s.dns == nil {
		return 0
	}
	return s.dns.CacheMisses.Load()
}

func (s *Server) dnsCacheCoalesced() uint64 {
	if s.dns == nil {
		return 0
	}
	return s.dns.CacheCoalesced.Load()
}

func (s *Server) dnsCacheEntries() int {
	if s.dns == nil {
		return 0
	}
	return int(s.dns.CacheEntries.Load())
}

func (s *Server) dnsCacheRate() float64 {
	hits, misses := s.dnsCacheHits(), s.dnsCacheMisses()
	if hits+misses == 0 {
		return 0
	}
	return float64(hits) / float64(hits+misses) * 100
}

func (s *Server) dnsQueries() uint64 {
	if s.dns == nil {
		return 0
	}
	return s.dns.Queries.Load()
}

func (s *Server) dnsStripped() uint64 {
	if s.dns == nil {
		return 0
	}
	return s.dns.Stripped.Load()
}

func (s *Server) dnsAltSvcStripped() uint64 {
	if s.dns == nil {
		return 0
	}
	return s.dns.AltSvcStripped.Load()
}

func (s *Server) dohBlocked() uint64 {
	if s.dns == nil {
		return 0
	}
	return s.dns.DoHBlocked.Load()
}

// WriteStatus 原子写出状态文件，供 LuCI 读取。
func (s *Server) WriteStatus(path string) error {
	return WriteStatusValue(path, s.Status())
}

// WriteStatusValue 把给定的状态（可能是合并多实例后的结果）原子写盘。
func WriteStatusValue(path string, st Status) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// applyQueryFilter 按 $removeparam 删除查询参数，保留原始顺序与编码，避免破坏签名 URL。
// 支持 name、~name（反向：只保留列出的参数）和 /regex/。
// applyURLTransform 用 $urltransform 正则改写完整 URL；只接受同主机的 http(s) 结果，
// 避免规则把请求引到别的域名变成开放代理。
func applyURLTransform(u *url.URL, rp *rules.Replace, host string) {
	re := rp.Regexp()
	if re == nil {
		return
	}
	next := re.ReplaceAllString(u.String(), rp.Repl)
	nu, err := url.Parse(next)
	if err != nil || (nu.Scheme != "http" && nu.Scheme != "https") {
		return
	}
	if !strings.EqualFold(nu.Hostname(), host) {
		return
	}
	*u = *nu
	if u.Path == "" {
		u.Path = "/"
	}
}

func filterSetCookie(h http.Header, names []string) {
	vals := h.Values("Set-Cookie")
	if len(vals) == 0 {
		return
	}
	if len(names) == 0 {
		h.Del("Set-Cookie")
		return
	}
	keep := make([]string, 0, len(vals))
	for _, v := range vals {
		cname := strings.TrimSpace(strings.SplitN(v, "=", 2)[0])
		drop := false
		for _, n := range names {
			if strings.EqualFold(cname, strings.TrimSpace(n)) {
				drop = true
				break
			}
		}
		if !drop {
			keep = append(keep, v)
		}
	}
	h.Del("Set-Cookie")
	for _, v := range keep {
		h.Add("Set-Cookie", v)
	}
}

func applyQueryFilter(u *url.URL, specs []string) {
	if u.RawQuery == "" {
		return
	}
	inverse := false
	all := false
	var names []string
	var regexes []*regexp.Regexp
	for _, s := range specs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if s == "*" {
			all = true
			continue
		}
		if strings.HasPrefix(s, "~") {
			inverse = true
			names = append(names, strings.TrimSpace(s[1:]))
			continue
		}
		if len(s) > 2 && s[0] == '/' && s[len(s)-1] == '/' {
			if re, err := regexp.Compile("(?i)" + s[1:len(s)-1]); err == nil {
				regexes = append(regexes, re)
			}
			continue
		}
		names = append(names, s)
	}
	parts := strings.Split(u.RawQuery, "&")
	out := parts[:0]
	for _, p := range parts {
		k := p
		if i := strings.IndexByte(p, '='); i >= 0 {
			k = p[:i]
		}
		k, _ = url.QueryUnescape(k)
		hit := all
		if inverse {
			hit = false
		}
		for _, n := range names {
			if k == n {
				hit = true
				break
			}
		}
		for _, re := range regexes {
			if re.MatchString(k) {
				hit = true
				break
			}
		}
		if inverse {
			hit = !hit
		}
		if !hit {
			out = append(out, p)
		}
	}
	u.RawQuery = strings.Join(out, "&")
}

// filterCookieHeader 按 $cookie 删除请求 Cookie；~name 表示只保留列出的 cookie，
// /regex/ 按 cookie 名匹配，"*" 删除全部。
func filterCookieHeader(h http.Header, specs []string) {
	raw := h.Get("Cookie")
	if raw == "" {
		return
	}
	inverse := false
	all := false
	names := map[string]bool{}
	var regexes []*regexp.Regexp
	for _, s := range specs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if s == "*" {
			all = true
			continue
		}
		if strings.HasPrefix(s, "~") {
			inverse = true
			s = strings.TrimSpace(s[1:])
		}
		if len(s) > 2 && s[0] == '/' && s[len(s)-1] == '/' {
			if re, err := regexp.Compile("(?i)" + s[1:len(s)-1]); err == nil {
				regexes = append(regexes, re)
			}
			continue
		}
		names[s] = true
	}
	var keep []string
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k := part
		if i := strings.IndexByte(part, '='); i >= 0 {
			k = part[:i]
		}
		k = strings.TrimSpace(k)
		hit := all
		if inverse {
			hit = false
		}
		if names[k] {
			hit = true
		}
		for _, re := range regexes {
			if re.MatchString(k) {
				hit = true
				break
			}
		}
		if inverse {
			hit = !hit
		}
		if !hit {
			keep = append(keep, part)
		}
	}
	if len(keep) == 0 {
		h.Del("Cookie")
		return
	}
	h.Set("Cookie", strings.Join(keep, "; "))
}

// hostFromURL 从 Referer 取页面 host，失败返回空。
func hostFromURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

// sameSite 用后缀关系近似同站：a.example.com 与 b.example.com 视为同站，
// example.com 与 example.net 视为跨站。比严格 eTLD+1 宽松，但足够用于 Cookie 判定。
func sameSite(a, b string) bool {
	a = strings.ToLower(strings.TrimSuffix(a, "."))
	b = strings.ToLower(strings.TrimSuffix(b, "."))
	if a == "" || b == "" {
		return false
	}
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}

// isCrossSite 优先使用浏览器给的 Sec-Fetch-Site；老客户端回退到 Referer。
func isCrossSite(r *http.Request, target string) bool {
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))) {
	case "cross-site":
		return true
	case "same-origin", "same-site", "none":
		return false
	}
	ref := hostFromURL(r.Header.Get("Referer"))
	return ref != "" && !sameSite(ref, target)
}

// allow3PCookie 判断目标域名是否在第三方 Cookie 白名单。
func (s *Server) allow3PCookie(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, raw := range strings.Split(s.cfg.Block3PAllow, ",") {
		d := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(raw, "*.")))
		if d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
			return true
		}
	}
	return false
}

// cleanDumps 保留排障落盘文件最近 keep 份，避免长期开启占满 /tmp。
func cleanDumps(prefix string, keep int) {
	entries, err := os.ReadDir("/tmp")
	if err != nil {
		return
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), strings.TrimPrefix(prefix, "/tmp/")) {
			names = append(names, e.Name())
		}
	}
	if len(names) <= keep {
		return
	}
	sort.Strings(names)
	for _, n := range names[:len(names)-keep] {
		_ = os.Remove("/tmp/" + n)
	}
}
