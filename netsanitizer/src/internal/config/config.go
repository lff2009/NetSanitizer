package config

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// defaultSemanticExcludePaths 是语义引擎默认不碰的播放/清单/心跳路径。
// 这些接口一旦被误删对象，表现就是“第一个视频能播、后面的打不开”或黑屏，
// 因此即使 semantic_sites='*' 也要先保护起来。
const defaultSemanticExcludePaths = "/x/player/,/x/playurl,/playurl,/play/,/video/,/vod/,/stream/,/manifest,/heartbeat"

// Runtime 是 netsanitizerd 运行期需要的配置视图。
type Runtime struct {
	Enabled   bool
	Mode      string
	Listen    string
	Instances int
	Threads   int    // Go 调度并发度（GOMAXPROCS）；0 = 按 CPU 核数自动，1 = 单线程
	Timezone  string // 日志/统计时区，默认 Asia/Shanghai
	CADir     string
	CertAlgo  string
	CertCache int
	LeafTTL   time.Duration

	DecryptMode string
	ECHMode     string
	QUICMode    string
	QUICPort    int
	// SNIBlock 在 TLS 握手前按精确 host 直接阻断。用于 HTTPDNS/证书固定
	// 导致 DNS 前置和 MITM URL 规则都失效的 App；只接受精确 host，不做通配。
	SNIBlock     bool
	SNIBlockFile string
	// SNIAutoMode 复用 DNS 精确 host 阻断表到 TLS ClientHello：
	// off=关闭, shadow=只记录候选, enforce=真正握手前阻断。
	SNIAutoMode string
	DNSMode     string
	DNSListen   string
	DNSUpstream string
	DNSParallel bool
	// DNSRaceHosts 是需要并发校验的域名名单（逗号/换行分隔，支持后缀匹配）。
	// 这些域名同时问所有上游，按票数与地址合法性选答案，用来挡 DNS 污染。
	DNSRaceHosts    string
	DNSRaceValidate bool
	DNSRaceWindowMS int
	// DNSRaceDoH 是可信校验通道（RFC 8484 DoH，https 地址，逗号分隔）。
	// 明文票只负责快，DoH 票负责准：国内上游常两家一起投毒，光靠票数不够。
	DNSRaceDoH string
	// DNSStaticHosts 是设置页里手工维护的 hosts 列表，每行「域名 地址」，
	// 命中后直接按该地址应答、不再问上游（用于把 github 这类站点钉到指定服务器）。
	DNSStaticHosts         string
	DNSPrefilter           bool
	DNSPrefilterAggressive bool
	DoHBlock               bool
	DoHHosts               string
	DNSCache               bool
	DNSCacheSize           int
	DNSCacheTTL            int
	DNSCacheMinTTL         int
	// DNSIPv6 开启 IPv6 DNS：启用 IPv6 上游服务器并缓存 AAAA 应答。
	// 关闭时 AAAA 仍可通过 IPv4 上游解析，只是不使用 IPv6 服务器、不缓存 AAAA。
	DNSIPv6        bool
	DNSIPv6Servers string
	DNSCacheIPv6   bool
	// DNSCanaryClients 是允许 DNS 放行、再由 HTTP 层记录“本应阻断”的测试客户端。
	// 默认空，避免把 DNS 前置阻断的收益暴露给普通用户。
	DNSCanaryClients []string

	StripAltSvc      bool
	PinningLearn     bool
	PinningThreshold int
	PassthroughTTL   time.Duration
	PinningState     string // 多实例共享的直通学习表（追加写，进程间共享）

	// PassthroughMaxHold 是单次学习直通的硬上限（默认 30m）。失败站点到期
	// 立刻重探 MITM，避免"一次握手失败 → 长期不过滤"。
	PassthroughMaxHold time.Duration
	// PassthroughShortHold 是"广告承载域"的短直通窗口（默认 10m）。
	// 这些域的 App 做了证书固定，MITM 必然失败，只能短窗口直通 + 反复重探。
	PassthroughShortHold time.Duration
	// AdHoldDir 是广告承载域清单目录：命中即不进入长直通学习。
	// 与 DNS-only 目录相同的后缀匹配语义，节省重复实现。
	AdHoldDir string

	UpstreamH2 bool
	// UpstreamH3 允许客户端 H3 请求用 HTTP/3 回源；源站不支持 H3 或握手失败时
	// 自动回退 H2/H1。启用 UpstreamIPRoute 时只对国内直连 host 使用 H3。
	UpstreamH3 bool
	// UpstreamIPRoute 按目标域名解析后的 IP 归属选择上游：国内 IP 直连，
	// 国外 IP 走 UpstreamProxy。仅在配置了 upstream_proxy 时生效。
	UpstreamIPRoute bool
	// UpstreamCNFile 是中国大陆 IP 前缀列表，每行一个 CIDR（IPv4/IPv6 混合）。
	UpstreamCNFile string
	// H2Fingerprint 在 uTLS 回源时使用 Chrome 风格的 HTTP/2 SETTINGS、
	// 连接窗口和伪头顺序；只能近似，不能完全复刻浏览器帧序列。
	H2Fingerprint bool
	// UpstreamUTLS 用 Chrome 指纹回源；http:// 代理会先 CONNECT 再握手，
	// https/socks 代理则退回标准 Transport。
	UpstreamUTLS bool
	// UpstreamFallback 在首选出口失败时自动尝试另一条出口（直连↔上游代理），
	// 并对连续失败的代理做短时熔断，避免代理节点故障被当成“网站被拦截”。
	UpstreamFallback bool

	// UpstreamCert 在签发叶证书前先抓取上游证书的 CN/SAN/Organization/CRL/OCSP，
	// 用本地 CA 重签，提升检查证书元数据的 App 兼容性。默认关闭，避免额外回源握手。
	UpstreamCert        bool
	UpstreamCertTTL     time.Duration
	UpstreamCertTimeout time.Duration

	// ClientCerts 是上游 mTLS 客户端证书目录：host.pem（或 host.crt/host.key）。
	// 空字符串表示不提供客户端证书，mTLS 继续走 pinning 学习直通。
	ClientCerts       string
	RequestClientCert bool

	// UnknownALPNPassthrough 对非 h2/http1.1 的 ALPN（DoT、私有 TLS 等）在
	// 终止前直接 splice，避免把非 HTTP TLS 解坏。
	UnknownALPNPassthrough bool
	// WebSocketMode: auto=识别 H1 Upgrade 并双向隧道；off=不特殊处理。
	WebSocketMode string

	MaxBodyKB int
	// JSONProbe 把指定主机族的 JSON 响应原样落盘，用于分析广告字段；
	// 只读不改写，默认关闭。
	JSONProbe bool
	// JSONProbeLogAll 打开后不写文件，只把「所有 JSON 响应」的主机和顶层键
	// 打进日志，用于先发现广告配置到底走哪个域名。
	JSONProbeLogAll bool
	JSONProbeHosts  string
	JSONProbeKB     int
	JSONProbeDir    string
	JSONProbeMax    int
	DecodeBr        bool
	DecodeZstd      bool
	DecodeBase64    bool
	InjectCSS       bool
	Scriptlets      bool
	RawScriptlets   bool
	DOMClean        bool
	HTMLCleanCSS    bool
	RustHTMLClean   bool
	HTMLCleanSocket string
	HTMLCleanShadow bool
	MaxGenericCSSKB int
	HLSFilter       bool
	HLSSkipLive     bool
	// IqiyiAdMode 控制爱奇艺前贴片素材（/videos/other/*.f4v，qd_tvid 为空）
	// 的处理方式：off=不处理，blank=顶替成 1 秒空白 MP4，block=直接 404。
	// 实测顶替素材无法缩短播放器按广告配置走的倒计时，默认 off，改由
	// IqiyiAdSkip 在播放页把广告媒体顶到结尾。
	IqiyiAdMode string
	// IqiyiAdSkip 在爱奇艺播放页注入脚本：监测广告 <video>，把它当前进度
	// 直接拉到结尾，触发播放器"广告播完"回调，从而跳过 30s/130s 前贴。
	IqiyiAdSkip     bool
	Block3PCookies  bool
	Block3PAllow    string
	Assistant       bool
	AssistantToken  string
	AssistantRules  string
	AssistantHotkey string

	// 页面端反拦截/行为观察。默认 shadow，只上报不修改 DOM。
	AntiAdblock       bool
	AntiMode          string
	BehaviorGuard     bool
	BehaviorSample    int
	PageEventLog      string
	LatentEnabled     bool
	LatentMode        string
	LatentModel       string
	LatentThreshold   float64
	LatentAuto        bool
	LatentLearn       bool
	LatentSamples     string
	LatentSampleMaxKB int
	PageAutoEnforce   bool
	PageEnforceScore  int
	PageEnforceWindow int
	AutoFRReport      string

	// 内容层（第二引擎）：对白名单站点的 JSON 响应做广告对象清理
	Semantic             bool
	SemanticSites        string
	SemanticExcludeSites string
	SemanticExcludePaths string
	// SemanticHTMLExcludePaths 只作用于首屏 HTML 内联数据语义（默认空=全放行）。
	// 不能和 SemanticExcludePaths 混用：后者是播放/清单/心跳这类接口路径，
	// 套到 HTML 上会把 /video/BVxxx 整页的 __INITIAL_STATE__ 一起挡掉。
	SemanticHTMLExcludePaths string
	SemanticRules            string
	SemanticMode             string
	SemanticLevel            string
	SemanticScore            float64
	SemanticSiteThresholds   string
	SemanticSiteModes        string
	SemanticModel            string
	SemanticLearn            bool
	SemanticSamples          string
	SemanticFeedbackPath     string
	SemanticMaxKB            int
	// 首屏内联 JSON（__NEXT_DATA__ / __INITIAL_STATE__ 等）是否也走内容层；
	// action 决定数组元素删除还是空对象占位；collapse 回收被剪空的广告容器。
	SemanticHTML     bool
	SemanticAction   string
	SemanticCollapse bool
	// SemanticBlockShadow 打开后对 HTML 页做“按块打分”，只记录分数分布，
	// 不删除任何节点。用来在真正启用块级删除前积累数据。
	SemanticBlockShadow bool
	ECHGreaseSites      string

	// Rust 双引擎 sidecar：go=关闭，shadow=同时跑 Go/Rust 只记录差异，rust=Rust 主决策、Go 回退
	EngineMode     string
	EngineBin      string
	EngineRulesDir string
	// DNSOnlyDir 存放“只在 DNS 层生效”的规则源（spyware/追踪类超大批量域名），
	// 不进 HTTP 规则集，避免几十万条域名同时占用 Go 域名表和 Rust 规则集。
	DNSOnlyDir             string
	EngineSocket           string
	EngineTimeoutMS        int
	EnginePrimaryTimeoutMS int
	EngineBodyBudgetMS     int
	EngineStartTimeoutMS   int
	EngineShadowLog        string
	EngineShadowSample     int
	EngineInstance         int

	// P1 DFI 观察/拦截引擎：独立进程，只读 P0 流快照并输出打分；
	// netsanitizerd 读取 block.json 做域名级前置拦截。
	DFIEnabled    bool
	DFIMode       string
	DFIStatusPath string
	DFIBlockPath  string
	// URL 线性模型：DFI 侧车训练并产出 url-candidates.json，netsanitizerd 只读
	// 候选表按 host+path 精确执行；默认 shadow，避免冷启动误伤页面。
	URLModelEnabled    bool
	URLModelMode       string
	URLModelCandidates string
	// PolicyStorePath 是 DFI/IPS 候选规则的持久化表；服务只写候选，不直接写 rules.d。
	PolicyStorePath string
	BlockEvents     string
	DNSMapPath      string
	// media-tap 影子采样：只把候选媒体 URL 写入 spool，由独立进程用
	// N100 核显低帧率采样；不改变当前请求/响应，不参与拦截。
	MediaTap              bool
	MediaTapSpool         string
	MediaFingerprintDB    string
	MediaPreflight        bool
	MediaPreflightKB      int
	MediaPreflightVideoMB int
	// MediaAdmitHosts 是 smart 模式下的媒体预检准入列表（逗号分隔，支持 * 通配）。
	// 只对明确广告视频 CDN 放行，避免把普通视频站点全量解密。
	MediaAdmitHosts   string
	MediaEvidencePath string
	// IPS：Rust 侧车做公开 IP 情报和轻量行为封禁，Go 边缘只上报流事件。
	IPSEnabled       bool
	IPSMode          string
	IPSListURLs      string
	IPSUpdateHours   int
	IPSMaxListCIDRs  int
	IPSAllowCIDRs    string
	IPSBanTTL        int
	IPSMaxBans       int
	IPSConnRate      int
	IPSSynRate       int
	IPSPortScanPorts int
	IPSStatusPath    string
	IPSNftTable      string
	// 安全净化（P0）：DNS 安全观察与外联异常。默认 shadow，只记录不阻断。
	SecurityEnabled    bool
	SecurityMode       string
	SecurityStatusPath string
	SecurityEventPath  string
	// YARA-X：Rust 侧车扫描有界响应体；Go 边缘只对有界候选内容调用。
	YARAEnabled    bool
	YARAMode       string
	YARARulesDir   string
	YARAMaxKB      int
	YARATimeoutMS  int
	YARASocket     string
	YARAStatusPath string
	// CrossCheck 启用多引擎交叉验证账本；只观察，不改变拦截。
	CrossCheck bool
	CrossFocus string

	UpstreamProxy string
	// UpstreamHeaderTimeout 是“等上游响应头”的秒级上限（默认 30s，范围 5~120）。
	// 只限制等响应头，不限制已经开始的响应体下载；跨境站点慢时可适度调大。
	UpstreamHeaderTimeout int
	// UpstreamProxyEnable 是上游代理总开关。关闭后代理地址仍保留在配置里，
	// 但所有回源路径退化为直连（等价于 upstream_proxy 为空）。
	UpstreamProxyEnable bool
	// AppScopeDrop 为 true 时整条丢弃 `$app=<包名>` 规则（AdGuard 应用域限定）。
	// 默认 false：忽略作用域按全局生效，因为路由器判定不了客户端包名，而这些
	// 规则命中的主机本身多为广告/SDK 端点；`@@` 例外向无论开关都丢弃。
	AppScopeDrop bool
	UpstreamCA   string
	Insecure     bool
	// SiteWatchdog 按 host 统计 TLS 失败/4xx/5xx/client_abort，超阈值临时直通。
	SiteWatchdog bool
	// UpstreamMITMDetect 识别 Bitdefender/AdGuard 等商用 TLS 中间盒签发者，
	// 命中后对该 host 自动直通，避免多层 MITM。
	UpstreamMITMDetect bool
	FailMode           string
	Verbose            bool
	RuleSnapshot       string
	RuleManifest       string
	RulesetID          string // 启动时从 rules.meta.json 读取，供状态和门禁对账
	StatsDays          int    // 概览统计保留天数（7-30），0 视为 30

	Domains map[string]string // suffix -> mode
	Clients map[string]string // source -> mode
}

// ProxyURL 返回当前生效的上游代理地址。总开关关闭时返回空串，
// 让所有调用方自动退化为直连，而无需清空 upstream_proxy。
func (c *Runtime) ProxyURL() string {
	if c == nil || !c.UpstreamProxyEnable {
		return ""
	}
	return strings.TrimSpace(c.UpstreamProxy)
}

type section struct {
	typ  string
	name string
	opts map[string]string
}

func parse(path string) ([]section, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []section
	var cur *section
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		switch fields[0] {
		case "config":
			if len(fields) < 2 {
				continue
			}
			name := ""
			if len(fields) >= 3 {
				name = unquote(strings.Join(fields[2:], " "))
			}
			out = append(out, section{typ: fields[1], name: name, opts: map[string]string{}})
			cur = &out[len(out)-1]
		case "option":
			if cur == nil || len(fields) < 2 {
				continue
			}
			val := ""
			if len(fields) >= 3 {
				val = unquote(strings.Join(fields[2:], " "))
			}
			cur.opts[fields[1]] = val
		case "list":
			if cur == nil || len(fields) < 3 {
				continue
			}
			key := fields[1]
			val := unquote(strings.Join(fields[2:], " "))
			// 用换行拼接：list 项本身可能带空格（如 hosts 列表的「域名 地址」），
			// 按换行分隔才能区分每一条；读取侧统一用 strings.Fields 兼容两种分隔。
			if old := cur.opts[key]; old != "" {
				cur.opts[key] = old + "\n" + val
			} else {
				cur.opts[key] = val
			}
		}
	}
	return out, sc.Err()
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// effectiveEngineMode 把设置页的「架构 + 引擎」组合折算成 Go 侧实际模式。
// 兼容旧 UCI：没有 arch_mode/engine_choice 时沿用 engine_mode。
func effectiveEngineMode(main section) string {
	legacy := get(main, "engine_mode", "go")
	arch := get(main, "arch_mode", "")
	choice := get(main, "engine_choice", "")
	if choice == "" {
		return legacy
	}
	if arch == "" {
		if legacy == "go" {
			arch = "single"
		} else {
			arch = "dual"
		}
	}
	if arch == "single" {
		// 单架构不启动第二套 TLS 边缘；Rust 单引擎由 -action-only
		// 的 Go 动作助手提供 $replace/$urltransform 等能力。
		return "go"
	}
	switch choice {
	case "go":
		// Go 主链路 + Rust 影子对拍。
		return "shadow"
	case "rust":
		// Rust 主边缘；Go 只做热备，不参与协议级回退解密。
		return "go"
	case "both":
		// Rust 主边缘 + Go 回退解密面。
		return "rust"
	default:
		return legacy
	}
}

func get(s section, key, def string) string {
	if v, ok := s.opts[key]; ok && v != "" {
		return v
	}
	return def
}

func getBool(s section, key string, def bool) bool {
	v, ok := s.opts[key]
	if !ok || v == "" {
		return def
	}
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "on")
}

func getInt(s section, key string, def int) int {
	v, ok := s.opts[key]
	if !ok || v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func getFloat(s section, key string, def float64) float64 {
	v, ok := s.opts[key]
	if !ok || v == "" {
		return def
	}
	n, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return def
	}
	return n
}

func getDur(s section, key string, def time.Duration) time.Duration {
	v, ok := s.opts[key]
	if !ok || v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def
	}
	return d
}

// Load 解析 /etc/config/netsanitizer。
func Load(path string) (*Runtime, error) {
	secs, err := parse(path)
	if err != nil {
		return nil, err
	}

	var main section
	found := false
	for _, s := range secs {
		if s.typ == "netsanitizer" {
			main = s
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("no 'config netsanitizer' section in %s", path)
	}

	rt := &Runtime{
		Enabled:                getBool(main, "enabled", false),
		Mode:                   get(main, "mode", "transparent"),
		Listen:                 get(main, "listen", "[::]:18080"),
		Instances:              getInt(main, "instances", 0),
		Threads:                getInt(main, "threads", 0),
		Timezone:               get(main, "timezone", "Asia/Shanghai"),
		CADir:                  get(main, "ca_dir", "/etc/netsanitizer/certs"),
		CertAlgo:               get(main, "cert_algo", "auto"),
		CertCache:              getInt(main, "cert_cache", 4096),
		LeafTTL:                getDur(main, "leaf_ttl", 168*time.Hour),
		DecryptMode:            get(main, "decrypt_mode", "smart"),
		ECHMode:                get(main, "ech_mode", "dns-strip"),
		QUICMode:               get(main, "quic_mode", "block"),
		QUICPort:               getInt(main, "quic_port", 18443),
		SNIBlock:               getBool(main, "sni_block", true),
		SNIBlockFile:           get(main, "sni_block_file", "/etc/netsanitizer/sni_block.txt"),
		SNIAutoMode:            get(main, "sni_auto_mode", "off"),
		DNSMode:                get(main, "dns_mode", "observe"),
		DNSListen:              get(main, "dns_listen", "127.0.0.1:15353"),
		DNSUpstream:            get(main, "dns_upstream", ""),
		DNSParallel:            getBool(main, "dns_parallel", true),
		DNSRaceHosts:           get(main, "dns_race_hosts", ""),
		DNSRaceValidate:        getBool(main, "dns_race_validate", true),
		DNSRaceWindowMS:        getInt(main, "dns_race_window", 900),
		DNSRaceDoH:             get(main, "dns_race_doh", "https://dns.alidns.com/dns-query,https://doh.pub/dns-query"),
		DNSStaticHosts:         get(main, "dns_static_hosts", ""),
		DNSPrefilter:           getBool(main, "dns_prefilter", false),
		DNSPrefilterAggressive: getBool(main, "dns_prefilter_aggressive", false),
		DoHBlock:               getBool(main, "doh_block", true),
		DoHHosts:               get(main, "doh_hosts", ""),
		DNSCache:               getBool(main, "dns_cache", true),
		DNSCacheSize:           getInt(main, "dns_cache_size", 2048),
		DNSCacheTTL:            getInt(main, "dns_cache_ttl", 3600),
		DNSCacheMinTTL:         getInt(main, "dns_cache_min_ttl", 30),
		DNSIPv6:                getBool(main, "dns_ipv6", true),
		DNSIPv6Servers:         get(main, "dns_ipv6_servers", ""),
		DNSCacheIPv6:           getBool(main, "dns_cache_ipv6", true),
		DNSCanaryClients:       strings.Fields(get(main, "dns_canary_clients", "")),
		StripAltSvc:            getBool(main, "strip_alt_svc", true),
		PinningLearn:           getBool(main, "pinning_learn", true),
		PinningThreshold:       getInt(main, "pinning_threshold", 5),
		PassthroughTTL:         getDur(main, "passthrough_ttl", 4*time.Hour),
		PassthroughMaxHold:     getDur(main, "passthrough_max_hold", 30*time.Minute),
		PassthroughShortHold:   getDur(main, "passthrough_short_hold", 10*time.Minute),
		AdHoldDir:              get(main, "ad_hold_dir", "/etc/netsanitizer/ad-hold.d"),
		PinningState:           get(main, "pinning_state", "/tmp/netsanitizer-learned.tsv"),
		UpstreamH2:             getBool(main, "upstream_h2", false),
		UpstreamH3:             getBool(main, "upstream_h3", false),
		UpstreamIPRoute:        getBool(main, "upstream_ip_route", false),
		UpstreamCNFile:         get(main, "upstream_cn_file", "/etc/netsanitizer/cn_ip.txt"),
		H2Fingerprint:          getBool(main, "h2_fingerprint", false),
		UpstreamUTLS:           getBool(main, "upstream_utls", false),
		UpstreamFallback:       getBool(main, "upstream_fallback", true),
		UpstreamCert:           getBool(main, "upstream_cert", false),
		UpstreamCertTTL:        getDur(main, "upstream_cert_ttl", 24*time.Hour),
		UpstreamCertTimeout:    getDur(main, "upstream_cert_timeout", 300*time.Millisecond),
		ClientCerts:            get(main, "client_certs", ""),
		RequestClientCert:      getBool(main, "request_client_cert", false),
		UnknownALPNPassthrough: getBool(main, "unknown_alpn_passthrough", true),
		WebSocketMode:          get(main, "websocket_mode", "auto"),
		MaxBodyKB:              getInt(main, "max_body_kb", 2048),
		JSONProbe:              getBool(main, "json_probe", false),
		JSONProbeLogAll:        getBool(main, "json_probe_log_all", false),
		JSONProbeHosts:         get(main, "json_probe_hosts", ""),
		JSONProbeKB:            getInt(main, "json_probe_kb", 512),
		JSONProbeDir:           get(main, "json_probe_dir", "/tmp/netsanitizer-json"),
		JSONProbeMax:           getInt(main, "json_probe_max", 300),
		DecodeBr:               getBool(main, "decode_br", true),
		DecodeZstd:             getBool(main, "decode_zstd", true),
		DecodeBase64:           getBool(main, "decode_base64", true),
		InjectCSS:              getBool(main, "inject_css", true),
		Scriptlets:             getBool(main, "scriptlets", true),
		RawScriptlets:          getBool(main, "raw_scriptlets", false),
		DOMClean:               getBool(main, "dom_clean", true),
		HTMLCleanCSS:           getBool(main, "html_clean_css", true),
		RustHTMLClean:          getBool(main, "rust_html_clean", true),
		HTMLCleanSocket:        get(main, "html_clean_socket", "/tmp/netsanitizer-html.sock"),
		HTMLCleanShadow:        getBool(main, "html_clean_shadow", false),
		MaxGenericCSSKB:        getInt(main, "max_generic_css_kb", 1500),
		HLSFilter:              getBool(main, "hls_filter", true),
		HLSSkipLive:            getBool(main, "hls_skip_live", true),
		IqiyiAdMode:            strings.ToLower(strings.TrimSpace(get(main, "iqiyi_ad_mode", "off"))),
		IqiyiAdSkip:            getBool(main, "iqiyi_ad_skip", true),
		Block3PCookies:         getBool(main, "block_3p_cookies", false),
		Block3PAllow:           get(main, "block_3p_allow", ""),
		Assistant:              getBool(main, "assistant", true),
		AssistantToken:         get(main, "assistant_token", ""),
		AssistantRules:         get(main, "assistant_rules", "/etc/netsanitizer/rules.d/99-assistant.txt"),
		AssistantHotkey:        get(main, "assistant_hotkey", "Alt+A"),
		AntiAdblock:            getBool(main, "anti_adblock", true),
		AntiMode:               get(main, "anti_mode", "shadow"),
		BehaviorGuard:          getBool(main, "behavior_guard", true),
		BehaviorSample:         getInt(main, "behavior_sample", 20),
		PageEventLog:           get(main, "page_event_log", "/tmp/netsanitizer-page-events.jsonl"),
		LatentEnabled:          getBool(main, "latent", true),
		LatentMode:             get(main, "latent_mode", "shadow"),
		LatentModel:            get(main, "latent_model", "/etc/netsanitizer/latent.model.json"),
		LatentThreshold:        getFloat(main, "latent_threshold", 0.72),
		LatentAuto:             getBool(main, "latent_auto", true),
		LatentLearn:            getBool(main, "latent_learn", false),
		LatentSamples:          get(main, "latent_samples", "/tmp/netsanitizer-latent-samples.jsonl"),
		LatentSampleMaxKB:      getInt(main, "latent_sample_max_kb", 256),
		PageAutoEnforce:        getBool(main, "page_auto_enforce", true),
		// PageEnforceScore 缺省 6：设置页推荐值即 6（约等于 2 次 anti 遮挡加
		// 1 次反拦截），早先写成 8 会让「页面显示 6、实际按 8 生效」。
		PageEnforceScore:         getInt(main, "page_enforce_score", 6),
		PageEnforceWindow:        getInt(main, "page_enforce_window", 600),
		AutoFRReport:             get(main, "autofr_report", "/tmp/netsanitizer-autofr.json"),
		Semantic:                 getBool(main, "semantic", true),
		SemanticSites:            get(main, "semantic_sites", "bilibili.com"),
		SemanticExcludeSites:     get(main, "semantic_exclude_sites", ""),
		SemanticExcludePaths:     get(main, "semantic_exclude_paths", defaultSemanticExcludePaths),
		SemanticHTMLExcludePaths: get(main, "semantic_html_exclude_paths", ""),
		SemanticRules:            get(main, "semantic_rules", "/etc/netsanitizer/semantic.rules.json"),
		SemanticMode:             get(main, "semantic_mode", "shadow"),
		SemanticLevel:            get(main, "semantic_level", "standard"),
		SemanticScore:            getFloat(main, "semantic_score", 0.85),
		SemanticSiteThresholds:   get(main, "semantic_site_thresholds", ""),
		SemanticSiteModes:        get(main, "semantic_site_modes", ""),
		SemanticModel:            get(main, "semantic_model", ""),
		SemanticLearn:            getBool(main, "semantic_learn", false),
		SemanticSamples:          get(main, "semantic_samples", "/etc/netsanitizer/semantic-samples.jsonl"),
		SemanticFeedbackPath:     get(main, "semantic_feedback", "/tmp/netsanitizer-semantic-feedback.jsonl"),
		SemanticMaxKB:            getInt(main, "semantic_max_kb", 512),
		SemanticHTML:             getBool(main, "semantic_html", true),
		SemanticAction:           get(main, "semantic_action", "remove"),
		SemanticCollapse:         getBool(main, "semantic_collapse", true),
		SemanticBlockShadow:      getBool(main, "semantic_block_shadow", true),
		ECHGreaseSites:           get(main, "ech_grease_sites", ""),
		EngineMode:               effectiveEngineMode(main),
		EngineBin:                get(main, "engine_bin", "/usr/bin/netsanitizer-engine"),
		EngineRulesDir:           get(main, "engine_rules_dir", "/etc/netsanitizer/rules.d"),
		DNSOnlyDir:               get(main, "dns_only_dir", "/etc/netsanitizer/dns-only"),
		EngineSocket:             get(main, "engine_socket", "/tmp/netsanitizer-engine.sock"),
		EngineTimeoutMS:          getInt(main, "engine_timeout_ms", 500),
		EnginePrimaryTimeoutMS:   getInt(main, "engine_primary_timeout_ms", 250),
		EngineBodyBudgetMS:       getInt(main, "engine_body_budget_ms", 600),
		EngineStartTimeoutMS:     getInt(main, "engine_start_timeout_ms", 15000),
		EngineShadowLog:          get(main, "engine_shadow_log", "/tmp/netsanitizer-shadow.jsonl"),
		EngineShadowSample:       getInt(main, "engine_shadow_sample", 1),
		// 默认必须与 files/etc/init.d/netsanitizer 里 dfi_enabled 的默认一致（1）。
		// 不一致时 init.d 会拉起 netsanitizer-dfi 侧车，而主程序按 false 走
		// mitm/dfi.go 的 !DFIEnabled 提前返回 → 侧车空转、DFI 证据不产生。
		// 子功能 dfi_url_model_enabled 也默认 true，进一步印证主开关默认应为 true。
		DFIEnabled: getBool(main, "dfi_enabled", true),
		// DFIMode 缺省必须与设置页（settings-101.js）和 uci 默认值一致（auto）；
		// 早先写成 learn，配置缺键时会出现「页面显示 auto、实际按 learn 跑」。
		DFIMode:               get(main, "dfi_mode", "auto"),
		DFIStatusPath:         get(main, "dfi_status", "/tmp/netsanitizer-dfi/status.json"),
		DFIBlockPath:          get(main, "dfi_block", "/tmp/netsanitizer-dfi/block.json"),
		URLModelEnabled:       getBool(main, "dfi_url_model_enabled", true),
		URLModelMode:          get(main, "dfi_url_model_mode", "shadow"),
		URLModelCandidates:    get(main, "dfi_url_model_candidates", "/tmp/netsanitizer-dfi/url-candidates.json"),
		PolicyStorePath:       get(main, "policy_store", "/etc/netsanitizer/policy-candidates.json"),
		BlockEvents:           get(main, "block_events", "/tmp/netsanitizer-block-events.jsonl"),
		DNSMapPath:            get(main, "dns_map", "/tmp/netsanitizer-dns-map.json"),
		MediaTap:              getBool(main, "media_tap_enabled", false),
		MediaTapSpool:         get(main, "media_tap_spool", "/tmp/netsanitizer-media/candidates.jsonl"),
		MediaFingerprintDB:    get(main, "media_fingerprint_db", "/etc/netsanitizer/media-fingerprints.jsonl"),
		MediaPreflight:        getBool(main, "media_preflight_enabled", true),
		MediaPreflightKB:      getInt(main, "media_preflight_kb", 64),
		MediaPreflightVideoMB: getInt(main, "media_preflight_video_mb", 16),
		// 媒体准入只决定“哪些 host 允许做前置预检/路径规则”，不是封禁名单。
		// 红果/番茄的视频 CDN 使用 v*-reading-video*、v*-reading-videocdn* 滚动
		// 后缀；只写 -a 会漏掉 -bjb、-daily-cm 等实际 host，导致 URL 层拿不到
		// path，共用 CDN 桶的广告无法按 bucket 过滤。仍然限定 qznovelvod.com。
		MediaAdmitHosts:    get(main, "media_admit_hosts", "v*-reading-video*.qznovelvod.com,v*-reading-videocdn*.qznovelvod.com,v*-reading-ad.qznovelvod.com"),
		MediaEvidencePath:  get(main, "media_evidence_path", "/tmp/netsanitizer-media/verdicts.jsonl"),
		IPSEnabled:         getBool(main, "ips_enabled", true),
		IPSMode:            get(main, "ips_mode", "shadow"),
		IPSListURLs:        get(main, "ips_list_urls", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset,https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"),
		IPSUpdateHours:     getInt(main, "ips_update_hours", 12),
		IPSMaxListCIDRs:    getInt(main, "ips_max_list_cidrs", 200000),
		IPSAllowCIDRs:      get(main, "ips_allow_cidrs", ""),
		IPSBanTTL:          getInt(main, "ips_ban_ttl", 600),
		IPSMaxBans:         getInt(main, "ips_max_bans", 200),
		IPSConnRate:        getInt(main, "ips_conn_rate", 300),
		IPSSynRate:         getInt(main, "ips_syn_rate", 100),
		IPSPortScanPorts:   getInt(main, "ips_port_scan_ports", 40),
		IPSStatusPath:      get(main, "ips_status", "/tmp/netsanitizer-ips/status.json"),
		SecurityEnabled:    getBool(main, "security_enabled", true),
		SecurityMode:       get(main, "security_mode", "shadow"),
		SecurityStatusPath: get(main, "security_status", "/tmp/netsanitizer-security/dns.json"),
		SecurityEventPath:  get(main, "security_events", "/tmp/netsanitizer-security/events.jsonl"),
		IPSNftTable:        get(main, "ips_nft_table", "netsanitizer_ips"),
		YARAEnabled:        getBool(main, "yara_enabled", false),
		YARAMode:           get(main, "yara_mode", "shadow"),
		YARARulesDir:       get(main, "yara_rules_dir", "/etc/netsanitizer/yara"),
		YARAMaxKB:          getInt(main, "yara_max_kb", 5120),
		YARATimeoutMS:      getInt(main, "yara_timeout_ms", 150),
		YARASocket:         get(main, "yara_socket", "/tmp/netsanitizer-yara.sock"),
		YARAStatusPath:     get(main, "yara_status", "/tmp/netsanitizer-yara/status.json"),
		CrossCheck:         getBool(main, "cross_enabled", true),
		CrossFocus:         get(main, "cross_focus", "/tmp/netsanitizer-cross-focus.jsonl"),
		UpstreamProxy:      get(main, "upstream_proxy", ""),
		// UpstreamProxyEnable 缺省为 true，必须与设置页「启用上游代理」的显示
		// 默认值一致：uci 缺键时页面按 default=1 渲染成勾选，若后端缺省 false，
		// 用户看到「已启用」而回源实际只走直连（github 类站点就被卡成 502）。
		// 地址为空时 ProxyURL() 仍返回空串，不会把流量推到不存在的代理上。
		UpstreamProxyEnable:   getBool(main, "upstream_proxy_enable", true),
		UpstreamHeaderTimeout: getInt(main, "upstream_header_timeout", 30),
		// AppScopeDrop 缺省 false：与结构体注释和设置页默认一致；为 true 时
		// `$app=` 规则整条丢弃，配置缺键时会静默改变拦截范围。
		AppScopeDrop:       getBool(main, "app_scope_drop", false),
		UpstreamCA:         get(main, "upstream_ca", ""),
		Insecure:           getBool(main, "upstream_insecure", false),
		SiteWatchdog:       getBool(main, "site_watchdog", true),
		UpstreamMITMDetect: getBool(main, "upstream_mitm_detect", true),
		FailMode:           get(main, "fail_mode", "open"),
		Verbose:            getBool(main, "verbose", false),
		RuleSnapshot:       get(main, "rule_snapshot", "/etc/netsanitizer/snapshots/rules.bin"),
		RuleManifest:       get(main, "rule_manifest", "/etc/netsanitizer/snapshots/rules.meta.json"),
		StatsDays:          getInt(main, "stats_days", 30),
		Domains:            map[string]string{},
		Clients:            map[string]string{},
	}

	for _, s := range secs {
		switch s.typ {
		case "domain":
			d := strings.ToLower(strings.TrimSpace(get(s, "domain", "")))
			if d == "" {
				continue
			}
			rt.Domains[d] = get(s, "mode", "passthrough")
		case "client":
			src := strings.ToLower(strings.TrimSpace(get(s, "source", "")))
			if src == "" {
				continue
			}
			rt.Clients[src] = get(s, "mode", "passthrough")
		}
	}
	return rt, nil
}
