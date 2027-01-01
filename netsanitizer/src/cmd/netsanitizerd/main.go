package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	_ "time/tzdata" // 内嵌时区数据库：路由器没有 /usr/share/zoneinfo 时也能按 Asia/Shanghai 显示

	"github.com/netsanitizer/netsanitizer/internal/ca"
	"github.com/netsanitizer/netsanitizer/internal/config"
	"github.com/netsanitizer/netsanitizer/internal/dnsblock"
	"github.com/netsanitizer/netsanitizer/internal/dnssecurity"
	"github.com/netsanitizer/netsanitizer/internal/dnsstrip"
	"github.com/netsanitizer/netsanitizer/internal/mitm"
	"github.com/netsanitizer/netsanitizer/internal/policy"
	"github.com/netsanitizer/netsanitizer/internal/rules"
	"github.com/netsanitizer/netsanitizer/internal/ruleset"
	"github.com/netsanitizer/netsanitizer/internal/rustengine"
	"github.com/netsanitizer/netsanitizer/internal/semantic"
	"github.com/netsanitizer/netsanitizer/internal/sniblock"
	"github.com/netsanitizer/netsanitizer/internal/stats"
	"github.com/netsanitizer/netsanitizer/internal/yaraengine"
)

// 由 -ldflags "-X main.buildVersion=... -X main.buildCommit=..." 注入。
// 状态和 LuCI 用它区分同一 1.0.0 下的 r45/r57/r68 等构建。
var (
	buildVersion = "dev"
	buildCommit  = "dev"
	buildTime    = "unknown"
)

func main() {
	var (
		cfgPath       = flag.String("config", "/etc/config/netsanitizer", "UCI config path")
		listen        = flag.String("listen", "", "override listen address")
		listenMulti   = flag.String("listen-multi", "", "comma-separated listen addresses for single-process mode")
		singleProcess = flag.Bool("single-process", false, "single process, multiple listeners (no status merge)")
		reusePort     = flag.Bool("reuseport", false, "set SO_REUSEPORT on transparent listeners")
		instance      = flag.Int("instance", 0, "instance index (for status naming)")
		instances     = flag.Int("instances", 0, "total instance count (auto split GOMAXPROCS)")
		dnsEnable     = flag.Bool("dns", true, "run dns strip server (instance 0 only)")
		dnsListen     = flag.String("dns-listen", "", "override DNS strip listen address (enables secondary instance DNS)")
		h3Enable      = flag.Bool("h3", false, "run HTTP/3 MITM listener (instance 0 only)")
		h3Listen      = flag.String("h3-listen", "[::]:18443", "HTTP/3 MITM UDP listen address (nft redirect target)")
		goAction      = flag.String("go-action-socket", "", "Unix socket for Rust edge Go-action delegation (instance 0 only)")
		goFDDelegate  = flag.String("go-fd-delegate", "", "Unix socket for Rust edge TLS fd delegation (instance 0 only)")
		actionOnly    = flag.Bool("action-only", false, "serve Go action socket only; no TLS/DNS listener")
		status        = flag.String("status", "", "status json path")
		buildSnap     = flag.Bool("build-snapshot", false, "rebuild rules snapshot from rules.d and exit")
		checkSem      = flag.String("validate-semantic", "", "validate a semantic custom rules JSON file and exit")
		probeFile     = flag.String("probe-file", "", "read a JSON probe request and print the match decision, then exit")
		probeURL      = flag.String("probe-url", "", "probe one URL and print the match decision, then exit")
		probeClient   = flag.String("probe-client", "", "client IP for probe policy decision")
		probeReferer  = flag.String("probe-referer", "", "referer for probe")
		probeMethod   = flag.String("probe-method", "GET", "HTTP method for probe")
		probeDest     = flag.String("probe-dest", "", "Sec-Fetch-Dest for probe")

		trainSem    = flag.String("train-semantic", "", "read semantic samples JSONL, train model and exit")
		trainOut    = flag.String("semantic-model-out", "/etc/netsanitizer/semantic.model.json", "trained model output path")
		trainBase   = flag.String("semantic-train-base", "", "optional base model JSON")
		trainEpochs = flag.Int("semantic-train-epochs", 30, "training epochs")
		trainLR     = flag.Float64("semantic-train-lr", 0.05, "learning rate")
		trainL2     = flag.Float64("semantic-train-l2", 1e-4, "L2 regularization")
		trainThresh = flag.Float64("semantic-train-threshold", 0.85, "threshold used for holdout metrics")
		trainHold   = flag.Float64("semantic-train-holdout", 0.2, "holdout ratio (0.05-0.4)")
		trainMin    = flag.Int("semantic-train-min-count", 3, "minimum feature frequency for new weights")
		trainMinP   = flag.Float64("semantic-train-min-precision", 0.85, "reject model when holdout precision is below")
		trainMinR   = flag.Float64("semantic-train-min-recall", 0.50, "reject model when holdout recall is below")

		semLabel     = flag.String("semantic-label", "", "relabel semantic samples: host|path-prefix|0|1")
		semLabelFile = flag.String("semantic-label-file", "/tmp/netsanitizer-semantic-samples.jsonl", "semantic samples JSONL")
		semLabelMax  = flag.Int("semantic-label-limit", 50, "max samples to relabel")
	)
	flag.Parse()

	// 离线训练模式：只读样本、写模型，不启动代理。
	if *trainSem != "" {
		base, err := semantic.LoadModelFile(*trainBase)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		model, metrics, err := semantic.TrainFile(*trainSem, semantic.TrainOptions{
			Epochs: *trainEpochs, LearningRate: *trainLR, L2: *trainL2,
			Threshold: *trainThresh, Holdout: *trainHold, Balance: true,
			MinFeatureCount: *trainMin, Base: base,
			MinPrecision: *trainMinP, MinRecall: *trainMinR,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := os.MkdirAll(filepath.Dir(*trainOut), 0755); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := semantic.SaveModel(*trainOut, model); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		b, _ := json.Marshal(metrics)
		fmt.Printf("model=%s\nmetrics=%s\n", *trainOut, string(b))
		return
	}

	// 人工回流：把误杀(candidate→0)或漏杀(→1)写回样本，训练时直接用。
	if *semLabel != "" {
		parts := strings.Split(*semLabel, "|")
		if len(parts) < 3 {
			fmt.Fprintln(os.Stderr, "格式：host|path-prefix|label")
			os.Exit(1)
		}
		label, err := strconv.Atoi(strings.TrimSpace(parts[len(parts)-1]))
		if err != nil || (label != 0 && label != 1) {
			fmt.Fprintln(os.Stderr, "label 只能是 0 或 1")
			os.Exit(1)
		}
		host := strings.TrimSpace(parts[0])
		prefix := strings.TrimSpace(strings.Join(parts[1:len(parts)-1], "|"))
		n, err := semantic.LabelSamples(*semLabelFile, host, prefix, label, *semLabelMax)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("{\"ok\":true,\"relabeled\":%d}\n", n)
		return
	}

	logger := log.New(os.Stderr, fmt.Sprintf("[netsanitizerd#%d] ", *instance), log.LstdFlags)

	if *checkSem != "" {
		data, err := os.ReadFile(*checkSem)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		rules, err := semantic.ParseRules(data)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("{\"ok\":true,\"rules\":%d}\n", len(rules))
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		logger.Fatalf("load config: %v", err)
	}
	cfg.EngineInstance = *instance
	// $app 规则的处置策略必须先于任何规则加载生效（含快照编译、probe）。
	rules.SetAppScopeDrop(cfg.AppScopeDrop)
	if *dnsListen != "" {
		cfg.DNSListen = *dnsListen
	}

	if *probeFile != "" || *probeURL != "" {
		req := ProbeRequest{
			URL: *probeURL, Client: *probeClient, Referer: *probeReferer,
			Method: *probeMethod, Dest: *probeDest,
		}
		if *probeFile != "" {
			b, rerr := os.ReadFile(*probeFile)
			if rerr != nil {
				logger.Fatalf("read probe file: %v", rerr)
			}
			if jerr := json.Unmarshal(b, &req); jerr != nil {
				logger.Fatalf("parse probe file: %v", jerr)
			}
		}
		runProbe(cfg, req, logger)
		return
	}

	// 构建快照模式：离线编译 rules.d 后原子落盘，供运行中的实例 SIGHUP 热加载。
	if *buildSnap {
		rs := rules.New()
		if err := rs.LoadDir(cfg.EngineRulesDir); err != nil {
			logger.Fatalf("load rules dir: %v", err)
		}
		rs.Finalize()
		if err := rs.Save(cfg.RuleSnapshot); err != nil {
			logger.Fatalf("save snapshot: %v", err)
		}
		m, err := ruleset.Build(cfg.EngineRulesDir)
		if err != nil {
			logger.Fatalf("build rules manifest: %v", err)
		}
		m.Counts = ruleset.Counts{Domain: rs.Count(), Network: rs.CountNet(), CSS: rs.CountCSS(), Total: rs.Count() + rs.CountNet() + rs.CountCSS()}
		if err := ruleset.Write(cfg.RuleManifest, m); err != nil {
			logger.Fatalf("write rules manifest: %v", err)
		}
		fmt.Printf("{\"rules\":%d,\"net_rules\":%d,\"css_rules\":%d,\"rejected_rules\":%d,\"reject_samples\":%s,\"ruleset_id\":%q}\n", rs.Count(), rs.CountNet(), rs.CountCSS(), rs.CountRejected(), mustJSON(rs.RejectSamples()), m.RulesetID)
		return
	}

	// 先定好时区，后续日志、拦截记录都按本地时间输出
	applyTimezone(cfg.Timezone)
	if *listen != "" {
		cfg.Listen = *listen
	}

	// 并发调度：threads=0 按 CPU 核数（默认多线程），threads=1 单线程（低功耗/低内存）
	// 多进程部署时自动按实例数均分核数，避免 N 进程 × N 线程的过度订阅
	procs := cfg.Threads
	if procs <= 0 {
		procs = runtime.NumCPU()
		total := *instances
		if *singleProcess {
			total = 1
		}
		if total <= 0 {
			total = cfg.Instances
		}
		if total > 1 {
			procs = procs / total
		}
	}
	if procs < 1 {
		procs = 1
	}
	if procs > runtime.NumCPU() {
		procs = runtime.NumCPU()
	}
	runtime.GOMAXPROCS(procs)
	logger.Printf("scheduler: GOMAXPROCS=%d (threads=%d, instances=%d, cpu=%d)",
		procs, cfg.Threads, cfg.Instances, runtime.NumCPU())

	addr := cfg.Listen
	var listenAddrs []string
	if *listenMulti != "" {
		for _, a := range strings.Split(*listenMulti, ",") {
			if a = strings.TrimSpace(a); a != "" {
				listenAddrs = append(listenAddrs, a)
			}
		}
		if len(listenAddrs) == 0 {
			logger.Fatalf("listen-multi is empty")
		}
		addr = listenAddrs[0]
	}
	statusPort := "18080"
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		statusPort = addr[i+1:]
	}

	authority, err := ca.LoadOrCreate(cfg.CADir, cfg.CertCache, cfg.LeafTTL, cfg.CertAlgo)
	if err != nil {
		logger.Fatalf("init ca: %v", err)
	}
	if cfg.UpstreamCert {
		authority.SetCacheTTL(cfg.UpstreamCertTTL)
	}

	pol := policy.New(cfg.DecryptMode, cfg.Domains, cfg.Clients,
		cfg.PinningLearn, cfg.PinningThreshold, cfg.PassthroughTTL, cfg.PinningState)
	loadDomainList(pol, "/etc/netsanitizer/passthrough.list", "passthrough")
	loadDomainList(pol, "/etc/netsanitizer/decrypt.list", "decrypt")
	// SNI 前置阻断：只接受精确 host，绕过 HTTPDNS/证书固定导致的 DNS+MITM 双重失效。
	var sniMgr *sniblock.Manager
	if cfg.SNIBlock {
		sniMgr, err = sniblock.NewManager(cfg.SNIBlockFile)
		if err != nil {
			logger.Printf("sni pre-block list unavailable: %v (empty until reload)", err)
		}
		logger.Printf("sni pre-block file: %d rules (%s)", sniMgr.Count(), cfg.SNIBlockFile)
	}

	// DNS-only 规则源：spyware/追踪类几十万条域名只参与 DNS 前置阻断，
	// 不进 HTTP 规则集，避免 Go 域名表和 Rust 规则集各背一份。
	dnsMgr := dnsblock.NewManager(cfg.DNSOnlyDir)
	if n := dnsMgr.Count(); n > 0 {
		logger.Printf("dns-only block: %d domains (%s)", n, cfg.DNSOnlyDir)
	}
	// 广告承载域：命中后不允许长直通学习。字节系（红果/头条）对 API 与
	// 图片 CDN 做证书固定，MITM 必然握手失败；若按默认 ttl 学成直通，
	// 过滤会被永久绕过（实测 18 个域名长期直通，广告配置与素材直接下发）。
	// 这里只压短窗口，不做阻断，避免误伤正片与登录链路。
	adHoldMgr := dnsblock.NewManager(cfg.AdHoldDir)
	if n := adHoldMgr.Count(); n > 0 {
		logger.Printf("ad-hold list: %d domains (%s)", n, cfg.AdHoldDir)
	}
	pol.SetLearnGuard(func(host string) bool {
		if _, hit := adHoldMgr.Match(host); hit {
			return false
		}
		return true
	})
	pol.SetLearnShortHold(cfg.PassthroughShortHold)
	pol.SetMaxHold(cfg.PassthroughMaxHold)
	logger.Printf("passthrough hold: max=%s short=%s", cfg.PassthroughMaxHold, cfg.PassthroughShortHold)
	go func() {
		t := time.NewTicker(60 * time.Second)
		defer t.Stop()
		for range t.C {
			if dnsMgr.ReloadIfChanged() {
				logger.Printf("dns-only block reloaded: %d domains", dnsMgr.Count())
			}
			if adHoldMgr.ReloadIfChanged() {
				logger.Printf("ad-hold list reloaded: %d domains", adHoldMgr.Count())
			}
		}
	}()

	// 第二引擎自定义规则路径，供设置页/热加载共用
	if cfg.SemanticRules != "" {
		logger.Printf("semantic custom rules: %s", cfg.SemanticRules)
	}

	// 概览统计：按日桶持久化，跨重启保留 7-30 天（由 /etc/netsanitizer/stats_days 控制）
	// 多实例各自落盘，实例 0 汇总状态时把各实例的窗口数值与排行合并。
	statsPath := fmt.Sprintf("/etc/netsanitizer/stats-%d.json", *instance)
	if *instance == 0 {
		// 单实例时代的 stats.json 迁移到 stats-0.json，避免升级后统计清零
		if _, err := os.Stat(statsPath); os.IsNotExist(err) {
			if b, rerr := os.ReadFile("/etc/netsanitizer/stats.json"); rerr == nil {
				_ = os.WriteFile(statsPath, b, 0644)
			}
		}
	}
	store := stats.New(statsPath, "/etc/netsanitizer/stats_days", cfg.StatsDays)
	logger.Printf("stats store: %s retain=%d days", statsPath, store.Retain())

	// 规则先编译成同一版本：Go 读 mmap 快照，Rust 读同一份 ruleset_id 清单。
	// 快照缺失或与 rules.d 指纹不一致时在这里重建，避免两边各解析一份。
	ensureRulesSnapshot(cfg, logger)

	if *actionOnly {
		// 单架构 Rust 模式下 Go 只提供动作 IPC，不参与 TLS/规则对拍，
		// 避免再起一个 Rust sidecar 和一套监听。
		cfg.EngineMode = "go"
	}

	var rustCli *rustengine.Client
	switch strings.ToLower(cfg.EngineMode) {
	case "shadow":
		// P1 只让实例 0 起 sidecar。一个 sidecar 常驻约 500MB；多实例各起一个
		// 在 8GB 路由器上会和 Go 规则集一起把内存打满，先按 1/4 流量抽样验证。
		if *instance != 0 {
			logger.Printf("rust shadow only runs on instance 0; instance %d uses go", *instance)
			cfg.EngineMode = "go"
			break
		}
		// 两个引擎共用 ensureRulesSnapshot 生成的同一版本；Go 不再回退到
		// 直接解析 rules.d，避免 Rust 主路径和 Go 回退路径读到不同规则。
		if _, statErr := os.Stat(cfg.EngineBin); statErr != nil {
			logger.Printf("rust shadow skipped: %s: %v", cfg.EngineBin, statErr)
		} else {
			startTO := time.Duration(cfg.EngineStartTimeoutMS) * time.Millisecond
			rustCli, err = rustengine.Start(rustengine.Config{
				Bin: cfg.EngineBin, RulesDir: cfg.EngineRulesDir, Socket: cfg.EngineSocket,
				RulesetMeta: cfg.RuleManifest,
				Sites:       cfg.SemanticSites, Custom: cfg.SemanticRules,
				Mode: cfg.SemanticMode, Level: cfg.SemanticLevel,
				Threshold: cfg.SemanticScore, SiteSpec: cfg.SemanticSiteThresholds,
				SiteModes:    cfg.SemanticSiteModes,
				Model:        cfg.SemanticModel,
				Timeout:      time.Duration(cfg.EngineTimeoutMS) * time.Millisecond,
				StartTimeout: startTO, Logger: logger,
			})
			if err != nil {
				logger.Printf("rust shadow disabled: %v", err)
				rustCli = nil
			}
		}
	case "rust":
		// Rust 主决策：每个实例常驻一个 sidecar，网络匹配/CSS/JSON 先问 Rust；
		// sidecar 启动失败、超时或连续异常时由 Go 规则集和 Go 语义引擎回退。
		// 主模式与 Go 回退共用同一份快照和 ruleset_id。
		if _, statErr := os.Stat(cfg.EngineBin); statErr != nil {
			logger.Printf("rust primary unavailable: %s: %v (Go fallback stays active)", cfg.EngineBin, statErr)
			break
		}
		startTO := time.Duration(cfg.EngineStartTimeoutMS) * time.Millisecond
		rustCli, err = rustengine.Start(rustengine.Config{
			Bin: cfg.EngineBin, RulesDir: cfg.EngineRulesDir, Socket: cfg.EngineSocket,
			RulesetMeta: cfg.RuleManifest,
			Sites:       cfg.SemanticSites, Custom: cfg.SemanticRules,
			Mode: cfg.SemanticMode, Level: cfg.SemanticLevel,
			Threshold: cfg.SemanticScore, SiteSpec: cfg.SemanticSiteThresholds,
			SiteModes:    cfg.SemanticSiteModes,
			Model:        cfg.SemanticModel,
			Timeout:      time.Duration(cfg.EnginePrimaryTimeoutMS) * time.Millisecond,
			StartTimeout: startTO, Logger: logger,
		})
		if err != nil {
			logger.Printf("rust primary failed: %v (Go fallback stays active)", err)
			rustCli = nil
		}
	case "", "go":
		// 默认 Go 引擎，不启动 sidecar
	default:
		logger.Printf("unknown engine_mode=%q, using go", cfg.EngineMode)
		cfg.EngineMode = "go"
	}

	srv := buildServer(cfg, authority, pol, store, logger, rustCli)
	srv.SetBuildInfo(buildVersion, buildCommit, buildTime, cfg.RulesetID)
	srv.SetDNSOnlyBlock(dnsMgr.Match)
	if cfg.SNIBlock {
		fileCount := 0
		if sniMgr != nil {
			fileCount = sniMgr.Count()
		}
		sniAutoMode := strings.ToLower(strings.TrimSpace(cfg.SNIAutoMode))
		switch sniAutoMode {
		case "off", "shadow", "enforce":
		default:
			logger.Printf("unknown sni_auto_mode=%q, disabled", cfg.SNIAutoMode)
			sniAutoMode = "off"
		}
		var sniAutoCandidates atomic.Uint64
		pol.SetSNIBlock(func(host string) (string, bool) {
			// 1) 规则集里显式 $sni 阻断优先，保持原有语义。
			if rule, ok := srv.SNIMatch(host); ok {
				return rule, true
			}
			// 2) 显式 $sni 例外（含父域例外）优先于自动回退。
			if srv.SNIAllowed(host) {
				return "", false
			}
			// 3) 手工 sni_block.txt 的 @@ 例外优先于自动回退。
			if sniMgr != nil && sniMgr.Allowed(host) {
				return "", false
			}
			// 4) 复用 DNS 精确 host 阻断表；shadow 只计数不阻断。
			if sniAutoMode != "off" {
				if rule, ok := srv.SNIAutoMatch(host); ok {
					if sniAutoMode == "shadow" {
						n := sniAutoCandidates.Add(1)
						if n <= 10 || n%500 == 0 {
							logger.Printf("sni-auto shadow #%d host=%s rule=%s", n, host, rule)
						}
					} else {
						return "auto:" + rule, true
					}
				}
			}
			// 5) 手工应急阻断列表兜底。
			if sniMgr != nil {
				return sniMgr.Match(host)
			}
			return "", false
		})
		logger.Printf("sni pre-block enabled: rule=%d file=%d auto=%s", srv.SNIRuleCount(), fileCount, sniAutoMode)
	}
	if *goAction != "" && *instance == 0 {
		go func() {
			if err := srv.ServeGoActions(*goAction, logger); err != nil {
				logger.Printf("go action socket: %v", err)
			}
		}()
	}
	if *goFDDelegate != "" && *instance == 0 {
		go func() {
			if err := srv.ListenAndServeFDDelegate(*goFDDelegate, logger); err != nil {
				logger.Printf("go fd delegate socket: %v", err)
			}
		}()
	}

	// DNS 反向标签树：0 号实例默认构建；A/B 模式下 1 号实例用 -dns-listen
	// 提供第二个过滤上游（15354），也需要同一份索引，否则 DNS 分流到 B 时
	// 只剩域名表、缺少反向标签树，过滤能力不一致。
	if cfg.DNSMode == "force" && cfg.DNSPrefilter && *dnsEnable && (*instance == 0 || *dnsListen != "") && !*actionOnly {
		nodes, block, allow := srv.WarmDNSIndex()
		logger.Printf("dns prefilter index: nodes=%d block=%d allow=%d", nodes, block, allow)
	}

	// DNS 层：剥离 HTTPS/SVCB 的 ech 参数，让客户端无法启用 ECH。
	// dns_mode=force 时启动；dnsmasq 的上游由 init 脚本指向这里。
	if cfg.DNSMode == "force" && !*actionOnly {
		// 每个实例都保留一份 ECH 探测/缓存（只连上游，不监听端口），否则随机分流后
		// 非 0 实例拿不到实例 0 的 ECH 判定结果，会反复试解密。
		dnsMetrics := &dnsstrip.Metrics{}
		if *instance == 0 {
			srv.SetDNSMetrics(dnsMetrics)
		}
		dnsSrv := dnsstrip.New(cfg.DNSUpstream, logger, dnsMetrics)
		// IPv6 DNS：启用后追加 IPv6 上游并缓存 AAAA；关闭只走 IPv4 上游。
		dnsSrv.SetIPv6(cfg.DNSIPv6, cfg.DNSIPv6Servers)
		dnsSrv.SetCacheIPv6(cfg.DNSCacheIPv6)
		// quic_mode=mitm 时保留 DNS 里的 h3 ALPN，让浏览器直接进入被接管的
		// UDP/443；其他模式继续剥 h3，强制回 TCP，避免 QUIC 绕过过滤。
		dnsSrv.SetStripH3ALPN(cfg.QUICMode != "mitm")
		dohHosts := dnsstrip.DefaultDoHHosts()
		if cfg.DoHHosts != "" {
			for _, h := range strings.Split(cfg.DoHHosts, ",") {
				if h = strings.TrimSpace(h); h != "" {
					dohHosts = append(dohHosts, h)
				}
			}
		}
		dnsSrv.SetDoHBlock(cfg.DoHBlock, dohHosts)
		// 多实例时 DNS 在 0 号监听主端口、A/B 的 1 号可监听备用端口；
		// 用 /tmp 共享文件把 CNAME 观察结果传给其它实例。
		if *instances > 1 && !*singleProcess {
			dnsSrv.SetCNAMESharedPath("/tmp/netsanitizer-cname.tsv")
		}
		dnsSrv.SetCacheWithMinTTL(cfg.DNSCache, cfg.DNSCacheSize,
			time.Duration(cfg.DNSCacheTTL)*time.Second,
			time.Duration(cfg.DNSCacheMinTTL)*time.Second)
		dnsSrv.SetParallel(cfg.DNSParallel)
		// 并发校验名单：命中域名同时问所有上游，按票数+地址合法性选答案。
		if cfg.DNSRaceHosts != "" {
			dnsSrv.SetRace(cfg.DNSRaceHosts, cfg.DNSRaceValidate, cfg.DNSRaceWindowMS, cfg.DNSRaceDoH)
		}
		// 设置页 hosts 列表：手工把域名钉到指定地址，命中即本地应答。
		if cfg.DNSStaticHosts != "" {
			dnsSrv.SetStaticHosts(cfg.DNSStaticHosts)
		}
		if cfg.SecurityEnabled {
			secCfg := dnssecurity.DefaultConfig()
			secCfg.Mode = cfg.SecurityMode
			secCfg.StatusPath = cfg.SecurityStatusPath
			secCfg.EventPath = cfg.SecurityEventPath
			secMon := dnssecurity.New(secCfg)
			dnsSrv.SetSecurityHooks(secMon.QueryHook, secMon.AnswerHook)
			go secMon.Start()
			secMon.Flush()
			logger.Printf("dns security: mode=%s status=%s events=%s", secCfg.Mode, secCfg.StatusPath, secCfg.EventPath)
		}
		if *instance == 0 && cfg.DNSMapPath != "" {
			go dumpDNSMap(dnsSrv, cfg.DNSMapPath, logger)
		}
		if cfg.DNSPrefilter {
			dnsSrv.SetDomainBlock(srv.DNSBlock)
		}
		// DNS 层命中同步进概览“最近拦截”，引擎列显示 DNS，客户端为查询方 IP。
		dnsSrv.SetBlockHook(srv.RecordDNSHit)
		if len(cfg.DNSCanaryClients) > 0 {
			if *singleProcess || *instances <= 1 {
				dnsSrv.SetCanary(cfg.DNSCanaryClients, srv.RecordDNSCanary)
				logger.Printf("dns canary clients: %v", cfg.DNSCanaryClients)
			} else {
				// 多实例下 DNS 在 0 号、HTTP 可能落到 1 号，canary host 无法跨进程，
				// 先禁用而不是产生假的 DNS→URL 对。
				logger.Printf("dns canary disabled in multi-process mode; set process_mode=single")
			}
		}
		srv.SetDoHBlock(cfg.DoHBlock, dohHosts)
		srv.SetECHOracle(dnsSrv.LookupECH)
		srv.SetCNAMELookup(dnsSrv.LookupAliases)
		srv.SetECHMark(dnsSrv.MarkECH)
		srv.SetECHNoECH(dnsSrv.MarkNoECH)
		if *dnsEnable && (*instance == 0 || *dnsListen != "") {
			go func() {
				if err := dnsSrv.ListenAndServe(cfg.DNSListen); err != nil {
					logger.Printf("dns strip server: %v", err)
				}
			}()
		}
	}

	// HTTP/3 MITM：只由实例 0 监听一个 UDP 端口，nft 把所有 LAN 侧 UDP/443
	// 重定向到这里。其它实例仍只处理 TCP，H3 请求统一由实例 0 承载。
	if *h3Enable && !*actionOnly {
		if cfg.QUICMode != "mitm" {
			logger.Printf("h3 listener requested but quic_mode=%s, skipped", cfg.QUICMode)
		} else {
			go func() {
				if err := srv.ListenAndServeH3(*h3Listen); err != nil {
					logger.Printf("%v", err)
				}
			}()
		}
	}

	// 公钥公开下载（私钥不出目录）
	if err := os.WriteFile("/www/netsanitizer-ca.crt", authority.CertPEM(), 0644); err != nil {
		logger.Printf("publish ca: %v", err)
	}

	if *status == "" {
		*status = "/tmp/netsanitizer-" + statusPort + ".status"
	}
	writeStatus := func() {
		st := srv.Status()
		// 先落一份本实例原始状态，避免实例 0 的合并计数覆盖单实例计数。
		// LuCI 的 A/B 对比读 *.self.json，概览仍读合并后的 *.status。
		rawPath := strings.TrimSuffix(*status, ".status") + ".self.json"
		_ = mitm.WriteStatusValue(rawPath, st)
		if *instance == 0 && !*singleProcess {
			// 实例 0 负责把其它实例的状态汇总成一份，概览只读这一个文件。
			st = mergeStatus(st, *status)
		}
		_ = mitm.WriteStatusValue(*status, st)
	}
	writeStatus()
	go func() {
		t := time.NewTicker(3 * time.Second)
		defer t.Stop()
		for range t.C {
			writeStatus()
		}
	}()

	// 每 30 秒把内存计数增量落到按日统计，保证重启后“近 N 天”仍然连续。
	// 启动时先做一次空同步建立基线，否则 0–30 秒内的首批事件会被首次
	// 同步当作“历史基线”丢掉，概览窗口会短暂显示 0。
	if err := srv.FlushStats(); err != nil {
		logger.Printf("seed stats: %v", err)
	}
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for range t.C {
			if err := srv.FlushStats(); err != nil {
				logger.Printf("flush stats: %v", err)
			}
		}
	}()

	// 语义留出集评估：内容层阈值到底准不准，要看未参与训练的样本。
	// 样本文件是边跑边追加的，10 分钟重算一次足够，绝不进请求路径。
	if cfg.Semantic && cfg.SemanticLearn {
		go func() {
			t := time.NewTicker(10 * time.Minute)
			defer t.Stop()
			eval := func() {
				sem := srv.Semantic()
				if sem == nil {
					return
				}
				rep, err := sem.HoldoutMetrics(cfg.SemanticSamples, 0.2)
				h := &mitm.SemanticHoldout{
					Ready: rep.Ready, Reason: rep.Reason,
					Samples: rep.Samples, Positives: rep.Positives, Negatives: rep.Negatives,
					Precision: rep.Precision, Recall: rep.Recall, F1: rep.F1,
					Threshold: rep.Threshold, Updated: time.Now().Unix(),
				}
				if err != nil {
					h.Error = err.Error()
				}
				srv.SetSemanticHoldout(h)
			}
			eval()
			for range t.C {
				eval()
			}
		}()
	}

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGHUP, syscall.Signal(10)) // SIGUSR1 on Linux
		for s := range sig {
			reloaded := false
			ok := true
			switch s {
			case syscall.SIGHUP:
				reloaded = true
				// rules.d 可能新增/删除规则：先按指纹重建快照，再让 Go/Rust 读同一版。
				ensureRulesSnapshot(cfg, logger)
				if err := srv.ReloadRules(cfg.RuleSnapshot); err != nil {
					logger.Printf("hot reload rules failed, keep old set: %v", err)
					ok = false
				} else {
					logger.Printf("hot reload rules done: %d", srv.RuleCount())
				}
				// passthrough.list / decrypt.list 也走热替换，新增 canary 不再需要整进程重启。
				reloadDomainLists(cfg, pol)
				logger.Printf("hot reload domain lists done")
				if sniMgr != nil {
					if err := sniMgr.Reload(); err != nil {
						logger.Printf("hot reload sni block failed, keep old set: %v", err)
					} else {
						logger.Printf("hot reload sni block done: %d", sniMgr.Count())
					}
				}
				srv.SetSemantic(loadSemantic(cfg, logger))
				if rustCli != nil {
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					if err := rustCli.Reload(ctx); err != nil {
						logger.Printf("rust reload failed: %v", err)
					}
					cancel()
				}
			case syscall.Signal(10): // SIGUSR1: 只热加载第二引擎
				srv.SetSemantic(loadSemantic(cfg, logger))
				logger.Printf("hot reload semantic done")
			}
			// 把旧规则集占用的页面尽快还给系统，压低后续实例的峰值
			debug.FreeOSMemory()
			if reloaded {
				// 给内核一点回收时间，再写完成标记；rpcd 收到标记后才重载下一个实例
				time.Sleep(1 * time.Second)
				debug.FreeOSMemory()
				body := "ok"
				if !ok {
					body = "err"
				}
				marker := "/tmp/netsanitizer-reload-" + statusPort + ".done"
				_ = os.WriteFile(marker, []byte(body), 0644)
			}
		}
	}()

	go func() {
		// SIGUSR2（Linux 信号 12）只用于本地内存诊断：把当前堆写入
		// /tmp/netsanitizer-heap.pprof，随后可用 go tool pprof -inuse_space 分析。
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.Signal(12))
		for range sig {
			f, err := os.Create("/tmp/netsanitizer-heap.pprof")
			if err != nil {
				logger.Printf("heap profile: %v", err)
				continue
			}
			if err := pprof.WriteHeapProfile(f); err != nil {
				logger.Printf("heap profile: %v", err)
			}
			_ = f.Close()
			logger.Printf("heap profile written: /tmp/netsanitizer-heap.pprof")
		}
	}()

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		_ = srv.FlushStats()
		_ = store.Save()
		_ = srv.WriteStatus(*status)
		srv.CloseRust()
		if rustCli != nil {
			_ = rustCli.Close()
		}
		os.Exit(0)
	}()

	logger.Printf("starting: listen=%s decrypt_mode=%s ech=%s quic=%s dns=%s single=%v",
		addr, cfg.DecryptMode, cfg.ECHMode, cfg.QUICMode, cfg.DNSMode, *singleProcess)
	if *actionOnly {
		logger.Printf("action-only: Go action socket only, no TLS/DNS listener")
		select {}
	}
	if len(listenAddrs) > 0 {
		if err := srv.ListenAndServeMulti(listenAddrs, *reusePort); err != nil {
			logger.Fatalf("serve: %v", err)
		}
		return
	}
	if err := srv.ListenAndServe(addr); err != nil {
		logger.Fatalf("serve: %v", err)
	}
}

// buildServer 在独立函数里完成规则加载，函数返回后栈上的 rs 立即失效；
// 若把 rs 留在 main 里，主 goroutine 常年阻塞在 ListenAndServe，旧规则集会被栈引用住，
// 热重载后每实例会同时驻留两套规则（实测 360MB -> 700MB）。
// ensureRulesSnapshot 把 rules.d 编译成同一版本的 gob 快照和 JSON 清单。
// Go 读快照、Rust 读清单里的 ruleset_id；两边状态对不上时门禁会直接报错。
func ensureRulesSnapshot(cfg *config.Runtime, logger *log.Logger) {
	// Rust 只认精确 host 和 /regex/；先把 Go 侧支持的通配 host 规则派生成正则
	// 文件，保证 Go/Rust 看到同一语义。派生文件不参与 ruleset 指纹。
	if err := ruleset.GenerateHostWildRegex(cfg.EngineRulesDir); err != nil {
		logger.Printf("host wildcard regex generation failed: %v", err)
	}
	cur, err := ruleset.Build(cfg.EngineRulesDir)
	if err != nil {
		logger.Printf("ruleset fingerprint failed: %v; using dir", err)
		cfg.RuleSnapshot = ""
		return
	}

	// Rust 的域名索引缓存按 ruleset key 落盘，旧 key 不会自己消失。
	// /tmp 是 tmpfs（内存），所以每次规则变更都留一组 130MB 级别的缓存
	// 会直接把内存吃掉；这里只保留最近两组。
	if n := pruneFSTCache("", 2); n > 0 {
		logger.Printf("fst cache pruned: %d files removed", n)
	}
	old := ruleset.Load(cfg.RuleManifest)
	if old.RulesetID == cur.RulesetID {
		if _, statErr := os.Stat(cfg.RuleSnapshot); statErr == nil {
			cfg.RulesetID = cur.RulesetID
			logger.Printf("ruleset ready: %s", cur.String())
			return
		}
	}
	rs := rules.New()
	if err := rs.LoadDir(cfg.EngineRulesDir); err != nil {
		logger.Printf("load rules dir: %v; using dir", err)
		cfg.RuleSnapshot = ""
		cfg.RulesetID = cur.RulesetID
		return
	}
	rs.Finalize()
	if err := rs.Save(cfg.RuleSnapshot); err != nil {
		logger.Printf("save rules snapshot: %v; using dir", err)
		cfg.RuleSnapshot = ""
		cfg.RulesetID = cur.RulesetID
		return
	}
	cur.Counts = ruleset.Counts{
		Domain: rs.Count(), Network: rs.CountNet(), CSS: rs.CountCSS(),
		Total: rs.Count() + rs.CountNet() + rs.CountCSS(),
	}
	if err := ruleset.Write(cfg.RuleManifest, cur); err != nil {
		logger.Printf("write rules manifest: %v; using dir", err)
		cfg.RuleSnapshot = ""
		cfg.RulesetID = cur.RulesetID
		return
	}
	cfg.RulesetID = cur.RulesetID
	logger.Printf("ruleset rebuilt: %s", cur.String())
}

func buildServer(cfg *config.Runtime, authority *ca.Authority, pol *policy.Engine, store *stats.Store, logger *log.Logger, rustCli *rustengine.Client) *mitm.Server {
	rs := rules.New()
	if cfg.RuleSnapshot == "" {
		if err := rs.LoadDir("/etc/netsanitizer/rules.d"); err != nil {
			logger.Printf("load rules dir: %v", err)
		}
		rs.Finalize()
	} else {
		if err := rs.LoadSnapshot(cfg.RuleSnapshot); err != nil {
			logger.Printf("snapshot unavailable (%v), rebuilding from rules.d", err)
			if err := rs.LoadDir("/etc/netsanitizer/rules.d"); err != nil {
				logger.Printf("load rules dir: %v", err)
			}
			rs.Finalize()
			if err := rs.Save(cfg.RuleSnapshot); err != nil {
				logger.Printf("save snapshot: %v", err)
			}
		} else {
			// gob 解码后规则结构已独立于映射；168MB 快照若继续 mmap，
			// 会被计入进程 RSS，白白占用内存。启动路径与热重载都必须释放。
			rs.ReleaseSnapshot()
		}
	}
	logger.Printf("rules loaded: %d", rs.Count())
	// 等响应头上限按配置放宽/收紧：跨境站点慢时 20s 会把可打开的页面判成上游失败。
	mitm.SetUpstreamHeaderTimeout(cfg.UpstreamHeaderTimeout)
	logger.Printf("upstream header timeout: %v", mitm.UpstreamHeaderTimeout())
	srv := mitm.New(cfg, authority, pol, rs, loadSemantic(cfg, logger), store)
	// DFI 请求上下文旁路：只写元数据，限额 4MB + 1 秒节流。
	_ = os.MkdirAll("/tmp/netsanitizer-dfi", 0o755)
	mitm.SetContextLog("/tmp/netsanitizer-dfi/context.jsonl")
	if cfg.YARAEnabled {
		srv.SetYARA(yaraengine.New(yaraengine.Config{
			Socket: cfg.YARASocket, Timeout: time.Duration(cfg.YARATimeoutMS) * time.Millisecond,
			MaxKB: cfg.YARAMaxKB, Mode: cfg.YARAMode, Logger: logger,
		}))
	}
	// smart 模式需要按规则集做 SNI 级选择；闭包每次读最新规则集，热重载自动生效。
	if strings.EqualFold(cfg.DecryptMode, "smart") {
		pol.SetSmartDecryptMatcher(srv.SmartDecrypt)
		pol.SetMediaAdmitMatcher(srv.SmartMediaAdmit)
		// 统一准入：规则/媒体/语义站点先产证据，policy 只消费仲裁结果。
		pol.SetAdmissionResolver(srv.Admission)
	}
	if rustCli != nil {
		srv.SetRustEngine(rustCli)
	}
	return srv
}

// loadSemantic 构造第二引擎；自定义规则损坏时只记日志并保留内置判定，不影响过滤可用性。
func loadSemantic(cfg *config.Runtime, logger *log.Logger) *semantic.Engine {
	if !cfg.Semantic {
		return nil
	}
	sem, err := semantic.NewConfigured(strings.Split(cfg.SemanticSites, ","),
		cfg.SemanticMode, cfg.SemanticScore, cfg.SemanticSiteThresholds, cfg.SemanticModel, cfg.SemanticLevel)
	if err != nil {
		logger.Printf("semantic scorer: %v (fallback to builtin weights)", err)
		sem, _ = semantic.NewConfigured(strings.Split(cfg.SemanticSites, ","),
			cfg.SemanticMode, cfg.SemanticScore, cfg.SemanticSiteThresholds, "", cfg.SemanticLevel)
	}
	sem.SetExcludes(strings.Split(cfg.SemanticExcludeSites, ","))
	sem.SetSiteModes(cfg.SemanticSiteModes)
	maxKB := cfg.SemanticMaxKB
	if maxKB <= 0 {
		maxKB = 512
	}
	if maxKB < 64 {
		maxKB = 64
	}
	// 首屏/推荐流 JSON 在 App 端常常 600KB-1.5MB，512KB 会把整包截断导致
	// 语义引擎整段跳过；上限放宽到 2MB，仍由调用方按 Content-Length 先做预检。
	if maxKB > 2048 {
		maxKB = 2048
	}
	sem.SetMaxBodyBytes(maxKB * 1024)
	sem.SetPruneAction(cfg.SemanticAction)
	sem.SetCollapse(cfg.SemanticCollapse)
	logger.Printf("semantic body cap=%dKB excludes=%q paths=%q html=%v action=%s collapse=%v",
		maxKB, cfg.SemanticExcludeSites, cfg.SemanticExcludePaths,
		cfg.SemanticHTML, sem.PruneAction(), sem.Collapse())
	logger.Printf("semantic engine enabled for %s (mode=%s level=%s threshold=%.2f)",
		cfg.SemanticSites, cfg.SemanticMode, sem.ScoreLevel(), sem.ScoreThreshold())
	if cfg.SemanticLearn {
		sampler, serr := semantic.NewSampleLogger(cfg.SemanticSamples, 12)
		if serr != nil {
			logger.Printf("semantic sample logger: %v (disabled)", serr)
		} else if sampler != nil {
			sem.SetSampler(sampler)
			logger.Printf("semantic learning samples: %s (max 12/response)", cfg.SemanticSamples)
		}
	}
	if cfg.SemanticRules == "" {
		return sem
	}
	b, err := os.ReadFile(cfg.SemanticRules)
	if err != nil {
		if !os.IsNotExist(err) {
			logger.Printf("read semantic rules: %v", err)
		}
		return sem
	}
	custom, err := semantic.ParseRules(b)
	if err != nil {
		logger.Printf("parse semantic rules (%s): %v", cfg.SemanticRules, err)
		return sem
	}
	if err := sem.LoadCustom(custom); err != nil {
		logger.Printf("load semantic rules: %v", err)
		return sem
	}
	logger.Printf("semantic custom rules loaded: %d", len(custom))
	return sem
}

// mergeStatus 把各实例写在 /tmp/netsanitizer-<port>.status 的计数与排行合并到实例 0 的状态。
func mergeStatus(self mitm.Status, selfPath string) mitm.Status {
	files, err := filepath.Glob("/tmp/netsanitizer-*.status")
	if err != nil || len(files) <= 1 {
		return self
	}
	out := self
	rules := map[string]uint64{}
	hosts := map[string]uint64{}
	winHosts := map[string]uint64{}
	winRules := map[string]uint64{}
	selfSlot := activeSlot()
	otherSlot := "b"
	if selfSlot == "b" {
		otherSlot = "a"
	}
	ab := []mitm.ABInstance{{
		Slot: selfSlot, Instance: self.Instance, BuildVersion: self.BuildVersion, Uptime: self.Uptime,
		Decrypt: self.Decrypt, Passthrough: self.Passthrough, Block: self.Block, SNIBlock: self.SNIBlock,
		Errors: self.Errors, HardErrors: hardErrors(self), TLSFailures: self.TLSFailures,
		ClientAborts: self.ClientAborts, H3Requests: self.H3Requests, H3Errors: self.H3Errors,
		UpstreamH3Errors: self.UpstreamH3Errors, TotalURLs: self.TotalURLs,
	}}
	for _, it := range self.TopRules {
		rules[it.Name] += uint64(it.Count)
	}
	for _, it := range self.TopHosts {
		hosts[it.Name] += uint64(it.Count)
	}
	for _, it := range self.Window.TopHosts {
		winHosts[it.Name] += it.Count
	}
	for _, it := range self.Window.TopRules {
		winRules[it.Name] += it.Count
	}
	recent := append([]mitm.Hit{}, self.Recent...)
	traces := append([]mitm.Trace{}, self.Traces...)
	semRecent := append([]mitm.SemanticHit{}, self.SemRecent...)
	allowRecent := append([]mitm.AllowHit{}, self.AllowRecent...)

	for _, f := range files {
		if filepath.Clean(f) == filepath.Clean(selfPath) {
			continue
		}
		// 只合并仍在心跳的实例：status 每 3 秒重写一次，超过 20 秒的
		// 文件视为缩容/异常退出留下的幽灵实例，避免概览累计到已不存在的进程。
		if fi, err := os.Stat(f); err != nil || time.Since(fi.ModTime()) > 20*time.Second {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var o mitm.Status
		if json.Unmarshal(b, &o) != nil || o.Uptime == "" {
			continue
		}
		slot := otherSlot
		ab = append(ab, mitm.ABInstance{
			Slot: slot, Instance: o.Instance, BuildVersion: o.BuildVersion, Uptime: o.Uptime,
			Decrypt: o.Decrypt, Passthrough: o.Passthrough, Block: o.Block, SNIBlock: o.SNIBlock,
			Errors: o.Errors, HardErrors: hardErrors(o), TLSFailures: o.TLSFailures,
			ClientAborts: o.ClientAborts, H3Requests: o.H3Requests, H3Errors: o.H3Errors,
			UpstreamH3Errors: o.UpstreamH3Errors, TotalURLs: o.TotalURLs,
		})
		out.Decrypt += o.Decrypt
		out.Passthrough += o.Passthrough
		out.Block += o.Block
		out.SNIBlock += o.SNIBlock
		out.Errors += o.Errors
		out.ClientAborts += o.ClientAborts
		out.Rewrites += o.Rewrites
		out.TLSFailures += o.TLSFailures
		out.TotalURLs += o.TotalURLs
		out.BlockedURLs += o.BlockedURLs
		out.DNSBlock += o.DNSBlock
		out.CSSPages += o.CSSPages
		out.CSSInjected += o.CSSInjected
		out.SemPages += o.SemPages
		out.SemDropped += o.SemDropped
		out.SemJSON += o.SemJSON
		out.SemCandidates += o.SemCandidates
		out.SemShadow += o.SemShadow
		out.SemSkipped += o.SemSkipped
		out.SemStrong += o.SemStrong
		out.Allow += o.Allow
		out.AllowSamples += o.AllowSamples
		if len(o.AllowRecent) > 0 {
			allowRecent = append(allowRecent, o.AllowRecent...)
		}
		// Rust sidecar 的调用计数按实例累加；否则 18081 承担流量时，
		// 概览只读到实例 0 的 0，会误报“Rust 没工作”。
		out.RustMatchOK += o.RustMatchOK
		out.RustMatchFB += o.RustMatchFB
		out.RustMatchQuick += o.RustMatchQuick
		out.RustCacheHits += o.RustCacheHits
		out.RustCacheMisses += o.RustCacheMisses
		out.RustCSSOK += o.RustCSSOK
		out.RustCSSFB += o.RustCSSFB
		out.RustSemOK += o.RustSemOK
		out.RustSemFB += o.RustSemFB
		out.RustErrors += o.RustErrors
		out.RustCircuitOpen = out.RustCircuitOpen || o.RustCircuitOpen
		out.RustQueueDepth = max(out.RustQueueDepth, o.RustQueueDepth)
		out.RustRegexCompiled = max(out.RustRegexCompiled, o.RustRegexCompiled)
		out.RustFallbackCand = max(out.RustFallbackCand, o.RustFallbackCand)
		out.RustCacheEntries = max(out.RustCacheEntries, o.RustCacheEntries)
		out.RustCacheBaseHits += o.RustCacheBaseHits
		out.RustCacheEvictions += o.RustCacheEvictions
		out.RustCacheHitAvgNS = max(out.RustCacheHitAvgNS, o.RustCacheHitAvgNS)
		out.RustMatchP50NS = max(out.RustMatchP50NS, o.RustMatchP50NS)
		out.RustMatchP95NS = max(out.RustMatchP95NS, o.RustMatchP95NS)
		out.RustMatchP99NS = max(out.RustMatchP99NS, o.RustMatchP99NS)
		out.RustCandidatesTotal += o.RustCandidatesTotal
		out.RustRulesEvaluated += o.RustRulesEvaluated
		out.RustFallbackUnindexed = max(out.RustFallbackUnindexed, o.RustFallbackUnindexed)
		if o.RustMatchOps > 0 {
			out.RustMatchAvgNS = (out.RustMatchAvgNS*out.RustMatchOps +
				o.RustMatchAvgNS*o.RustMatchOps) / (out.RustMatchOps + o.RustMatchOps)
		}
		out.RustMatchOps += o.RustMatchOps
		semRecent = append(semRecent, o.SemRecent...)
		out.DNSQueries += o.DNSQueries
		out.DNSCacheHits += o.DNSCacheHits
		out.DNSStaticHits += o.DNSStaticHits
		out.DNSCacheMiss += o.DNSCacheMiss
		out.DNSCacheCoalesced += o.DNSCacheCoalesced
		out.DNSCacheCount += o.DNSCacheCount
		out.DNSCacheOn = out.DNSCacheOn || o.DNSCacheOn
		out.DNSStripped += o.DNSStripped
		if o.DNSIndexNodes > out.DNSIndexNodes {
			out.DNSIndexNodes = o.DNSIndexNodes
		}
		if o.DNSIndexBlock > out.DNSIndexBlock {
			out.DNSIndexBlock = o.DNSIndexBlock
		}
		if o.DNSIndexAllow > out.DNSIndexAllow {
			out.DNSIndexAllow = o.DNSIndexAllow
		}
		out.DNSIndexBuilt = out.DNSIndexBuilt || o.DNSIndexBuilt
		out.Learned += o.Learned
		out.CacheHits += o.CacheHits
		out.CacheMisses += o.CacheMisses
		out.H3Conns += o.H3Conns
		out.H3Requests += o.H3Requests
		out.H3Errors += o.H3Errors
		out.H3Passthrough += o.H3Passthrough
		out.H3HandshakeFail += o.H3HandshakeFail
		out.UpstreamH3Reqs += o.UpstreamH3Reqs
		out.UpstreamH3Errors += o.UpstreamH3Errors
		out.UpstreamH3Fall += o.UpstreamH3Fall
		out.CertSniffHits += o.CertSniffHits
		out.CertSniffMisses += o.CertSniffMisses
		out.CertSniffFails += o.CertSniffFails
		out.WatchdogEvents += o.WatchdogEvents
		out.UpstreamMITMEvents += o.UpstreamMITMEvents
		out.WebSocketTunnels += o.WebSocketTunnels
		out.WebSocketFails += o.WebSocketFails
		out.ALNPPassthrough += o.ALNPPassthrough
		out.WatchdogActive = append(out.WatchdogActive, o.WatchdogActive...)
		out.UpstreamMITMHosts = append(out.UpstreamMITMHosts, o.UpstreamMITMHosts...)
		if o.H3LastSNI != "" {
			out.H3LastSNI = o.H3LastSNI
			out.H3LastReason = o.H3LastReason
		}
		if o.CacheSize > out.CacheSize {
			out.CacheSize = o.CacheSize
		}
		mitm.MergeLatency(&out.Latency, &o.Latency)
		traces = append(traces, o.Traces...)

		out.Window.Block += o.Window.Block
		out.Window.SNIBlock += o.Window.SNIBlock
		out.Window.BlockedURLs += o.Window.BlockedURLs
		out.Window.TotalURLs += o.Window.TotalURLs
		out.Window.DNSBlock += o.Window.DNSBlock
		out.Window.Rewrites += o.Window.Rewrites
		out.Window.CSSPages += o.Window.CSSPages
		out.Window.CSSRules += o.Window.CSSRules
		out.Window.SemPages += o.Window.SemPages
		out.Window.SemDropped += o.Window.SemDropped
		out.Window.SemJSON += o.Window.SemJSON
		out.Window.SemCandidates += o.Window.SemCandidates
		out.Window.SemShadow += o.Window.SemShadow
		out.Window.SemSkipped += o.Window.SemSkipped
		out.Window.SemStrong += o.Window.SemStrong
		if o.Window.DaysCovered > out.Window.DaysCovered {
			out.Window.DaysCovered = o.Window.DaysCovered
		}
		for _, it := range o.TopRules {
			rules[it.Name] += uint64(it.Count)
		}
		for _, it := range o.TopHosts {
			hosts[it.Name] += uint64(it.Count)
		}
		for _, it := range o.Window.TopHosts {
			winHosts[it.Name] += it.Count
		}
		for _, it := range o.Window.TopRules {
			winRules[it.Name] += it.Count
		}
		recent = append(recent, o.Recent...)
		if !o.StartedAt.IsZero() && (out.StartedAt.IsZero() || o.StartedAt.Before(out.StartedAt)) {
			out.StartedAt = o.StartedAt
		}
	}

	if out.DNSCacheHits+out.DNSCacheMiss > 0 {
		out.DNSCacheRate = float64(out.DNSCacheHits) / float64(out.DNSCacheHits+out.DNSCacheMiss) * 100
	}
	// 实例 0 单独重启时，self.Uptime 会归零；按最早 StartedAt 重算才有意义。
	if !out.StartedAt.IsZero() {
		out.Uptime = time.Since(out.StartedAt).Round(time.Second).String()
	}
	out.TopRules = topItems(rules, 6)
	out.TopHosts = topItems(hosts, 6)
	out.Window.TopHosts = topStatsItems(winHosts, 6)
	out.Window.TopRules = topStatsItems(winRules, 6)
	sort.SliceStable(recent, func(i, j int) bool { return recent[i].Time > recent[j].Time })
	sort.SliceStable(traces, func(i, j int) bool { return traces[i].Time > traces[j].Time })
	sort.SliceStable(semRecent, func(i, j int) bool { return semRecent[i].Time > semRecent[j].Time })
	sort.SliceStable(allowRecent, func(i, j int) bool { return allowRecent[i].Time > allowRecent[j].Time })
	if len(recent) > 15 {
		recent = recent[:15]
	}
	if len(traces) > 30 {
		traces = traces[:30]
	}
	if len(semRecent) > 15 {
		semRecent = semRecent[:15]
	}
	out.SemRecent = semRecent
	out.AllowRecent = allowRecent
	if len(out.AllowRecent) > 15 {
		out.AllowRecent = out.AllowRecent[:15]
	}
	out.Recent = recent
	out.Traces = traces
	out.ABInstances = ab
	// 合并后的实例数以真实 A/B 槽数为准；self.Instances 只是当前进程的参数，
	// 单看它会把双槽误报成 1。
	out.Instances = len(ab)
	// 判断哪个槽是新版本：/usr/bin/netsanitizerd-full 指向谁，谁就是 upgrade 刚写进去的。
	if target, err := os.Readlink("/usr/bin/netsanitizerd-full"); err == nil {
		if strings.HasSuffix(target, ".a") {
			out.ABNewSlot = "a"
		} else if strings.HasSuffix(target, ".b") {
			out.ABNewSlot = "b"
		}
	}
	// A/B 自动回滚判据：先按槽位找到旧/新实例，再比较“硬错误率”。
	// 硬错误排除 TLS 握手失败和 H3 回源失败：前者由站点看门狗接管，
	// 后者是正常的协议降级，不应把新版本误判成坏版本。
	// 新槽最小样本 30，避免新版本刚切过去、只有十几条请求时被旧口径卡住；
	// 旧槽仍要求 100 条做稳定基线。
	if len(ab) >= 2 {
		var oldI, newI *mitm.ABInstance
		for i := range ab {
			if ab[i].Slot == out.ABNewSlot {
				newI = &ab[i]
			} else {
				oldI = &ab[i]
			}
		}
		if oldI != nil && newI != nil && newI.TotalURLs >= 30 && oldI.TotalURLs >= 100 {
			newRate := float64(newI.HardErrors) * 100 / float64(newI.TotalURLs)
			oldRate := float64(oldI.HardErrors) * 100 / float64(oldI.TotalURLs)
			if newRate >= 5 && newRate > oldRate*2 {
				out.ABRollback = newI.Slot
			}
		}
	}
	return out
}

// activeSlot 从 netsanitizerd-full 符号链接解析当前活动槽；解析失败时按 a 处理，
// 与 start_ab 的历史默认保持一致。
func activeSlot() string {
	target, err := os.Readlink("/usr/bin/netsanitizerd-full")
	if err == nil && strings.HasSuffix(target, ".b") {
		return "b"
	}
	return "a"
}

// hardErrors 去掉已知可接受的错误：TLS 失败由站点看门狗处理，H3 回源失败
// 已经回退 TCP，不应触发 A/B 回滚。计数器是累计值，做减法前先保证不下溢。
func hardErrors(st mitm.Status) uint64 {
	e := st.Errors
	if st.TLSFailures <= e {
		e -= st.TLSFailures
	} else {
		e = 0
	}
	if st.UpstreamH3Errors <= e {
		e -= st.UpstreamH3Errors
	} else {
		e = 0
	}
	return e
}

func topItems(m map[string]uint64, n int) []mitm.CountItem {
	out := make([]mitm.CountItem, 0, len(m))
	for k, v := range m {
		out = append(out, mitm.CountItem{Name: k, Count: int(v)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count == out[j].Count {
			return out[i].Name < out[j].Name
		}
		return out[i].Count > out[j].Count
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// applyTimezone 把进程本地时区切到 UCI 配置的时区；数据库缺失时退回东八区。

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func applyTimezone(tz string) {
	if tz == "" {
		tz = "Asia/Shanghai"
	}
	if loc, err := time.LoadLocation(tz); err == nil {
		time.Local = loc
		return
	}
	time.Local = time.FixedZone("CST", 8*3600)
}

func loadDomainList(pol *policy.Engine, path, mode string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pol.AddDomain(line, mode)
	}
}

// reloadDomainLists 把配置里的域名策略与两个可热加载列表合成一张新表，
// 然后原子替换。与启动时顺序一致：cfg 默认 < passthrough.list < decrypt.list。
func reloadDomainLists(cfg *config.Runtime, pol *policy.Engine) {
	next := make(map[string]string, len(cfg.Domains)+64)
	for k, v := range cfg.Domains {
		next[k] = v
	}
	addDomainFile(next, "/etc/netsanitizer/passthrough.list", "passthrough")
	addDomainFile(next, "/etc/netsanitizer/decrypt.list", "decrypt")
	pol.ReplaceDomains(next)
}

func addDomainFile(dst map[string]string, path, mode string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		dst[line] = mode
	}
}

func topStatsItems(m map[string]uint64, n int) []stats.Item {
	out := make([]stats.Item, 0, len(m))
	for k, v := range m {
		out = append(out, stats.Item{Name: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count == out[j].Count {
			return out[i].Name < out[j].Name
		}
		return out[i].Count > out[j].Count
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// activeEdgeIsRust 与 Rust 边缘同口径：读 /tmp/netsanitizer-edge-active 判断当前
// 接管流量的是哪一侧。文件缺失时按 Go 自己 active 处理（Rust 侧缺失按 rust）。
func activeEdgeIsRust() bool {
	b, err := os.ReadFile("/tmp/netsanitizer-edge-active")
	if err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(string(b)), "rust")
}

// dumpDNSMap 把实例 0 的 DNS 缓存导出为域名->IP 的 JSON。
// DFI 用这张表把流里的 server IP 还原为域名，再与现有引擎的拦截域名对齐。
func dumpDNSMap(s *dnsstrip.Server, path string, logger *log.Logger) {
	write := func() {
		// 与 Rust 边缘同口径：双架构热备时只有当前 active 边缘的 DNS 在链路上，
		// 非 active 方的缓存必然为空。以前 Go 侧仍然每 30s 写一次空表，把 Rust
		// 的真实映射整个盖掉，DFI 的 host 还原因此恒为 0。
		if activeEdgeIsRust() {
			return
		}
		hosts := s.HostMap(time.Now())
		if hosts == nil {
			hosts = map[string][]string{}
		}
		b, err := json.MarshalIndent(struct {
			UpdatedAt time.Time           `json:"updated_at"`
			Hosts     map[string][]string `json:"hosts"`
		}{time.Now(), hosts}, "", "  ")
		if err != nil {
			return
		}
		tmp := path + ".tmp"
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return
		}
		if err := os.WriteFile(tmp, b, 0o644); err != nil {
			return
		}
		if err := os.Rename(tmp, path); err != nil && logger != nil {
			logger.Printf("dns map: %v", err)
		}
	}
	write()
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		write()
	}
}

// pruneFSTCache 清理 Rust 域名索引缓存（/tmp/netsanitizer-fst-cache）。
// 每个 ruleset key 会生成一对 *.fst/*.groups，老 key 不再被引用却常驻
// tmpfs。dir 为空时使用 NETSANITIZER_FST_CACHE 或默认路径；keep 为保留组数。
func pruneFSTCache(dir string, keep int) int {
	if dir == "" {
		dir = os.Getenv("NETSANITIZER_FST_CACHE")
	}
	if dir == "" {
		dir = "/tmp/netsanitizer-fst-cache"
	}
	if keep < 0 {
		keep = 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	mods := map[string]time.Time{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		ext := filepath.Ext(name)
		if ext != ".fst" && ext != ".groups" {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		base := strings.TrimSuffix(name, ext)
		if t, ok := mods[base]; !ok || info.ModTime().After(t) {
			mods[base] = info.ModTime()
		}
	}
	type cachePair struct {
		key string
		mod time.Time
	}
	pairs := make([]cachePair, 0, len(mods))
	for k, t := range mods {
		pairs = append(pairs, cachePair{k, t})
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].mod.After(pairs[j].mod) })
	removed := 0
	for i, p := range pairs {
		if i < keep {
			continue
		}
		for _, ext := range []string{".fst", ".groups"} {
			if err := os.Remove(filepath.Join(dir, p.key+ext)); err == nil {
				removed++
			}
		}
	}
	return removed
}
